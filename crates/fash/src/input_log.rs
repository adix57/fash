//! Opt-in input diagnostics. Only timing, counts and fixed labels go here.
//! Never put terminal bytes, configuration, identifiers or error text in a record.

use std::collections::VecDeque;
use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

const CAPACITY: usize = 2048;

#[derive(Default, Clone)]
pub(crate) struct InputLog(Option<Arc<Inner>>);

struct Inner {
    start: Instant,
    tx: mpsc::SyncSender<Option<String>>,
    dropped: AtomicUsize,
}

/// The owner closes the log after the terminal has been restored. The input
/// and network tasks only use try_send, even when the disk is slow.
pub(crate) struct LogFile {
    inner: Arc<Inner>,
    worker: thread::JoinHandle<io::Result<()>>,
}

impl LogFile {
    pub fn create(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        let (tx, rx) = mpsc::sync_channel::<Option<String>>(CAPACITY);
        let worker = thread::Builder::new()
            .name("fash-input-log".into())
            .spawn(move || {
                let mut out = BufWriter::new(file);
                while let Ok(Some(line)) = rx.recv() {
                    out.write_all(line.as_bytes())?;
                    // Flush a batch before waiting for the next event so tail -f
                    // works while the session is still running.
                    loop {
                        match rx.try_recv() {
                            Ok(Some(line)) => out.write_all(line.as_bytes())?,
                            Ok(None) => return out.flush(),
                            Err(_) => break,
                        }
                    }
                    out.flush()?;
                }
                out.flush()
            })?;
        let inner = Arc::new(Inner {
            start: Instant::now(),
            tx,
            dropped: AtomicUsize::new(0),
        });
        let file = Self { inner, worker };
        file.log().event(format_args!("event=start version=3"));
        Ok(file)
    }

    pub fn log(&self) -> InputLog {
        InputLog(Some(self.inner.clone()))
    }

    pub fn finish(self) -> io::Result<()> {
        let inner = self.inner;
        let dropped = inner.dropped.load(Ordering::Relaxed);
        let _ = inner.tx.send(Some(format!(
            "t_us={} event=end dropped={dropped}\n",
            inner.start.elapsed().as_micros()
        )));
        let _ = inner.tx.send(None);
        self.worker
            .join()
            .map_err(|_| io::Error::other("input log worker failed"))?
    }
}

impl InputLog {
    pub fn enabled(&self) -> bool {
        self.0.is_some()
    }

    pub fn stdin(&self, id: u64, at: Instant, bytes: &[u8]) {
        if self.0.is_some() {
            let backspaces = bytes.iter().filter(|&&b| matches!(b, 0x08 | 0x7f)).count();
            let enter = bytes.iter().any(|&b| matches!(b, b'\r' | b'\n'));
            self.event_at(
                at,
                format_args!(
                    "event=stdin id={id} bytes={} backspaces={backspaces} enter={enter}",
                    bytes.len()
                ),
            );
        }
    }

    pub fn event(&self, record: fmt::Arguments<'_>) {
        if self.enabled() {
            self.event_at(Instant::now(), record);
        }
    }

    pub fn event_at(&self, at: Instant, record: fmt::Arguments<'_>) {
        if let Some(inner) = &self.0 {
            let line = format!(
                "t_us={} {record}\n",
                at.saturating_duration_since(inner.start).as_micros()
            );
            if inner.tx.try_send(Some(line)).is_err() {
                inner.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// A key identifies an input unit in one stdin read. The timestamp is when
/// that read completed. Keys delivered together share the same timestamp.
#[derive(Clone, Copy)]
pub(crate) struct Key {
    batch: u64,
    offset: usize,
    at: Instant,
    kind: &'static str,
}

impl Key {
    pub fn record(self, log: &InputLog, at: Instant, event: &str, result: &str, frame: u64) {
        let elapsed = at.saturating_duration_since(self.at).as_micros();
        log.event_at(
            at,
            format_args!(
                "event={event} id={} offset={} key={} result={result} frame={frame} elapsed_us={elapsed} elapsed_ms={}.{:03}",
                self.batch,
                self.offset,
                self.kind,
                elapsed / 1_000,
                elapsed % 1_000,
            ),
        );
    }

    fn is_edit(self) -> bool {
        matches!(self.kind, "text" | "backspace" | "left" | "right")
    }
}

/// Best-effort fallback for plain PTY echo when no prompt state can confirm it.
/// Compare only the next literal output bytes, never search command output.
/// Expected bytes live briefly in memory and are never written to the log.
#[derive(Default)]
pub(crate) struct PlainEchoTrace {
    pending: VecDeque<(Key, u8, Instant)>,
}

impl PlainEchoTrace {
    const LIMIT: usize = 64;

    pub fn clear(&mut self) {
        self.pending.clear();
    }

    pub fn sent(&mut self, keys: &[Key], bytes: &[u8], at: Instant) {
        if self.pending.len() + bytes.len() > Self::LIMIT
            || keys.len() != bytes.len()
            || !keys.iter().all(|key| key.kind == "text")
            || !bytes.iter().all(|byte| matches!(byte, b' '..=b'~'))
        {
            self.clear();
            return;
        }
        self.pending.extend(
            keys.iter()
                .copied()
                .zip(bytes)
                .map(|(key, &byte)| (key, byte, at)),
        );
    }

    pub fn received(&mut self, bytes: &[u8], at: Instant) -> Vec<Key> {
        let mut matched = Vec::new();
        for &byte in bytes {
            let Some(&(key, expected, sent_at)) = self.pending.front() else {
                break;
            };
            if at < sent_at {
                // This chunk was already waiting when input was dispatched.
                break;
            }
            if byte != expected || at.duration_since(sent_at) > Duration::from_secs(2) {
                self.clear();
                return Vec::new();
            }
            self.pending.pop_front();
            matched.push(key);
        }
        matched
    }
}

/// Decode only for diagnostics. Never delay input to complete a sequence.
/// A split escape sequence gets the timestamp of its first read.
#[derive(Default)]
pub(crate) struct KeyDecoder {
    sequence: Vec<u8>,
    start: Option<Key>,
    utf8_remaining: usize,
}

impl KeyDecoder {
    pub fn read(&mut self, log: &InputLog, id: u64, at: Instant, bytes: &[u8]) -> Vec<Key> {
        if !log.enabled() {
            return Vec::new();
        }
        let mut keys = Vec::new();
        for (offset, &byte) in bytes.iter().enumerate() {
            let mut key = Key {
                batch: id,
                offset,
                at,
                kind: "text",
            };
            if self.utf8_remaining > 0 {
                self.utf8_remaining -= 1;
                if (byte & 0xc0) == 0x80 {
                    continue;
                }
                self.utf8_remaining = 0;
            }
            if let Some(start) = self.start {
                self.sequence.push(byte);
                if self.sequence.len() == 2 && matches!(byte, b'[' | b'O') {
                    continue;
                }
                if self.sequence.len() > 2
                    && self.sequence.len() < 32
                    && (0x20..=0x3f).contains(&byte)
                {
                    continue;
                }
                key = start;
                key.kind = match self.sequence.as_slice() {
                    b"\x1b[D" | b"\x1bOD" => "left",
                    b"\x1b[C" | b"\x1bOC" => "right",
                    b"\x1b[A" | b"\x1bOA" => "up",
                    b"\x1b[B" | b"\x1bOB" => "down",
                    b"\x1b[H" | b"\x1bOH" | b"\x1b[1~" => "home",
                    b"\x1b[F" | b"\x1bOF" | b"\x1b[4~" => "end",
                    b"\x1b[3~" => "delete",
                    b"\x1bd" | b"\x1bD" => "alt_delete_word",
                    b"\x1b[3;5~" => "ctrl_delete",
                    b"\x1b[3;3~" => "alt_delete",
                    b"\x1b\x7f" | b"\x1b\x08" => "alt_backspace",
                    b"\x1b." | b"\x1b_" => "alt_last_argument",
                    b"\x1bc" => "alt_capitalize_word",
                    b"\x1bl" => "alt_lowercase_word",
                    b"\x1bu" => "alt_uppercase_word",
                    b"\x1bt" => "alt_transpose_words",
                    b"\x1b[200~" => "paste_start",
                    b"\x1b[201~" => "paste_end",
                    b"\x1b[1;3D" | b"\x1bb" => "alt_left_word",
                    b"\x1b[1;3C" | b"\x1bf" => "alt_right_word",
                    b"\x1b[1;5D" | b"\x1b[5D" => "ctrl_left",
                    b"\x1b[1;5C" | b"\x1b[5C" => "ctrl_right",
                    _ => "escape_other",
                };
                self.start = None;
                self.sequence.clear();
            } else {
                key.kind = match byte {
                    0x1b => {
                        self.start = Some(key);
                        self.sequence.push(byte);
                        continue;
                    }
                    0x08 | 0x7f => "backspace",
                    b'\r' | b'\n' => "enter",
                    b'\t' => "tab",
                    0x03 => "ctrl_c",
                    0x1a => "ctrl_z",
                    0x1c => "ctrl_backslash",
                    0x1d => "ctrl_bracket",
                    0x01 => "ctrl_a",
                    0x05 => "ctrl_e",
                    0x0c => "ctrl_l",
                    0x15 => "ctrl_u",
                    0x17 => "ctrl_w",
                    0x20..=0x7e => "text",
                    0xc2..=0xf4 => {
                        self.utf8_remaining = if byte < 0xe0 {
                            1
                        } else if byte < 0xf0 {
                            2
                        } else {
                            3
                        };
                        "unicode"
                    }
                    _ => "control",
                };
            }
            key.record(log, key.at, "key_read", "stdin", 0);
            keys.push(key);
        }
        keys
    }
}

/// Mirrors the prompt's pending edit order without retaining command text.
/// Only a matching shadow-screen state can confirm a remote edit.
#[derive(Default)]
pub(crate) struct KeyTrace {
    frame: u64,
    pending: VecDeque<Key>,
    ahead: Vec<Key>,
    confirmed: Vec<Key>,
    input: Vec<Key>,
    deferred: bool,
    no_change: bool,
    submission: Option<Key>,
    prompt_return: Option<Key>,
}

impl KeyTrace {
    pub fn reset(&mut self) {
        self.pending.clear();
        self.ahead.clear();
        self.confirmed.clear();
        self.input.clear();
        self.deferred = false;
        self.no_change = false;
        self.submission = None;
        self.prompt_return = None;
    }

    pub fn start_prompt(&mut self, pending: usize) {
        self.prompt_return = self.submission.take();
        self.pending.clear();
        if pending == self.ahead.len() {
            self.pending.extend(self.ahead.drain(..));
        }
        self.ahead.clear();
        self.deferred = pending > 0;
    }

    pub fn reconcile(&mut self, before: usize, after: usize) {
        if self.pending.len() == before && after <= before {
            self.confirmed.extend(self.pending.drain(..before - after));
        } else {
            self.pending.clear();
        }
    }

    pub fn input(&mut self, keys: Vec<Key>, before: usize, after: usize, ahead: Option<usize>) {
        if let Some(len) = ahead {
            for key in &keys {
                if key.kind == "enter" {
                    self.ahead.clear();
                } else if key.is_edit() && self.ahead.len() < len {
                    self.ahead.push(*key);
                }
            }
        } else {
            self.ahead.clear();
        }
        if self.pending.len() == before && after >= before {
            let edits = keys.iter().filter(|key| key.is_edit());
            if edits.clone().count() == after - before {
                self.pending.extend(edits.copied());
            }
        } else {
            self.pending.clear();
        }
        for key in &keys {
            if key.kind == "enter" && self.submission.is_none() {
                self.submission = Some(*key);
            }
        }
        self.no_change = before == after && keys.iter().all(|key| key.kind == "backspace");
        self.input = keys;
    }

    pub fn written(
        &mut self,
        log: &InputLog,
        at: Instant,
        local: bool,
        awaiting: bool,
        bytes: usize,
    ) {
        self.frame += 1;
        if let Some(key) = self.prompt_return.take() {
            key.record(log, at, "key_effect", "prompt_return", self.frame);
        }
        for key in self.confirmed.drain(..) {
            key.record(log, at, "key_echo", "matched", self.frame);
        }
        if self.deferred && !awaiting {
            if local {
                for key in &self.pending {
                    key.record(log, at, "key_action", "delayed_write", self.frame);
                    key.record(log, at, "key_display", "predicted_deferred", self.frame);
                }
            }
            self.deferred = false;
        }
        for key in self.input.drain(..) {
            let result = if key.kind == "enter" {
                "submit"
            } else if awaiting {
                "waiting_echo"
            } else if self
                .ahead
                .iter()
                .any(|k| k.batch == key.batch && k.offset == key.offset)
            {
                "waiting_prompt"
            } else if self.no_change && local {
                "no_change"
            } else if bytes == 0 {
                "no_write"
            } else if local && key.is_edit() {
                "local_write"
            } else {
                "remote_only"
            };
            key.record(log, at, "key_action", result, self.frame);
            if result == "local_write" {
                key.record(log, at, "key_display", "predicted", self.frame);
            }
        }
    }

    pub fn frame(&self) -> u64 {
        self.frame
    }
}
