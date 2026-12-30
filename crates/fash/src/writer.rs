//! Serialized terminal output writer with a safe prediction overlay.
//!
//! Every byte written to the real terminal goes through this type. Raw PTY
//! output is passed through unchanged. The only extra bytes are temporary
//! predicted cells painted on top of the current cursor and immediately
//! restored (cells, cursor, and SGR) before any authoritative output is
//! written or the session ends. When not attached to a TTY the writer is a
//! plain passthrough.

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use crate::emulator::{
    append_restored_modes, append_sgr, CursorSnapshot, PromptSignal, RestoreCell, ShadowTerminal,
    SCREEN_RESET,
};
use crate::input_log::{InputLog, Key, KeyTrace, PlainEchoTrace};
use crate::local_editor::Editor;
use crate::predict::Predictor;
use crate::prompt::Prompt;

/// Local input larger than this is treated as paste/bulk input and is never
/// predicted.
const MAX_PREDICTION_INPUT: usize = 64;

/// Open an unbuffered handle to stdout so one screen update (withdraw,
/// authoritative bytes, and repaint) reaches the terminal as a single write
/// instead of being split by `Stdout`'s line buffering.
pub fn terminal_stdout() -> io::Result<Box<dyn Write>> {
    let stdout = io::stdout();
    match stdout.as_fd().try_clone_to_owned() {
        Ok(fd) => Ok(Box::new(File::from(fd))),
        Err(_) => Ok(Box::new(stdout)),
    }
}

#[derive(Debug)]
struct PaintedCell {
    col: usize,
    ch: char,
    orig: RestoreCell,
}

#[derive(Debug)]
struct Painted {
    base_col: usize,
    cursor_col: usize,
    start_col: usize,
    cells: Vec<PaintedCell>,
}

pub struct ScreenWriter<W: Write> {
    out: W,
    emulator: ShadowTerminal,
    log: InputLog,
    trace: KeyTrace,
    plain_echo: PlainEchoTrace,
    local_wait: Option<Key>,
    editor: Option<Editor>,
    predictor: Predictor,
    prompt: Option<Prompt>,
    integrated: bool,
    typed_ahead: Option<Vec<u8>>,
    interactive: bool,
    painted: Option<Painted>,
}

impl<W: Write> ScreenWriter<W> {
    pub fn new(out: W, cols: u16, rows: u16, interactive: bool) -> Self {
        Self {
            out,
            emulator: ShadowTerminal::new(cols, rows),
            log: InputLog::default(),
            trace: KeyTrace::default(),
            plain_echo: PlainEchoTrace::default(),
            local_wait: None,
            editor: None,
            predictor: Predictor::default(),
            prompt: None,
            integrated: false,
            typed_ahead: None,
            interactive,
            painted: None,
        }
    }

    pub(crate) fn set_input_log(&mut self, log: InputLog) {
        self.log = log;
    }

    pub(crate) fn enable_local_editor(&mut self) {
        self.editor = Some(Editor::default());
    }

    pub(crate) fn take_outbound(&mut self) -> Vec<u8> {
        self.editor
            .as_mut()
            .map_or_else(Vec::new, Editor::take_outbound)
    }

    pub(crate) fn editing_locally(&self) -> bool {
        self.editor.as_ref().is_some_and(Editor::active)
    }

    pub(crate) fn begin_draft(&mut self) -> io::Result<()> {
        let mut frame = Vec::new();
        self.append_withdraw(&mut frame);
        if let Some(editor) = &mut self.editor {
            editor.begin_draft();
        }
        self.append_paint(&mut frame);
        self.write_frame(&frame, "input", Instant::now()).map(drop)
    }

    pub(crate) fn cancel_draft(&mut self) -> io::Result<()> {
        let mut frame = Vec::new();
        self.append_withdraw(&mut frame);
        if let Some(editor) = &mut self.editor {
            editor.cancel();
        }
        self.append_paint(&mut frame);
        self.write_frame(&frame, "input", Instant::now()).map(drop)
    }

    pub(crate) fn edit_input(
        &mut self,
        data: Vec<u8>,
        now: Instant,
        keys: Vec<Key>,
    ) -> io::Result<Vec<u8>> {
        if self.editor.is_none() {
            if self.log.enabled() && !self.integrated {
                self.plain_echo.sent(&keys, &data, now);
            }
            self.local_input_with_keys(&data, now, keys)?;
            return Ok(data);
        }
        let mut frame = Vec::new();
        let editor = self.editor.as_mut().unwrap();
        let local = editor.active();
        let before_mode = editor.mode();
        let before = editor.stats();
        let out = editor.input(
            &data,
            self.emulator
                .mode()
                .contains(alacritty_terminal::term::TermMode::BRACKETED_PASTE),
        );
        let after = editor.stats();
        editor.paint(&self.emulator, &mut frame);
        let after_mode = editor.mode();
        let previewed = editor.previewing() && local && !frame.is_empty();
        let at = self.write_frame(&frame, "input", now)?;
        if self.log.enabled() {
            if !local && !out.is_empty() && out == data {
                self.plain_echo.sent(&keys, &out, at);
            } else if local || !out.is_empty() {
                self.plain_echo.clear();
            }
            if before_mode != after_mode {
                self.log.event_at(
                    at,
                    format_args!(
                        "event=editor_transition from={before_mode} to={after_mode} frame={}",
                        self.trace.frame()
                    ),
                );
                if matches!(after_mode, "shell_handoff" | "waiting_next_prompt") {
                    self.local_wait = keys.first().copied().filter(|_| keys.len() == 1);
                }
            }
        }
        let one_key = keys.len() == 1;
        for key in keys {
            let action = if after.2 > before.2 && out.is_empty() {
                "queued"
            } else if !local {
                "remote_only"
            } else if !out.is_empty() {
                "sent"
            } else if before == after {
                "no_change"
            } else if frame.is_empty() {
                "no_write"
            } else {
                "local_write"
            };
            key.record(&self.log, at, "key_action", action, self.trace.frame());
            if action == "local_write" {
                let result = if one_key { "local_edit" } else { "local_batch" };
                key.record(&self.log, at, "key_display", result, self.trace.frame());
            } else if previewed && one_key {
                key.record(
                    &self.log,
                    at,
                    "key_display",
                    "predicted_word_edit",
                    self.trace.frame(),
                );
            }
        }
        Ok(out)
    }

    pub fn inner(&self) -> &W {
        &self.out
    }

    pub fn is_interactive(&self) -> bool {
        self.interactive
    }

    /// Feed the QUIC connection's smoothed RTT into the predictor so
    /// prediction thresholds and expiry do not depend on echo-pairing under a
    /// fast typing cadence.
    pub fn set_network_rtt(&mut self, rtt: Duration) {
        if self.interactive {
            self.predictor.set_network_rtt(rtt);
        }
    }

    /// Replace the terminal contents with a self-contained cached snapshot
    /// and rebuild the shadow emulator from that exact byte stream.
    pub fn show_cached(&mut self, snapshot: &[u8]) -> io::Result<()> {
        if !self.interactive {
            return Ok(());
        }
        let mut frame = Vec::with_capacity(snapshot.len() + 64);
        self.append_withdraw(&mut frame);
        frame.extend_from_slice(snapshot);
        let cols = self.emulator.cols() as u16;
        let rows = self.emulator.rows() as u16;
        self.emulator = ShadowTerminal::new(cols, rows);
        self.emulator.feed(snapshot);
        self.reset_predictions();
        self.out.write_all(&frame)?;
        self.out.flush()
    }

    /// Clear the local screen and display a full session replay. Non-TTY
    /// writers emit the replay bytes verbatim without any control sequences.
    pub fn start_full_replay(&mut self, replay: &[u8], _now: Instant) -> io::Result<()> {
        self.full_replay(replay, false)
    }

    /// Like [`Self::start_full_replay`], but preserve the existing terminal
    /// input/reporting modes across the reset. Used when reconnecting to the
    /// same session and the replay ring has wrapped past earlier mode setup.
    pub fn resume_full_replay(&mut self, replay: &[u8], _now: Instant) -> io::Result<()> {
        self.full_replay(replay, true)
    }

    fn full_replay(&mut self, replay: &[u8], preserve_modes: bool) -> io::Result<()> {
        if !self.interactive {
            self.out.write_all(replay)?;
            return self.out.flush();
        }
        let mut prefix = SCREEN_RESET.to_vec();
        if preserve_modes {
            let mode = self.emulator.mode();
            let visible = self.emulator.visible_cursor().is_some();
            append_restored_modes(&mut prefix, mode, visible);
        }
        let mut frame = Vec::with_capacity(prefix.len() + replay.len() + 64);
        self.append_withdraw(&mut frame);
        frame.extend_from_slice(&prefix);
        frame.extend_from_slice(replay);
        let cols = self.emulator.cols() as u16;
        let rows = self.emulator.rows() as u16;
        self.emulator = ShadowTerminal::new(cols, rows);
        self.emulator.feed(&prefix);
        self.emulator.feed(replay);
        self.reset_predictions();
        self.out.write_all(&frame)?;
        self.out.flush()
    }

    fn reset_predictions(&mut self) {
        if let Some(editor) = &mut self.editor {
            editor.disconnect();
        }
        self.prompt = None;
        self.emulator.discard_prompt_signal();
        self.typed_ahead = None;
        self.trace.reset();
        self.plain_echo.clear();
        self.local_wait = None;
        self.predictor.clear();
    }

    /// Replayed markers describe past prompts. Never arm local editing from
    /// them, including a marker split between replay and live output.
    pub(crate) fn replay_delta(&mut self, bytes: &[u8], now: Instant) -> io::Result<()> {
        self.log
            .event(format_args!("event=replay_delta bytes={}", bytes.len()));
        self.write_authoritative(bytes, now)?;
        self.reset_predictions();
        Ok(())
    }

    /// Write authoritative output bytes from the live stream.
    pub fn write_authoritative(&mut self, bytes: &[u8], now: Instant) -> io::Result<()> {
        self.write_output(bytes, now, None).map(drop)
    }

    pub(crate) fn write_live_output(
        &mut self,
        bytes: &[u8],
        now: Instant,
        received_at: Instant,
    ) -> io::Result<Instant> {
        self.write_output(bytes, now, Some(received_at))
    }

    pub(crate) fn frame_number(&self) -> u64 {
        self.trace.frame()
    }

    fn write_output(
        &mut self,
        bytes: &[u8],
        now: Instant,
        received_at: Option<Instant>,
    ) -> io::Result<Instant> {
        if !self.interactive {
            self.out.write_all(bytes)?;
            self.out.flush()?;
            return Ok(Instant::now());
        }
        let plain_echo = received_at
            .filter(|_| self.log.enabled())
            .map(|at| self.plain_echo.received(bytes, at));
        // Compose withdraw + authoritative bytes + repaint into one terminal
        // write so partial echoes never flash an intermediate screen.
        let mut frame = Vec::with_capacity(bytes.len() + 128);
        self.append_withdraw(&mut frame);
        frame.extend_from_slice(bytes);
        let mut remaining = bytes;
        let mut key_effect = None;
        while !remaining.is_empty() {
            let (consumed, signal) = self.emulator.feed_live(remaining);
            remaining = &remaining[consumed..];
            match signal {
                Some(PromptSignal::EditKeys { flags, word_chars }) => {
                    if let Some(editor) = &mut self.editor {
                        editor.set_next_edit_keys(flags, word_chars);
                    }
                }
                Some(PromptSignal::LocalStart) if self.editor.is_some() => {
                    self.integrated = true;
                    self.plain_echo.clear();
                    let editor = self.editor.as_mut().unwrap();
                    if let Some(key) = self.local_wait.take() {
                        let result = if editor.mode() == "shell_handoff" {
                            "shell_reply"
                        } else {
                            "prompt_return"
                        };
                        key_effect = Some((key, result));
                    }
                    editor.start(&self.emulator);
                    self.log.event(format_args!("event=local_prompt"));
                }
                Some(PromptSignal::Ready { text, cursor }) => {
                    self.log
                        .event(format_args!("event=editor_reply result=line"));
                    if let Some(editor) = &mut self.editor {
                        editor.returned(text, cursor);
                    }
                }
                Some(PromptSignal::KeepRemote) => {
                    self.log
                        .event(format_args!("event=editor_reply result=remote"));
                    if let Some(editor) = &mut self.editor {
                        if let Some(key) = self.local_wait.take() {
                            key_effect = Some((key, "shell_reply"));
                        }
                        editor.keep_remote();
                    }
                }
                Some(PromptSignal::Start) if self.editor.is_some() => {}
                Some(PromptSignal::Start | PromptSignal::LocalStart) => self.start_prompt(now),
                Some(PromptSignal::Finish) => {
                    self.log.event(format_args!("event=prompt_finish"));
                    self.prompt = None;
                }
                None if self.editor.is_some() => {
                    self.editor.as_mut().unwrap().output(&self.emulator);
                }
                None if self.integrated => {
                    if let Some(prompt) = &mut self.prompt {
                        let before = prompt.pending_count();
                        if let Err(reason) = prompt.reconcile(&self.emulator) {
                            self.log.event(format_args!(
                                "event=editing_stopped source=output reason={reason}"
                            ));
                            self.prompt = None;
                        } else if self.log.enabled() {
                            self.trace.reconcile(before, prompt.pending_count());
                        }
                    }
                }
                None => {
                    self.predictor.output(&self.emulator, now);
                    if !self.emulator.can_predict() {
                        self.predictor.reset();
                    }
                }
            }
        }
        self.append_paint(&mut frame);
        let at = self.write_frame(&frame, "output", now)?;
        if let Some((key, result)) = key_effect {
            key.record(&self.log, at, "key_effect", result, self.trace.frame());
        }
        if let (Some(received_at), Some(keys)) = (received_at, plain_echo) {
            for key in keys {
                key.record(
                    &self.log,
                    received_at,
                    "key_echo",
                    "stream_match",
                    self.trace.frame(),
                );
                key.record(
                    &self.log,
                    at,
                    "key_display",
                    "stream_match",
                    self.trace.frame(),
                );
            }
        }
        Ok(at)
    }

    fn start_prompt(&mut self, now: Instant) {
        self.integrated = true;
        self.plain_echo.clear();
        self.predictor.reset();
        let ahead = self.typed_ahead.take().unwrap_or_default();
        self.prompt = match Prompt::start(&self.emulator).and_then(|mut prompt| {
            if !ahead.is_empty() {
                prompt.resume(&ahead, self.emulator.cols(), now)?;
            }
            Ok(prompt)
        }) {
            Ok(prompt) => {
                self.log.event(format_args!(
                    "event=prompt_start col={} row={} ahead_bytes={}",
                    prompt.origin.col,
                    prompt.origin.row,
                    ahead.len()
                ));
                Some(prompt)
            }
            Err(reason) => {
                self.log
                    .event(format_args!("event=prompt_skipped reason={reason}"));
                None
            }
        };
        if self.log.enabled() {
            self.trace
                .start_prompt(self.prompt.as_ref().map_or(0, Prompt::pending_count));
        }
    }

    /// Save a bounded draft only after Enter. Unsupported input invalidates
    /// it until the next submission. This never resends any keystrokes.
    fn capture_ahead(&mut self, data: &[u8]) {
        for &byte in data {
            if matches!(byte, b'\r' | b'\n') {
                self.typed_ahead = Some(Vec::new());
            } else if let Some(ahead) = &mut self.typed_ahead {
                if ahead.len() < MAX_PREDICTION_INPUT && matches!(byte, b' '..=b'~' | 0x08 | 0x7f) {
                    ahead.push(byte);
                } else {
                    self.typed_ahead = None;
                }
            }
        }
    }

    /// Record that input bytes were sent (or queued for sending) to the remote
    /// so the next output chunk can provide an RTT fallback sample.
    pub fn sent(&mut self, now: Instant) {
        if self.interactive {
            self.predictor.sent(now);
        }
    }

    /// Account for locally typed bytes (after the detach/signal splitter) and
    /// repaint the temporary prediction overlay.
    pub fn local_input(&mut self, data: &[u8], now: Instant) -> io::Result<()> {
        self.local_input_with_keys(data, now, Vec::new())
    }

    pub(crate) fn local_input_with_keys(
        &mut self,
        data: &[u8],
        now: Instant,
        keys: Vec<Key>,
    ) -> io::Result<()> {
        if !self.interactive || data.is_empty() {
            return Ok(());
        }
        let mut frame = Vec::with_capacity(128);
        let before = self.prompt.as_ref().map_or(0, Prompt::pending_count);
        let visible = self.painted.as_ref().map_or(0, |p| p.cells.len());
        self.append_withdraw(&mut frame);
        if self.integrated {
            if let Some(prompt) = &mut self.prompt {
                let result = if prompt.submitted() {
                    Ok(())
                } else if self.emulator.can_predict() {
                    prompt.input(data, self.emulator.cols(), now)
                } else {
                    Err("terminal_mode")
                };
                if let Err(reason) = result {
                    self.log.event(format_args!(
                        "event=editing_stopped source=input reason={reason}"
                    ));
                    self.prompt = None;
                }
            }
            self.capture_ahead(data);
        } else if data == [0x7f] || data == [0x08] {
            self.predictor.backspace();
        } else {
            let mut handled = false;
            let mut text: Option<&[u8]> = None;
            let mut enter = false;
            if let Some(prefix) = data
                .strip_suffix(b"\r")
                .or_else(|| data.strip_suffix(b"\n"))
            {
                if prefix.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
                    handled = true;
                    enter = true;
                    if !prefix.is_empty() {
                        text = Some(prefix);
                    }
                }
            } else if data.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
                handled = true;
                text = Some(data);
            }
            if handled {
                if let Some(text) = text {
                    if text.len() > MAX_PREDICTION_INPUT || !self.emulator.can_predict() {
                        self.predictor.interrupt();
                    } else if let Some(cursor) = self.emulator.visible_cursor() {
                        // All bytes are printable ASCII, so UTF-8 cannot fail.
                        let text = std::str::from_utf8(text).unwrap_or_default();
                        let cols = self.emulator.cols();
                        self.predictor.typed(text, cursor, cols, now);
                    } else {
                        self.predictor.interrupt();
                    }
                }
                if enter {
                    // Enter keeps the currently painted tail visible until its
                    // echo arrives instead of shrinking the line and regrowing.
                    self.predictor.submit_visible(visible);
                }
            } else {
                self.predictor.interrupt();
            }
        }
        if self.log.enabled() {
            self.trace.input(
                keys,
                before,
                self.prompt.as_ref().map_or(0, Prompt::pending_count),
                self.typed_ahead.as_ref().map(Vec::len),
            );
        }
        self.append_paint(&mut frame);
        self.write_frame(&frame, "input", now).map(drop)
    }

    fn write_frame(&mut self, frame: &[u8], source: &str, now: Instant) -> io::Result<Instant> {
        let write_start = Instant::now();
        self.out.write_all(frame)?;
        let flush_start = Instant::now();
        self.out.flush()?;
        let written_at = Instant::now();
        if !self.log.enabled() {
            return Ok(written_at);
        }
        let render_us = write_start.saturating_duration_since(now).as_micros();
        let write_us = flush_start.duration_since(write_start).as_micros();
        let flush_us = written_at.duration_since(flush_start).as_micros();
        let (len, cursor, pending) = if let Some(editor) = &self.editor {
            editor.stats()
        } else {
            self.prompt.as_ref().map_or((0, 0, 0), Prompt::stats)
        };
        let mode = if let Some(editor) = &self.editor {
            match editor.mode() {
                "remote" if !self.integrated => "waiting_live_prompt",
                mode => mode,
            }
        } else if self.prompt.is_some() {
            "prompt"
        } else if self.integrated {
            "remote"
        } else {
            self.predictor.status()
        };
        let painted = self.painted.as_ref().map_or(0, |p| p.cells.len());
        let awaiting = self.prompt.as_ref().is_some_and(Prompt::awaiting_echo);
        self.trace.written(
            &self.log,
            written_at,
            self.painted.is_some(),
            awaiting,
            frame.len(),
        );
        let frame_id = self.trace.frame();
        let paint_allowed = self.emulator.can_predict();
        self.log.event_at(written_at, format_args!(
            "event=frame frame={frame_id} source={source} mode={mode} awaiting_echo={awaiting} bytes={} painted={painted} line_len={len} cursor={cursor} pending={pending} grounded={} paint_allowed={paint_allowed} render_us={render_us} write_us={write_us} flush_us={flush_us} total_us={}",
            frame.len(), self.emulator.is_grounded(), written_at.saturating_duration_since(now).as_micros()
        ));
        Ok(written_at)
    }

    /// Control input, urgent signals, or detach prefixes withdraw predictions.
    pub fn interrupt_prediction(&mut self) -> io::Result<()> {
        if !self.interactive {
            return Ok(());
        }
        let mut frame = Vec::new();
        self.append_withdraw(&mut frame);
        self.log.event(format_args!("event=interrupt"));
        self.prompt = None;
        self.typed_ahead = None;
        self.trace.reset();
        self.plain_echo.clear();
        self.local_wait = None;
        self.predictor.interrupt();
        self.out.write_all(&frame)?;
        self.out.flush()
    }

    /// Deadline of the earliest pending prediction, if any.
    pub fn next_prediction_deadline(&self) -> Option<Instant> {
        if self.interactive {
            self.prompt
                .as_ref()
                .and_then(Prompt::deadline)
                .or_else(|| self.predictor.next_deadline())
        } else {
            None
        }
    }

    /// Withdraw predictions whose echo did not arrive before their deadline.
    /// Returns `true` when an overlay was removed.
    pub fn expire_prediction(&mut self, now: Instant) -> io::Result<bool> {
        if !self.interactive {
            return Ok(false);
        }
        if self
            .prompt
            .as_ref()
            .and_then(Prompt::deadline)
            .is_some_and(|d| now >= d)
        {
            self.prompt = None;
        } else if !self.predictor.expire(now) {
            return Ok(false);
        }
        self.log
            .event(format_args!("event=editing_stopped reason=timeout"));
        let mut frame = Vec::new();
        self.append_withdraw(&mut frame);
        self.out.write_all(&frame)?;
        self.out.flush()?;
        Ok(true)
    }

    /// Authoritative state changed (reconnect, replay, resize): drop all
    /// predicted state without waiting for remote redraw.
    pub fn clear_prediction(&mut self) -> io::Result<()> {
        if !self.interactive {
            return Ok(());
        }
        let mut frame = Vec::new();
        self.append_withdraw(&mut frame);
        self.reset_predictions();
        self.out.write_all(&frame)?;
        self.out.flush()
    }

    pub fn resize(&mut self, cols: u16, rows: u16) -> io::Result<()> {
        if !self.interactive {
            return Ok(());
        }
        let mut frame = Vec::new();
        self.append_withdraw(&mut frame);
        self.log
            .event(format_args!("event=resize cols={cols} rows={rows}"));
        self.emulator.resize(cols, rows);
        if let Some(editor) = &mut self.editor {
            editor.resize(&self.emulator);
            self.append_paint(&mut frame);
        } else {
            self.reset_predictions();
        }
        self.out.write_all(&frame)?;
        self.out.flush()
    }

    /// Render the visible screen as a self-contained ANSI snapshot, or `None`
    /// when snapshots are disabled or unsafe (alternate screen/history view).
    pub fn render_snapshot(&self) -> Option<Vec<u8>> {
        if !self.interactive || !self.emulator.can_save_snapshot() {
            return None;
        }
        Some(self.emulator.render_snapshot())
    }

    /// Remove any painted overlay and flush before detaching.
    pub fn finish(&mut self) -> io::Result<()> {
        if self.interactive {
            let mut frame = Vec::new();
            self.append_withdraw(&mut frame);
            self.reset_predictions();
            self.out.write_all(&frame)?;
            self.out.flush()?;
        }
        Ok(())
    }

    fn append_withdraw(&mut self, buf: &mut Vec<u8>) {
        if let Some(editor) = &mut self.editor {
            editor.withdraw(buf);
        }
        let Some(painted) = self.painted.take() else {
            return;
        };
        if painted.cells.is_empty() {
            append_move(buf, painted.cursor_col, painted.base_col);
            return;
        }
        append_move(buf, painted.cursor_col, painted.start_col);
        let mut cur = painted.start_col;
        for cell in &painted.cells {
            if cell.col > cur {
                append_move_right(buf, cell.col - cur);
            }
            append_sgr(buf, &cell.orig.style);
            let mut ch_buf = [0u8; 4];
            buf.extend_from_slice(cell.orig.ch.encode_utf8(&mut ch_buf).as_bytes());
            cur = cell.col + 1;
        }
        append_move(buf, cur, painted.base_col);
        append_sgr(buf, &self.emulator.template_style());
    }

    fn append_paint(&mut self, buf: &mut Vec<u8>) {
        if !self.interactive || self.painted.is_some() || !self.emulator.can_predict() {
            return;
        }
        if let Some(editor) = &mut self.editor {
            editor.paint(&self.emulator, buf);
            return;
        }
        if let Some(prompt) = &self.prompt {
            if let Some((text, cursor, width)) = prompt.overlay() {
                self.painted =
                    Self::paint_line(&self.emulator, buf, prompt.origin, text, cursor, width);
                if self.painted.is_none() {
                    self.log
                        .event(format_args!("event=overlay_skipped reason=unsafe_cell"));
                }
            }
            return;
        }
        let (predicted, _) = self.predictor.overlay();
        if predicted.is_empty() {
            return;
        }
        let Some(base) = self.emulator.visible_cursor() else {
            return;
        };
        let cols = self.emulator.cols();
        let mut cells = Vec::with_capacity(predicted.len());
        let mut previous_col: Option<usize> = None;
        for (row, col, ch) in predicted {
            // The overlay only supports contiguous horizontal painting on the
            // cursor's row, away from the right margin and over simple cells.
            if row != base.row || col < base.col || col + 1 >= cols {
                break;
            }
            if previous_col.is_some_and(|prev| col <= prev) {
                break;
            }
            let Some(orig) = self.emulator.underlay_cell(row, col) else {
                break;
            };
            cells.push(PaintedCell { col, ch, orig });
            previous_col = Some(col);
        }
        if cells.is_empty() {
            return;
        }

        let style = self.emulator.template_style();
        append_sgr(buf, &style);
        let mut cur = base.col;
        for cell in &cells {
            if cell.col > cur {
                append_move_right(buf, cell.col - cur);
            }
            let mut ch_buf = [0u8; 4];
            buf.extend_from_slice(cell.ch.encode_utf8(&mut ch_buf).as_bytes());
            cur = cell.col + 1;
        }
        self.painted = Some(Painted {
            base_col: base.col,
            start_col: base.col,
            cursor_col: cur,
            cells,
        });
    }

    fn paint_line(
        emulator: &ShadowTerminal,
        buf: &mut Vec<u8>,
        origin: CursorSnapshot,
        text: &[u8],
        cursor: usize,
        width: usize,
    ) -> Option<Painted> {
        let base = emulator.visible_cursor()?;
        let end = origin.col + width;
        // Only rewrite the changed suffix. Cursor-only edits need no cells.
        let start = (origin.col..end)
            .find(|&col| {
                let desired = text.get(col - origin.col).copied().unwrap_or(b' ') as char;
                emulator.live_char(origin.row, col) != Some(desired)
            })
            .unwrap_or(end);
        let mut cells = Vec::new();
        for col in start..end {
            let orig = emulator.underlay_cell(origin.row, col)?;
            let ch = text.get(col - origin.col).copied().unwrap_or(b' ') as char;
            cells.push(PaintedCell { col, ch, orig });
        }
        if cells.is_empty() {
            append_move(buf, base.col, cursor);
        } else {
            append_move(buf, base.col, start);
            append_sgr(buf, &emulator.template_style());
            buf.extend(cells.iter().map(|cell| cell.ch as u8));
            append_move(buf, end, cursor);
        }
        Some(Painted {
            base_col: base.col,
            start_col: start,
            cursor_col: cursor,
            cells,
        })
    }
}

fn append_move(buf: &mut Vec<u8>, from: usize, to: usize) {
    append_move_left(buf, from.saturating_sub(to));
    append_move_right(buf, to.saturating_sub(from));
}

fn append_move_right(buf: &mut Vec<u8>, amount: usize) {
    if amount > 0 {
        buf.extend_from_slice(format!("\x1b[{amount}C").as_bytes());
    }
}

fn append_move_left(buf: &mut Vec<u8>, amount: usize) {
    if amount > 0 {
        buf.extend_from_slice(format!("\x1b[{amount}D").as_bytes());
    }
}

impl<W: Write> Drop for ScreenWriter<W> {
    fn drop(&mut self) {
        if self.painted.is_some() || self.editor.is_some() {
            let mut frame = Vec::new();
            self.append_withdraw(&mut frame);
            let _ = self.out.write_all(&frame);
            let _ = self.out.flush();
        }
    }
}

/// Small helper for silent reconnect: work out whether the server's replay
/// tail continues exactly at the bytes the client already consumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayPlan {
    Empty,
    Delta { start: usize, end: usize },
    Full,
}

pub fn plan_replay(consumed: u64, replay_end: u64, replay_len: usize) -> ReplayPlan {
    let Ok(replay_end_usize) = usize::try_from(replay_end) else {
        return ReplayPlan::Full;
    };
    if replay_len > replay_end_usize {
        return ReplayPlan::Full;
    }
    let start = replay_end - replay_len as u64;
    if consumed < start || consumed > replay_end {
        return ReplayPlan::Full;
    }
    if consumed == replay_end {
        return ReplayPlan::Empty;
    }
    match (
        usize::try_from(consumed - start),
        usize::try_from(replay_end - consumed),
    ) {
        (Ok(delta_start), Ok(delta_len)) => ReplayPlan::Delta {
            start: delta_start,
            end: delta_start + delta_len,
        },
        _ => ReplayPlan::Full,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emulator::CursorSnapshot;

    use std::time::Duration;
    const RTT: Duration = Duration::from_millis(80);

    fn fresh(writer: &ScreenWriter<Vec<u8>>) -> ShadowTerminal {
        let mut emu = ShadowTerminal::new(20, 4);
        emu.feed(writer.inner());
        emu
    }

    fn assert_physical_matches(writer: &ScreenWriter<Vec<u8>>) {
        assert_eq!(
            fresh(writer).render_snapshot(),
            writer.emulator.render_snapshot(),
            "physical terminal diverged from shadow state"
        );
    }

    fn attach(writer: &mut ScreenWriter<Vec<u8>>, now: Instant) -> io::Result<()> {
        writer.start_full_replay(b"$ ", now)
    }

    #[test]
    fn non_tty_writer_is_plain_passthrough() {
        let now = Instant::now();
        let mut writer = ScreenWriter::new(Vec::new(), 20, 4, false);
        writer.start_full_replay(b"hello", now).unwrap();
        writer.local_input(b"x", now).unwrap();
        writer.write_authoritative(b" world", now).unwrap();
        writer.finish().unwrap();
        assert_eq!(writer.inner(), b"hello world");
    }

    #[test]
    fn raw_passthrough_is_preserved_with_interactive_writer() {
        let now = Instant::now();
        let mut writer = ScreenWriter::new(Vec::new(), 20, 4, true);
        writer.start_full_replay(b"$ ", now).unwrap();
        writer
            .write_authoritative(b"\x1b[32mok\x1b[0m\r\n", now)
            .unwrap();
        let physical = fresh(&writer);
        assert_eq!(
            physical.render_snapshot(),
            writer.emulator.render_snapshot()
        );
    }

    const MARKER: &[u8] = b"\x1b]777;fash;prompt\x07";

    fn prompt_writer() -> ScreenWriter<Vec<u8>> {
        let now = Instant::now();
        let mut writer = ScreenWriter::new(Vec::new(), 20, 4, true);
        attach(&mut writer, now).unwrap();
        for byte in MARKER {
            writer.write_authoritative(&[*byte], now).unwrap();
        }
        writer
    }

    fn check_line(writer: &ScreenWriter<Vec<u8>>, text: &str, cursor: usize) {
        let terminal = fresh(writer);
        assert_eq!(
            terminal.visible_cursor(),
            Some(CursorSnapshot {
                row: 0,
                col: cursor + 2
            })
        );
        for (i, ch) in text
            .chars()
            .chain(std::iter::repeat(' '))
            .take(17)
            .enumerate()
        {
            assert_eq!(terminal.live_char(0, 2 + i), Some(ch));
        }
    }

    const LOCAL_MARKER: &[u8] = b"\x1b]777;fash;local\x07";

    fn local_writer() -> ScreenWriter<Vec<u8>> {
        let mut writer = ScreenWriter::new(Vec::new(), 20, 4, true);
        writer.enable_local_editor();
        writer.start_full_replay(b"$ ", Instant::now()).unwrap();
        writer
            .write_authoritative(LOCAL_MARKER, Instant::now())
            .unwrap();
        writer
    }

    fn edit(writer: &mut ScreenWriter<Vec<u8>>, input: &[u8]) -> Vec<u8> {
        writer
            .edit_input(input.to_vec(), Instant::now(), Vec::new())
            .unwrap()
    }

    #[test]
    fn input_log_distinguishes_waiting_for_a_live_prompt_from_local_editing() {
        use crate::input_log::KeyDecoder;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("input.log");
        let file = crate::input_log::LogFile::create(&path).unwrap();
        let mut writer = ScreenWriter::new(Vec::new(), 20, 4, true);
        let log = file.log();
        writer.set_input_log(log.clone());
        writer.enable_local_editor();
        let now = Instant::now();
        writer.start_full_replay(LOCAL_MARKER, now).unwrap();
        assert_eq!(edit(&mut writer, b"x"), b"x");
        writer.write_authoritative(LOCAL_MARKER, now).unwrap();
        let mut decoder = KeyDecoder::default();
        let keys = decoder.read(&log, 2, now, b"x");
        assert!(writer
            .edit_input(b"x".to_vec(), now, keys)
            .unwrap()
            .is_empty());
        let keys = decoder.read(&log, 3, now, b"\r");
        assert_eq!(
            writer.edit_input(b"\r".to_vec(), now, keys).unwrap(),
            b"x\r"
        );
        writer.write_authoritative(LOCAL_MARKER, now).unwrap();
        file.finish().unwrap();

        let trace = std::fs::read_to_string(path).unwrap();
        assert!(trace.contains("source=input mode=waiting_live_prompt "));
        assert!(trace.contains("event=local_prompt"));
        assert!(trace.contains("source=input mode=local "));
        assert!(trace.contains("event=key_display id=2 offset=0 key=text result=local_edit"));
        assert!(trace.contains("event=key_effect id=3 offset=0 key=enter result=prompt_return"));
    }

    #[test]
    fn input_log_links_plain_echo_without_guessing_across_unrelated_output() {
        use crate::input_log::{KeyDecoder, LogFile};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("input.log");
        let file = LogFile::create(&path).unwrap();
        let log = file.log();
        let mut writer = ScreenWriter::new(Vec::new(), 20, 4, true);
        writer.enable_local_editor();
        writer.set_input_log(log.clone());
        let now = Instant::now();
        let mut decoder = KeyDecoder::default();
        let keys = decoder.read(&log, 1, now, b"abc");
        assert_eq!(
            writer.edit_input(b"abc".to_vec(), now, keys).unwrap(),
            b"abc"
        );
        // The output was queued before the current keys could have been sent.
        writer.write_live_output(b"a", now, now).unwrap();
        let received_at = Instant::now();
        writer
            .write_live_output(b"a", received_at, received_at)
            .unwrap();
        let received_at = Instant::now();
        writer
            .write_live_output(b"\x1b[0mbc", received_at, received_at)
            .unwrap();
        file.finish().unwrap();

        let trace = std::fs::read_to_string(path).unwrap();
        assert!(trace.contains("event=key_echo id=1 offset=0 key=text result=stream_match frame=3"));
        assert!(
            trace.contains("event=key_display id=1 offset=0 key=text result=stream_match frame=3")
        );
        assert!(!trace.contains("event=key_display id=1 offset=1"));
        assert!(!trace.contains("event=key_display id=1 offset=2"));
        assert!(!trace.contains("abc"));
        assert!(trace.contains("elapsed_ms="));
    }

    #[test]
    fn local_edits_wrap_and_only_submit_once() {
        let mut writer = local_writer();
        assert!(edit(&mut writer, b"echo abcdefghijklmnopqrstu").is_empty());
        assert_eq!(
            fresh(&writer).visible_cursor(),
            Some(CursorSnapshot { row: 1, col: 8 })
        );
        assert!(edit(&mut writer, b"\x01\x1bf\x1b[D\x7f").is_empty());
        assert_eq!(edit(&mut writer, b"\r"), b"eco abcdefghijklmnopqrstu\r");
        assert!(writer.take_outbound().is_empty());
        writer
            .write_authoritative(b"eco abcdefghijklmnopqrstu\r\n", Instant::now())
            .unwrap();
        assert_physical_matches(&writer);
        assert!(writer.take_outbound().is_empty());
    }

    #[test]
    fn local_edits_leave_the_unchanged_prefix_on_screen() {
        let mut writer = local_writer();
        assert!(edit(&mut writer, b"echo").is_empty());

        let start = writer.inner().len();
        assert!(edit(&mut writer, b" x").is_empty());
        let update = &writer.inner()[start..];
        assert!(update.windows(2).any(|bytes| bytes == b" x"));
        assert!(!update.windows(4).any(|bytes| bytes == b"echo"));
        check_line(&writer, "echo x", 6);

        let start = writer.inner().len();
        assert!(edit(&mut writer, b"\x1b[D").is_empty());
        assert_eq!(&writer.inner()[start..], b"\x1b[1;8H");
        check_line(&writer, "echo x", 5);

        assert!(edit(&mut writer, b"\x7f").is_empty());
        check_line(&writer, "echox", 4);
        writer.finish().unwrap();
        assert_physical_matches(&writer);
    }

    #[test]
    fn local_enter_moves_cursor_to_next_line_while_command_is_pending() {
        let mut writer = local_writer();
        assert!(edit(&mut writer, b"echo hi").is_empty());
        assert_eq!(edit(&mut writer, b"\r"), b"echo hi\r");

        // The line remains visible while the remote shell is processing it,
        // with the cursor already on the next row.
        assert_eq!(
            fresh(&writer).visible_cursor(),
            Some(CursorSnapshot { row: 1, col: 0 })
        );

        writer
            .write_authoritative(b"echo hi\r\n", Instant::now())
            .unwrap();
        assert_physical_matches(&writer);
    }

    #[test]
    fn local_editor_shows_next_command_before_the_current_output_finishes() {
        let mut writer = local_writer();
        assert!(edit(&mut writer, b"echo first").is_empty());
        assert_eq!(edit(&mut writer, b"\r"), b"echo first\r");
        assert!(edit(&mut writer, b"next").is_empty());
        let terminal = fresh(&writer);
        assert_eq!(
            terminal.visible_cursor(),
            Some(CursorSnapshot { row: 1, col: 4 })
        );
        for (index, ch) in "next".chars().enumerate() {
            assert_eq!(terminal.live_char(1, index), Some(ch));
        }

        // The draft is still local while command output arrives, then attaches
        // to the following live shell prompt with its text and cursor intact.
        writer
            .write_authoritative(b"echo first\r\nfirst\r\n$ ", Instant::now())
            .unwrap();
        writer
            .write_authoritative(LOCAL_MARKER, Instant::now())
            .unwrap();
        let terminal = fresh(&writer);
        assert_eq!(
            terminal.visible_cursor(),
            Some(CursorSnapshot { row: 2, col: 6 })
        );
        assert_eq!(terminal.live_char(2, 2), Some('n'));
    }

    #[test]
    fn local_handoff_restores_the_shell_cursor_and_queued_edits() {
        let mut writer = local_writer();
        assert!(edit(&mut writer, b"ec").is_empty());
        assert_eq!(edit(&mut writer, b"\t"), b"ec\t\x1b[99~");
        assert!(edit(&mut writer, b"X").is_empty());
        for byte in b"\x1b]777;fash;line;2;echo hi\x07" {
            writer
                .write_authoritative(&[*byte], Instant::now())
                .unwrap();
        }
        writer
            .write_authoritative(LOCAL_MARKER, Instant::now())
            .unwrap();
        check_line(&writer, "ecXho hi", 3);
        assert_eq!(edit(&mut writer, b"\r"), b"ecXho hi\r");
        assert!(writer.take_outbound().is_empty());
    }

    #[test]
    fn zsh_handoff_keeps_an_unsupported_line_in_the_shell() {
        let mut writer = local_writer();
        assert_eq!(edit(&mut writer, b"\tX"), b"\t\x1b[99~");
        assert!(edit(&mut writer, b"Y").is_empty());
        for byte in b"      \x1b]777;fash;remote\x07" {
            writer
                .write_authoritative(&[*byte], Instant::now())
                .unwrap();
        }
        assert!(!writer.editing_locally());
        assert_eq!(writer.take_outbound(), b"XY");
        assert!(writer.take_outbound().is_empty());
        assert_physical_matches(&writer);
        assert_eq!(edit(&mut writer, b"\r"), b"\r");
        writer
            .write_authoritative(b"\r\n$ \x1b]777;fash;local\x07", Instant::now())
            .unwrap();
        assert!(edit(&mut writer, b"next").is_empty());
    }

    #[test]
    fn zsh_word_delete_previews_with_shell_word_chars_and_reconciles() {
        let mut writer = local_writer();
        let now = Instant::now();
        for byte in b"\x1b]777;fash;keys;00100000000;/\x07\x1b]777;fash;local\x07" {
            writer.write_authoritative(&[*byte], now).unwrap();
        }
        assert!(edit(&mut writer, b"some/path tail\x01").is_empty());
        assert!(edit(&mut writer, b"\x1b[3;").is_empty());
        let mut expected = b"\x1b[98~some/path tail\x1b[201~".to_vec();
        expected.extend(b"\x1b[D".repeat(b"some/path tail".len()));
        expected.extend_from_slice(b"\x1b[3;5~\x1b[99~");
        assert_eq!(edit(&mut writer, b"5~"), expected);
        check_line(&writer, " tail", 0);

        // Zsh performed the real kill, so subsequent yank can use its ring.
        writer
            .write_authoritative(b"\x1b]777;fash;line;0; tail\x07\x1b]777;fash;keys;00100000000;/\x07\x1b]777;fash;local\x07", now)
            .unwrap();
        assert!(edit(&mut writer, b"X").is_empty());
        check_line(&writer, "X tail", 1);
    }

    #[test]
    fn zsh_backward_kill_previews_and_custom_bindings_get_no_query() {
        let mut writer = local_writer();
        let now = Instant::now();
        writer
            .write_authoritative(
                b"\x1b]777;fash;keys;00001000000;_\x07\x1b]777;fash;local\x07",
                now,
            )
            .unwrap();
        assert!(edit(&mut writer, b"echo one_two").is_empty());
        assert_eq!(
            edit(&mut writer, b"\x1b\x7f"),
            b"\x1b[98~echo one_two\x1b[201~\x1b\x7f\x1b[99~"
        );
        check_line(&writer, "echo ", 5);
        writer
            .write_authoritative(b"\x1b]777;fash;line;5;echo \x07\x1b]777;fash;keys;00000000000;_\x07\x1b]777;fash;local\x07", now)
            .unwrap();
        assert_eq!(
            edit(&mut writer, b"\x1b\x7fx"),
            b"\x1b[98~echo \x1b[201~\x1b\x7fx"
        );
        assert_eq!(edit(&mut writer, b"y"), b"y");
    }

    #[test]
    fn local_draft_is_preserved_but_never_retried_on_reconnect() {
        let mut writer = local_writer();
        assert!(edit(&mut writer, b"hello").is_empty());
        writer.resize(20, 4).unwrap();
        check_line(&writer, "hello", 5);
        writer.clear_prediction().unwrap();
        writer
            .start_full_replay(LOCAL_MARKER, Instant::now())
            .unwrap();
        assert!(!writer.editing_locally());
        assert!(writer.take_outbound().is_empty());
        writer.write_authoritative(b"$ ", Instant::now()).unwrap();
        writer
            .write_authoritative(LOCAL_MARKER, Instant::now())
            .unwrap();
        check_line(&writer, "hello", 5);
        assert_eq!(edit(&mut writer, b"\r"), b"hello\r");
        writer.clear_prediction().unwrap();
        writer.start_full_replay(b"$ ", Instant::now()).unwrap();
        writer
            .write_authoritative(LOCAL_MARKER, Instant::now())
            .unwrap();
        check_line(&writer, "", 0);
        assert!(writer.take_outbound().is_empty());
    }

    #[test]
    fn local_draft_requires_fresh_prompt_and_enter() {
        let mut writer = local_writer();
        assert_eq!(edit(&mut writer, b"run\r"), b"run\r");
        writer
            .write_authoritative(b"run\r\nPassword: ", Instant::now())
            .unwrap();
        assert_eq!(edit(&mut writer, b"secret\r"), b"secret\r");
        assert!(!writer.inner().windows(6).any(|w| w == b"secret"));
        writer.begin_draft().unwrap();
        assert!(edit(&mut writer, b"next\r").is_empty());
        writer
            .write_authoritative(b"\r\n$ ", Instant::now())
            .unwrap();
        writer
            .write_authoritative(LOCAL_MARKER, Instant::now())
            .unwrap();
        assert!(writer.take_outbound().is_empty());
        assert_eq!(edit(&mut writer, b"\r"), b"next\r");
    }

    #[test]
    fn key_trace_distinguishes_local_edits_from_echo_and_deferred_input() {
        use crate::input_log::{KeyDecoder, LogFile};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.log");
        let file = LogFile::create(&path).unwrap();
        let log = file.log();
        let mut writer = prompt_writer();
        writer.set_input_log(log.clone());
        let now = Instant::now();
        let mut decoder = KeyDecoder::default();
        let mut type_keys = |writer: &mut ScreenWriter<Vec<u8>>, id, data: &[u8]| {
            let keys = decoder.read(&log, id, now, data);
            writer.local_input_with_keys(data, now, keys).unwrap();
        };
        type_keys(&mut writer, 1, b"abc");
        writer.write_authoritative(b"abc", now).unwrap();
        type_keys(&mut writer, 2, b"\x1b[");
        type_keys(&mut writer, 3, b"D");
        writer.write_authoritative(b"\x08", now).unwrap();
        type_keys(&mut writer, 4, b"\r");
        type_keys(&mut writer, 5, b"xyz");
        writer.write_authoritative(b"\r\n$ ", now).unwrap();
        writer.write_authoritative(MARKER, now).unwrap();
        writer.write_authoritative(b"x", now).unwrap();
        writer.write_authoritative(b"yz", now).unwrap();
        type_keys(&mut writer, 6, b"\x1b[A");
        file.finish().unwrap();

        let trace = std::fs::read_to_string(path).unwrap();
        for line in [
            "event=key_read id=1 offset=2 key=text",
            "event=key_action id=1 offset=0 key=text result=local_write",
            "event=key_echo id=1 offset=2 key=text result=matched",
            "event=key_action id=2 offset=0 key=left result=local_write",
            "event=key_echo id=2 offset=0 key=left result=matched",
            "event=key_effect id=4 offset=0 key=enter result=prompt_return",
            "event=key_action id=5 offset=0 key=text result=waiting_prompt",
            "event=key_action id=5 offset=2 key=text result=delayed_write",
            "event=key_echo id=5 offset=2 key=text result=matched",
            "event=key_action id=6 offset=0 key=up",
        ] {
            assert!(trace.contains(line), "missing {line}");
        }
        assert!(!trace.contains("abc") && !trace.contains("xyz"));
    }

    #[test]
    fn input_log_reports_fallback_without_capturing_text() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("input.log");
        let file = crate::input_log::LogFile::create(&path).unwrap();
        let mut writer = prompt_writer();
        let now = Instant::now();
        writer.set_input_log(file.log());
        writer.local_input(b"hidden", now).unwrap();
        writer.write_authoritative(b"hidden", now).unwrap();
        writer.local_input(b"\t", now).unwrap();
        writer.local_input(b"secret", now).unwrap();
        writer.write_authoritative(b"remote-output", now).unwrap();
        file.finish().unwrap();

        let trace = std::fs::read_to_string(&path).unwrap();
        assert!(trace.contains("mode=prompt"));
        assert!(trace.contains("reason=unsupported_input"));
        assert!(trace.contains("mode=remote"));
        assert!(trace.contains("event=end dropped=0"));
        for text in ["hidden", "secret", "remote-output"] {
            assert!(!trace.contains(text));
        }
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(crate::input_log::LogFile::create(&path).is_err());
    }

    #[test]
    fn prompt_edits_are_visible_before_echo_and_survive_split_redraws() {
        let now = Instant::now();
        let mut writer = prompt_writer();
        writer.local_input(b"a", now).unwrap();
        check_line(&writer, "a", 1);
        writer.local_input(b"bc", now).unwrap();
        writer.write_authoritative(b"abc", now).unwrap();
        assert_physical_matches(&writer);
        for byte in b"\x1b[D" {
            writer.local_input(&[*byte], now).unwrap();
        }
        check_line(&writer, "abc", 2);
        writer.local_input(b"X", now).unwrap();
        check_line(&writer, "abXc", 3);
        for byte in b"\x08Xc\x08" {
            writer.write_authoritative(&[*byte], now).unwrap();
            check_line(&writer, "abXc", 3);
        }
        writer.local_input(b"\x7f", now).unwrap();
        check_line(&writer, "abc", 2);
        writer
            .write_authoritative(b"\x08\x1b[1Pc\x08", now)
            .unwrap();
        writer.local_input(b"\x1b[C\x7f", now).unwrap();
        check_line(&writer, "ab", 2);
        writer
            .write_authoritative(b"\x1b[C\x08\x1b[K", now)
            .unwrap();
        assert_physical_matches(&writer);
    }

    #[test]
    fn holding_backspace_past_empty_keeps_next_keys_local() {
        let now = Instant::now();
        let mut writer = prompt_writer();
        writer.local_input(b"abc", now).unwrap();
        writer.write_authoritative(b"abc", now).unwrap();
        for _ in 0..5 {
            writer.local_input(b"\x7f", now).unwrap();
        }
        check_line(&writer, "", 0);
        writer.local_input(b"xy", now).unwrap();
        check_line(&writer, "xy", 2);
        // Older deletion echoes can arrive after the replacement text.
        for _ in 0..3 {
            writer.write_authoritative(b"\x08\x1b[K", now).unwrap();
            check_line(&writer, "xy", 2);
        }
        writer.write_authoritative(b"\x07\x07xy", now).unwrap();
        assert_physical_matches(&writer);
    }

    #[test]
    fn rapid_deletes_cover_spaces_and_reconcile_split_arrow_echoes() {
        let now = Instant::now();
        let mut writer = prompt_writer();
        writer.local_input(b"a b", now).unwrap();
        writer.write_authoritative(b"a b", now).unwrap();
        writer.local_input(b"\x7f\x7f", now).unwrap();
        check_line(&writer, "a", 1);
        writer
            .write_authoritative(b"\x08\x1b[K\x08\x1b[K", now)
            .unwrap();
        writer.local_input(b"\x1b[D", now).unwrap();
        writer.write_authoritative(b"\x1b[", now).unwrap();
        writer.write_authoritative(b"D", now).unwrap();
        writer.local_input(b"b", now).unwrap();
        check_line(&writer, "ba", 1);
        writer.write_authoritative(b"ba\x08", now).unwrap();
        assert_physical_matches(&writer);
    }

    #[test]
    fn replay_split_marker_and_unconfirmed_typeahead_stay_hidden() {
        let now = Instant::now();
        let mut writer = prompt_writer();
        writer.clear_prediction().unwrap();
        writer.replay_delta(&MARKER[..8], now).unwrap();
        writer.write_authoritative(&MARKER[8..], now).unwrap();
        writer.local_input(b"x", now).unwrap();
        check_line(&writer, "", 0);

        let mut writer = prompt_writer();
        writer.local_input(b"ls\r", now).unwrap();
        writer.local_input(b"next", now).unwrap();
        writer.write_authoritative(b"ls\r\n$ ", now).unwrap();
        writer.write_authoritative(MARKER, now).unwrap();
        writer.local_input(b"x", now).unwrap();
        assert_physical_matches(&writer);
    }

    #[test]
    fn typed_ahead_recovers_after_a_matching_echo() {
        let now = Instant::now();
        for split in 0..=MARKER.len() {
            let mut writer = prompt_writer();
            writer.local_input(b"ls\r", now).unwrap();
            writer.local_input(b"abc", now).unwrap();
            writer.write_authoritative(b"ls\r\n$ ", now).unwrap();
            writer.write_authoritative(&MARKER[..split], now).unwrap();
            let mut tail = MARKER[split..].to_vec();
            tail.push(b'a');
            writer.write_authoritative(&tail, now).unwrap();
            let terminal = fresh(&writer);
            assert_eq!(
                terminal.visible_cursor(),
                Some(CursorSnapshot { row: 1, col: 5 })
            );
            assert_eq!(terminal.live_char(1, 4), Some('c'));
            writer.local_input(b"\x7f\x7f", now).unwrap();
            assert_eq!(
                fresh(&writer).visible_cursor(),
                Some(CursorSnapshot { row: 1, col: 3 })
            );
            writer
                .write_authoritative(b"bc\x08\x1b[K\x08\x1b[K", now)
                .unwrap();
            assert_physical_matches(&writer);
            writer.local_input(b"xy", now).unwrap();
            assert_eq!(
                fresh(&writer).visible_cursor(),
                Some(CursorSnapshot { row: 1, col: 5 })
            );
        }
    }

    #[test]
    fn unconfirmed_typeahead_is_never_revealed_by_a_marker_or_enter() {
        let now = Instant::now();
        let mut writer = prompt_writer();
        writer.local_input(b"run\r", now).unwrap();
        writer
            .write_authoritative(b"run\r\nPassword: ", now)
            .unwrap();
        writer.local_input(b"secret", now).unwrap();
        writer.write_authoritative(b"\r\n$ ", now).unwrap();
        writer.write_authoritative(MARKER, now).unwrap();
        writer.local_input(b"\r", now).unwrap();
        assert!(!writer.inner().windows(6).any(|w| w == b"secret"));
        assert_physical_matches(&writer);
    }

    #[test]
    fn typing_while_an_earlier_command_is_still_echoing_keeps_it_visible() {
        let now = Instant::now();
        let mut writer = prompt_writer();
        writer.local_input(b"ls\r", now).unwrap();
        writer.local_input(b"ab", now).unwrap();
        check_line(&writer, "ls", 2);
        writer.write_authoritative(b"ls\r\n$ ", now).unwrap();
        writer.write_authoritative(MARKER, now).unwrap();
        writer.write_authoritative(b"ab", now).unwrap();
        writer.local_input(b"c", now).unwrap();
        assert_eq!(fresh(&writer).live_char(1, 4), Some('c'));
        writer.write_authoritative(b"c", now).unwrap();
        assert_physical_matches(&writer);
    }

    #[test]
    fn prompt_submission_stops_at_enter_even_in_a_single_read() {
        let mut writer = prompt_writer();
        writer
            .local_input(b"cmd\rsecret\r", Instant::now())
            .unwrap();
        check_line(&writer, "", 0);
    }

    #[test]
    fn prompt_submission_holds_line_but_never_paints_password() {
        let now = Instant::now();
        let mut writer = prompt_writer();
        writer.local_input(b"ls\r", now).unwrap();
        check_line(&writer, "ls", 2);
        writer.write_authoritative(b"l", now).unwrap();
        check_line(&writer, "ls", 2);
        writer.write_authoritative(b"s\r\nPassword: ", now).unwrap();
        let start = writer.inner().len();
        writer.local_input(b"secret\r", now).unwrap();
        assert!(writer.inner()[start..].is_empty());
        writer.write_authoritative(b"\r\n$ ", now).unwrap();
        writer.write_authoritative(MARKER, now).unwrap();
        writer.local_input(b"a", now).unwrap();
        assert!(writer.inner().ends_with(b"a"));
    }

    #[test]
    fn replay_and_unsupported_edits_do_not_enable_first_key_prediction() {
        let now = Instant::now();
        let mut writer = prompt_writer();
        writer.clear_prediction().unwrap();
        writer.replay_delta(MARKER, now).unwrap();
        writer.local_input(b"x", now).unwrap();
        check_line(&writer, "", 0);
        for input in [
            &b"\t"[..],
            b"\x1b[A",
            b"\x1b[200~paste\x1b[201~",
            "é".as_bytes(),
        ] {
            let mut writer = prompt_writer();
            writer.local_input(input, now).unwrap();
            writer.local_input(b"x", now).unwrap();
            check_line(&writer, "", 0);
        }
    }

    #[test]
    fn prompt_disagreement_and_resize_restore_the_authoritative_screen() {
        let now = Instant::now();
        let mut writer = prompt_writer();
        writer.local_input(b"abc", now).unwrap();
        writer.write_authoritative(b"X", now).unwrap();
        assert_physical_matches(&writer);
        let mut writer = prompt_writer();
        writer.local_input(b"abc", now).unwrap();
        writer.resize(20, 4).unwrap();
        assert_physical_matches(&writer);
        writer.local_input(b"x", now).unwrap();
        check_line(&writer, "", 0);
    }

    #[test]
    fn enter_never_reveals_hidden_input() {
        let now = Instant::now();
        for chunks in [
            &[&b"secret\r"[..]][..],
            &[&b"sec"[..], &b"ret"[..], &b"\r"[..]],
        ] {
            let mut writer = ScreenWriter::new(Vec::new(), 20, 4, true);
            writer.set_network_rtt(RTT);
            writer.start_full_replay(b"Password: ", now).unwrap();
            let start = writer.inner().len();
            for chunk in chunks {
                writer.local_input(chunk, now).unwrap();
            }
            assert!(writer.inner()[start..].is_empty());
        }
    }

    #[test]
    fn prediction_paints_only_after_trust_and_restores_exactly() {
        let now = Instant::now();
        let mut writer = ScreenWriter::new(Vec::new(), 20, 4, true);
        attach(&mut writer, now).unwrap();

        // First character is not painted until the host echoes it.
        writer.local_input(b"l", now).unwrap();
        writer.sent(now);
        let before_prediction = writer.inner().len();
        writer.write_authoritative(b"l", now + RTT).unwrap();
        assert!(writer.inner().len() > before_prediction);

        // Next character is painted immediately after trust is earned.
        writer.local_input(b"s", now + RTT).unwrap();
        let painted = fresh(&writer);
        assert_eq!(painted.live_char(0, 3), Some('s'));
        assert_eq!(
            writer.emulator.visible_cursor(),
            Some(CursorSnapshot { row: 0, col: 3 })
        );

        // The authoritative echo withdraws the overlay first, then writes it.
        writer.write_authoritative(b"s", now + RTT * 2).unwrap();
        assert_physical_matches(&writer);
        assert_eq!(writer.emulator.live_char(0, 3), Some('s'));
        assert_eq!(
            writer.emulator.visible_cursor(),
            Some(CursorSnapshot { row: 0, col: 4 })
        );
        writer.finish().unwrap();
        assert_physical_matches(&writer);
    }

    #[test]
    fn prediction_restores_colored_underlay_and_cursor() {
        let now = Instant::now();
        let mut writer = ScreenWriter::new(Vec::new(), 20, 4, true);
        attach(&mut writer, now).unwrap();
        writer.local_input(b"a", now).unwrap();
        writer.sent(now);
        writer.write_authoritative(b"a", now + RTT).unwrap();
        // Move the cursor back over a styled cell while trust is still held.
        writer
            .write_authoritative(b"\r\x1b[31mred\x1b[0m\x1b[1;1H", now + RTT)
            .unwrap();
        writer.local_input(b"X", now + RTT).unwrap();
        // Authoritative output cancels the overlay and rewrites the cell.
        writer.write_authoritative(b"X", now + RTT * 2).unwrap();
        assert_physical_matches(&writer);
        writer.finish().unwrap();
        assert_physical_matches(&writer);
    }

    #[test]
    fn backspace_removes_only_predicted_cells() {
        let now = Instant::now();
        let mut writer = ScreenWriter::new(Vec::new(), 20, 4, true);
        attach(&mut writer, now).unwrap();
        writer.local_input(b"a", now).unwrap();
        writer.sent(now);
        writer.write_authoritative(b"a", now + RTT).unwrap();
        writer.local_input(b"bc", now + RTT).unwrap();
        writer.local_input(b"\x7f", now + RTT).unwrap();
        let shown = fresh(&writer);
        assert_eq!(shown.live_char(0, 3), Some('b'));
        assert_eq!(shown.live_char(0, 4), Some(' '));
        writer.write_authoritative(b"b", now + RTT * 2).unwrap();
        assert_physical_matches(&writer);
    }

    #[test]
    fn alt_screen_and_insert_mode_never_paint_predictions() {
        let now = Instant::now();
        let mut writer = ScreenWriter::new(Vec::new(), 20, 4, true);
        attach(&mut writer, now).unwrap();
        writer.local_input(b"a", now).unwrap();
        writer.sent(now);
        writer.write_authoritative(b"a", now + RTT).unwrap();

        writer
            .write_authoritative(b"\x1b[?1049h", now + RTT)
            .unwrap();
        let before = writer.inner().len();
        writer.local_input(b"x", now + RTT).unwrap();
        assert_eq!(writer.inner().len(), before, "alt screen must not paint");

        writer
            .write_authoritative(b"\x1b[?1049l\x1b[4h", now + RTT)
            .unwrap();
        let before = writer.inner().len();
        writer.local_input(b"y", now + RTT).unwrap();
        assert_eq!(writer.inner().len(), before, "insert mode must not paint");
    }

    #[test]
    fn paste_and_control_input_drop_predictions() {
        let now = Instant::now();
        let mut writer = ScreenWriter::new(Vec::new(), 20, 4, true);
        attach(&mut writer, now).unwrap();
        writer.local_input(b"a", now).unwrap();
        writer.sent(now);
        writer.write_authoritative(b"a", now + RTT).unwrap();
        writer
            .local_input(&b"x".repeat(MAX_PREDICTION_INPUT + 1), now + RTT)
            .unwrap();
        let before = writer.inner().len();
        writer.local_input(b"q", now + RTT).unwrap();
        assert_eq!(
            writer.inner().len(),
            before,
            "trust must be gone after bulk input"
        );
        writer.interrupt_prediction().unwrap();
        assert_physical_matches(&writer);
    }

    #[test]
    fn insert_mode_never_paints_predictions() {
        let now = Instant::now();
        let mut writer = ScreenWriter::new(Vec::new(), 20, 4, true);
        attach(&mut writer, now).unwrap();
        writer.local_input(b"a", now).unwrap();
        writer.sent(now);
        writer.write_authoritative(b"a", now + RTT).unwrap();

        writer.write_authoritative(b"\x1b[4h", now + RTT).unwrap();
        assert!(!writer.emulator.can_predict());
        let before = writer.inner().len();
        writer.local_input(b"x", now + RTT).unwrap();
        assert_eq!(writer.inner().len(), before, "insert mode must not paint");
        assert_physical_matches(&writer);
    }

    #[test]
    fn cached_snapshot_plus_delta_matches_uninterrupted_output() {
        let now = Instant::now();
        let initial = b"$ printf '\x1b[32mgreen\x1b[0m'\r\ngreen\r\n$ ";
        let delta = b"echo ok\r\nok\r\n$ ";

        let mut direct = ScreenWriter::new(Vec::new(), 20, 4, true);
        direct.start_full_replay(initial, now).unwrap();
        let snapshot = direct.render_snapshot().unwrap();
        direct.write_authoritative(delta, now).unwrap();

        let mut restored = ScreenWriter::new(Vec::new(), 20, 4, true);
        restored.show_cached(&snapshot).unwrap();
        restored.write_authoritative(delta, now).unwrap();

        assert_eq!(
            restored.emulator.render_snapshot(),
            direct.emulator.render_snapshot()
        );
        assert_physical_matches(&restored);
    }

    #[test]
    fn resume_full_replay_preserves_modes_and_matches_physical_state() {
        let now = Instant::now();
        let mut writer = ScreenWriter::new(Vec::new(), 20, 4, true);
        attach(&mut writer, now).unwrap();
        writer
            .write_authoritative(
                b"\x1b[?1h\x1b=\x1b[?2004h\x1b[?1002h\x1b[?1006h\x1b[?1004h\x1b[20h\x1b[2J\x1b[H$ run",
                now,
            )
            .unwrap();
        let expected = writer.emulator.mode();
        assert!(expected.contains(alacritty_terminal::term::TermMode::APP_CURSOR));
        assert!(expected.contains(alacritty_terminal::term::TermMode::BRACKETED_PASTE));

        // The replay ring starts in the middle of the session and has no mode
        // setup; reconnect must preserve the active modes across SCREEN_RESET.
        writer
            .resume_full_replay(b"\x1b[2J\x1b[H$ ok", now)
            .unwrap();
        assert_eq!(writer.emulator.mode(), expected);
        assert_eq!(writer.emulator.live_char(0, 2), Some('o'));
        assert_eq!(writer.emulator.live_char(0, 3), Some('k'));
        assert_physical_matches(&writer);
    }

    #[test]
    fn partial_escape_blocks_prediction_until_stream_recovers() {
        let now = Instant::now();
        let mut writer = ScreenWriter::new(Vec::new(), 20, 4, true);
        attach(&mut writer, now).unwrap();
        writer.local_input(b"a", now).unwrap();
        writer.sent(now);
        writer.write_authoritative(b"a", now + RTT).unwrap();

        // Authoritative output ends mid-CSI: no predicted byte may be injected
        // into that escape sequence.
        writer.write_authoritative(b"\x1b[32", now + RTT).unwrap();
        assert!(!writer.emulator.can_predict());
        let before = writer.inner().len();
        writer.local_input(b"x", now + RTT).unwrap();
        assert_eq!(writer.inner().len(), before);
        writer.write_authoritative(b"mgreen", now + RTT).unwrap();
        assert!(writer.emulator.can_predict());
        assert_physical_matches(&writer);

        // Split OSC strings are also unsafe until terminated.
        writer
            .write_authoritative(b"\x1b]0;title", now + RTT)
            .unwrap();
        assert!(!writer.emulator.can_predict());
        let before = writer.inner().len();
        writer.local_input(b"y", now + RTT).unwrap();
        assert_eq!(writer.inner().len(), before);
        writer.write_authoritative(b"\x07", now + RTT).unwrap();
        assert!(writer.emulator.can_predict());
        assert_physical_matches(&writer);
    }

    #[test]
    fn cached_snapshot_full_replay_preserves_modes() {
        let now = Instant::now();
        let mut source = ScreenWriter::new(Vec::new(), 20, 4, true);
        source
            .start_full_replay(b"\x1b[?1h\x1b[?2004h\x1b[?1002h\x1b[?1006h$ prompt", now)
            .unwrap();
        let expected = source.emulator.mode();
        let snapshot = source.render_snapshot().unwrap();

        let mut restored = ScreenWriter::new(Vec::new(), 20, 4, true);
        restored.show_cached(&snapshot).unwrap();
        assert_eq!(restored.emulator.mode(), expected);
        restored
            .resume_full_replay(b"\x1b[2J\x1b[H$ prompt again", now)
            .unwrap();
        assert_eq!(restored.emulator.mode(), expected);
        assert_physical_matches(&restored);
    }

    #[test]
    fn cached_snapshot_display_restores_shadow_state() {
        let now = Instant::now();
        let mut source = ScreenWriter::new(Vec::new(), 20, 4, true);
        source
            .start_full_replay(b"$ printf hi\r\nhi\r\n$\x1b[32m ", now)
            .unwrap();
        let snapshot = source.render_snapshot().unwrap();

        let mut restored = ScreenWriter::new(Vec::new(), 20, 4, true);
        restored.show_cached(&snapshot).unwrap();
        assert_eq!(
            restored.emulator.render_snapshot(),
            source.emulator.render_snapshot()
        );
        restored.write_authoritative(b"ls\x1b[0m", now).unwrap();
        assert_physical_matches(&restored);
    }

    #[test]
    fn pending_predictions_expire_and_withdraw() {
        let now = Instant::now();
        let mut writer = ScreenWriter::new(Vec::new(), 20, 4, true);
        attach(&mut writer, now).unwrap();
        writer.local_input(b"a", now).unwrap();
        writer.sent(now);
        writer.write_authoritative(b"a", now + RTT).unwrap();
        writer.local_input(b"x", now + RTT).unwrap();
        let painted = fresh(&writer);
        assert_eq!(painted.live_char(0, 3), Some('x'));
        let deadline = writer.next_prediction_deadline().expect("pending deadline");
        assert!(!writer.expire_prediction(deadline).unwrap());
        // Just past the deadline the overlay must be withdrawn completely.
        assert!(writer
            .expire_prediction(deadline + Duration::from_millis(1))
            .unwrap());
        assert_physical_matches(&writer);
        assert!(writer.next_prediction_deadline().is_none());
    }

    #[test]
    fn replay_plan_handles_offsets_and_discontinuities() {
        assert_eq!(plan_replay(10, 10, 8), ReplayPlan::Empty);
        assert_eq!(
            plan_replay(10, 15, 10),
            ReplayPlan::Delta { start: 5, end: 10 }
        );
        // The ring wrapped past what this client consumed.
        assert_eq!(plan_replay(2, 20, 10), ReplayPlan::Full);
        // Impossible/inconsistent offsets fail closed to a full replay.
        assert_eq!(plan_replay(21, 20, 10), ReplayPlan::Full);
        assert_eq!(plan_replay(0, 5, 9), ReplayPlan::Full);
    }

    fn row_string(emulator: &ShadowTerminal, row: usize) -> String {
        (0..emulator.cols())
            .map(|col| emulator.live_char(row, col).unwrap_or(' '))
            .collect::<String>()
            .trim_end()
            .to_string()
    }

    #[test]
    fn enter_never_hides_unconfirmed_predicted_tail() {
        let now = Instant::now();
        let mut writer = ScreenWriter::new(Vec::new(), 20, 4, true);
        attach(&mut writer, now).unwrap();
        writer.local_input(b"c", now).unwrap();
        writer.sent(now);
        writer.write_authoritative(b"c", now + RTT).unwrap();

        writer.local_input(b"lear", now + RTT).unwrap();
        assert_eq!(row_string(&fresh(&writer), 0), "$ clear");
        // Partial echo must leave the unconfirmed tail painted.
        writer.write_authoritative(b"le", now + RTT * 2).unwrap();
        assert_eq!(row_string(&fresh(&writer), 0), "$ clear");
        // Pressing Enter must not shrink the line before the echo arrives.
        writer.local_input(b"\r", now + RTT * 2).unwrap();
        assert_eq!(row_string(&fresh(&writer), 0), "$ clear");

        writer
            .write_authoritative(b"ar\r\n", now + RTT * 3)
            .unwrap();
        assert_eq!(row_string(&fresh(&writer), 0), "$ clear");
        assert_physical_matches(&writer);
        writer.finish().unwrap();
        assert_physical_matches(&writer);
    }

    #[test]
    fn prediction_survives_old_short_deadline_and_network_rtt() {
        let now = Instant::now();
        let mut writer = ScreenWriter::new(Vec::new(), 20, 4, true);
        attach(&mut writer, now).unwrap();
        writer.set_network_rtt(Duration::from_millis(200));
        writer.local_input(b"a", now).unwrap();
        writer.sent(now);
        writer.write_authoritative(b"a", now + RTT).unwrap();
        writer.local_input(b"bc", now + RTT).unwrap();
        // Old deadline was 2*RTT+150ms (~310ms); a transient 300ms echo
        // delay must not withdraw the tail now.
        assert!(!writer
            .expire_prediction(now + RTT + Duration::from_millis(300))
            .unwrap());
        assert_eq!(row_string(&fresh(&writer), 0), "$ abc");
        writer.write_authoritative(b"bc", now + RTT * 2).unwrap();
        assert_physical_matches(&writer);
    }

    #[test]
    fn each_screen_update_is_written_as_one_chunk() {
        #[derive(Default)]
        struct CountingWriter {
            writes: usize,
            flushes: usize,
            bytes: Vec<u8>,
        }
        impl Write for CountingWriter {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.writes += 1;
                self.bytes.extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                self.flushes += 1;
                Ok(())
            }
        }

        let now = Instant::now();
        let mut writer = ScreenWriter::new(CountingWriter::default(), 20, 4, true);
        writer.start_full_replay(b"$ ", now).unwrap();
        writer.local_input(b"a", now).unwrap();
        writer.sent(now);
        writer.write_authoritative(b"a", now + RTT).unwrap();

        let before = writer.inner().writes;
        writer.local_input(b"bc", now + RTT).unwrap();
        assert_eq!(writer.inner().writes, before + 1);
        let before = writer.inner().writes;
        writer.write_authoritative(b"b", now + RTT * 2).unwrap();
        assert_eq!(writer.inner().writes, before + 1);
        assert!(writer.inner().flushes > 0);
    }
}
