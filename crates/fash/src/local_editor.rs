//! Opt-in local command editing. A draft is never sent from a replayed
//! prompt. Only an explicit submission or a shell editing shortcut sends it.

use crate::emulator::{append_sgr, CursorSnapshot, ShadowTerminal};
use std::io::Write;

const LIMIT: usize = 4096;
const QUERY: &[u8] = b"\x1b[99~";

enum ZshAction {
    KillForward,
    KillBackward,
    ShellOnly,
}

// Ordered to match scripts/fash.zsh. A binding can be previewed only when
// Zsh confirmed that it uses the corresponding built-in widget.
const ZSH_EDIT_KEYS: [(&[u8], ZshAction); 11] = [
    (b"\x1bd", ZshAction::KillForward),
    (b"\x1bD", ZshAction::KillForward),
    (b"\x1b[3;5~", ZshAction::KillForward),
    (b"\x1b[3;3~", ZshAction::KillForward),
    (b"\x1b\x7f", ZshAction::KillBackward),
    (b"\x1b\x08", ZshAction::KillBackward),
    (b"\x1bc", ZshAction::ShellOnly),
    (b"\x1bl", ZshAction::ShellOnly),
    (b"\x1bu", ZshAction::ShellOnly),
    (b"\x1bt", ZshAction::ShellOnly),
    (b"\x0c", ZshAction::ShellOnly),
];

struct ZshEditKeys {
    flags: Vec<u8>,
    word_chars: Vec<u8>,
}

fn partial_escape(bytes: &[u8]) -> bool {
    matches!(bytes, b"\x1b" | b"\x1b[" | b"\x1bO")
        || (bytes.starts_with(b"\x1b[")
            && bytes.len() < 32
            && bytes[2..].iter().all(|byte| (0x20..=0x3f).contains(byte)))
}

#[derive(Clone, Default)]
struct Line {
    text: Vec<u8>,
    cursor: usize,
}

struct Overlay {
    origin: CursorSnapshot,
    text: Vec<u8>,
    cursor: (usize, usize),
    restore: Vec<u8>,
}

impl Line {
    fn left_word(&self, word_chars: &[u8]) -> usize {
        let mut i = self.cursor;
        let is_word = |byte: u8| byte.is_ascii_alphanumeric() || word_chars.contains(&byte);
        while i > 0 && !is_word(self.text[i - 1]) {
            i -= 1;
        }
        while i > 0 && is_word(self.text[i - 1]) {
            i -= 1;
        }
        i
    }

    fn right_word(&self, word_chars: &[u8]) -> usize {
        let mut i = self.cursor;
        let is_word = |byte: u8| byte.is_ascii_alphanumeric() || word_chars.contains(&byte);
        while i < self.text.len() && !is_word(self.text[i]) {
            i += 1;
        }
        while i < self.text.len() && is_word(self.text[i]) {
            i += 1;
        }
        i
    }

    fn transfer(&self, bracketed: bool, zsh: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.text.is_empty() {
            if zsh {
                out.extend_from_slice(b"\x1b[98~");
            } else if bracketed {
                out.extend_from_slice(b"\x1b[200~");
            }
            out.extend_from_slice(&self.text);
            if zsh || bracketed {
                out.extend_from_slice(b"\x1b[201~");
            }
        }
        out
    }
}

#[derive(Default)]
pub(crate) struct Editor {
    line: Option<Line>,
    origin: Option<CursorSnapshot>,
    submitted: Option<Line>,
    pending_prompt: bool,
    passthrough: bool,
    handoff: bool,
    sequence: Vec<u8>,
    early: bool,
    queued: bool,
    buffered: Vec<u8>,
    outbound: Vec<u8>,
    saved: Option<Line>,
    overlay: Option<Overlay>,
    next_edit_keys: Option<ZshEditKeys>,
    edit_keys: Option<ZshEditKeys>,
    preview: Option<(CursorSnapshot, Line)>,
}

impl Editor {
    pub fn stats(&self) -> (usize, usize, usize) {
        let line = self.line.as_ref().or(self.submitted.as_ref());
        (
            line.map_or(0, |l| l.text.len()),
            line.map_or(0, |l| l.cursor),
            self.buffered.len(),
        )
    }

    pub fn active(&self) -> bool {
        self.line.is_some()
    }

    pub(crate) fn mode(&self) -> &'static str {
        if self.handoff {
            "shell_handoff"
        } else if self.pending_prompt {
            "waiting_next_prompt"
        } else if self.early {
            "draft"
        } else if self.active() {
            "local"
        } else {
            "remote"
        }
    }

    pub fn start(&mut self, terminal: &ShadowTerminal) {
        self.edit_keys = self.next_edit_keys.take();
        self.preview = None;
        self.submitted = None;
        self.pending_prompt = false;
        self.passthrough = false;
        self.queued = false;
        self.handoff = false;
        self.sequence.clear();
        self.origin = terminal.visible_cursor().filter(|_| terminal.can_predict());
        if self.origin.is_some() {
            self.line = Some(
                self.saved
                    .take()
                    .or_else(|| self.line.take())
                    .unwrap_or_default(),
            );
            self.early = false;
            if !self.buffered.is_empty() {
                let pending = std::mem::take(&mut self.buffered);
                let outbound = self.input(
                    &pending,
                    terminal
                        .mode()
                        .contains(alacritty_terminal::term::TermMode::BRACKETED_PASTE),
                );
                self.outbound.extend(outbound);
            }
        }
    }

    pub fn take_outbound(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.outbound)
    }

    pub fn begin_draft(&mut self) {
        if self.line.is_none() && !self.handoff {
            self.early = true;
            self.passthrough = false;
            self.line = Some(self.saved.take().unwrap_or_default());
            self.queued = false;
        }
    }

    pub fn returned(&mut self, text: Vec<u8>, cursor: usize) {
        if self.handoff {
            self.saved = Some(Line { text, cursor });
        }
    }

    pub fn keep_remote(&mut self) {
        if self.handoff {
            self.preview = None;
            self.handoff = false;
            self.queued = false;
            self.outbound.append(&mut self.buffered);
        }
    }

    pub fn set_next_edit_keys(&mut self, flags: Vec<u8>, word_chars: Vec<u8>) {
        self.next_edit_keys = (flags.len() == ZSH_EDIT_KEYS.len()
            && flags.iter().all(|flag| matches!(flag, b'0' | b'1'))
            && word_chars.len() <= 95)
            .then_some(ZshEditKeys { flags, word_chars });
    }

    pub fn previewing(&self) -> bool {
        self.preview.is_some()
    }

    pub fn resize(&mut self, terminal: &ShadowTerminal) {
        self.preview = None;
        if self.line.is_some() && !self.early {
            self.origin = terminal.visible_cursor();
            self.early = self.origin.is_none();
        }
    }

    pub fn disconnect(&mut self) {
        self.next_edit_keys = None;
        self.edit_keys = None;
        self.preview = None;
        self.saved = self.line.take().or_else(|| self.saved.take());
        self.buffered.clear();
        self.outbound.clear();
        self.submitted = None;
        self.pending_prompt = false;
        self.passthrough = false;
        self.origin = None;
        self.early = false;
        self.handoff = false;
        self.queued = false;
        self.sequence.clear();
    }

    pub fn cancel(&mut self) {
        self.preview = None;
        self.sequence.clear();
        self.queued = false;
        self.buffered.clear();
        if self.early {
            self.line = None;
            self.early = false;
        } else if self.active() {
            self.line = Some(Line::default());
        }
    }

    pub fn output(&mut self, terminal: &ShadowTerminal) {
        // Never cover output from the shell with a speculative deletion.
        self.preview = None;
        if !terminal.is_grounded() {
            return;
        }
        if let Some(origin) = self.origin {
            if !terminal.can_predict()
                || terminal
                    .cursor_point()
                    .is_none_or(|c| c.row != origin.row || c.col < origin.col)
            {
                self.submitted = None;
                self.origin = None;
                if self.pending_prompt {
                    self.pending_prompt = false;
                    self.passthrough = true;
                    self.saved = self.line.take().or_else(|| self.saved.take());
                }
                if !self.handoff && !self.buffered.is_empty() {
                    // A program is consuming input. Pass it through without
                    // displaying the buffered bytes on an unmarked screen.
                    self.outbound.append(&mut self.buffered);
                    self.queued = false;
                }
                if self.line.is_some() {
                    self.early = true;
                }
            }
        }
    }

    /// A partial escape sequence stays local until its final byte arrives.
    pub fn input(&mut self, data: &[u8], bracketed: bool) -> Vec<u8> {
        if self.passthrough {
            self.saved = None;
            return data.to_vec();
        }
        let Some(line) = &mut self.line else {
            if self.handoff || self.submitted.is_some() {
                self.queued = true;
                self.buffered.extend_from_slice(data);
                return Vec::new();
            }
            return data.to_vec();
        };
        for (i, &byte) in data.iter().enumerate() {
            if byte == 0x1b || !self.sequence.is_empty() {
                self.sequence.push(byte);
                if partial_escape(&self.sequence) {
                    continue;
                }
                match self.sequence.as_slice() {
                    b"\x1b[D" | b"\x1bOD" => line.cursor = line.cursor.saturating_sub(1),
                    b"\x1b[C" | b"\x1bOC" => line.cursor = (line.cursor + 1).min(line.text.len()),
                    b"\x1b[H" | b"\x1bOH" | b"\x1b[1~" => line.cursor = 0,
                    b"\x1b[F" | b"\x1bOF" | b"\x1b[4~" => line.cursor = line.text.len(),
                    b"\x1bb" | b"\x1b[5D" | b"\x1b[1;5D" | b"\x1b[1;3D" => {
                        line.cursor = line.left_word(&[]);
                    }
                    b"\x1bf" | b"\x1b[5C" | b"\x1b[1;5C" | b"\x1b[1;3C" => {
                        line.cursor = line.right_word(&[]);
                    }
                    b"\x1b[3~" => {
                        if line.cursor < line.text.len() {
                            line.text.remove(line.cursor);
                        }
                    }
                    _ => {
                        let action = std::mem::take(&mut self.sequence);
                        return self.handoff(&action, &data[i + 1..], bracketed);
                    }
                }
                self.sequence.clear();
                continue;
            }
            match byte {
                b'\r' | b'\n' => {
                    if self.early || self.pending_prompt {
                        return Vec::new();
                    }
                    let mut out = line.transfer(bracketed, self.edit_keys.is_some());
                    out.push(b'\r');
                    self.submitted = Some(std::mem::take(line));
                    self.pending_prompt = true;
                    self.queued = false;
                    if i + 1 < data.len() {
                        out.extend(self.input(&data[i + 1..], bracketed));
                    }
                    return out;
                }
                0x01 => line.cursor = 0,
                0x05 => line.cursor = line.text.len(),
                0x15 => {
                    line.text.drain(..line.cursor);
                    line.cursor = 0;
                }
                0x17 => {
                    let start = line.left_word(&[]);
                    line.text.drain(start..line.cursor);
                    line.cursor = start;
                }
                0x0b => line.text.truncate(line.cursor),
                0x08 | 0x7f => {
                    if line.cursor > 0 {
                        line.cursor -= 1;
                        line.text.remove(line.cursor);
                    }
                }
                b' '..=b'~' if line.text.len() < LIMIT => {
                    line.text.insert(line.cursor, byte);
                    line.cursor += 1;
                }
                _ => return self.handoff(&[byte], &data[i + 1..], bracketed),
            }
        }
        Vec::new()
    }

    fn handoff(&mut self, action: &[u8], tail: &[u8], bracketed: bool) -> Vec<u8> {
        if self.early {
            return Vec::new();
        }
        let line = self.line.take().unwrap();
        let mut out = line.transfer(bracketed, self.edit_keys.is_some());
        for _ in line.cursor..line.text.len() {
            out.extend_from_slice(b"\x1b[D");
        }
        out.extend_from_slice(action);
        let legacy_query = matches!(
            action,
            b"\t"
                | b"\x1b[A"
                | b"\x1b[B"
                | b"\x1bOA"
                | b"\x1bOB"
                | b"\x1bd"
                | b"\x1b\x7f"
                | b"\x14"
                | b"\x19"
                | b"\x1f"
        );
        // For advertised Zsh keys, honor the shell's actual bindings. Never
        // append the query after an unknown/custom action or inside a paste.
        let mut query = legacy_query;
        if let Some(keys) = &self.edit_keys {
            if let Some((index, (_, operation))) = ZSH_EDIT_KEYS
                .iter()
                .enumerate()
                .find(|(_, (sequence, _))| *sequence == action)
            {
                query = keys.flags[index] == b'1';
                if query {
                    let range = match operation {
                        ZshAction::KillForward => line.cursor..line.right_word(&keys.word_chars),
                        ZshAction::KillBackward => line.left_word(&keys.word_chars)..line.cursor,
                        ZshAction::ShellOnly => line.cursor..line.cursor,
                    };
                    if let Some(origin) = self.origin.filter(|_| !range.is_empty()) {
                        let mut edited = line.clone();
                        edited.cursor = range.start;
                        edited.text.drain(range);
                        self.preview = Some((origin, edited));
                    }
                }
            }
        }
        if query {
            out.extend_from_slice(QUERY);
            self.handoff = true;
            self.buffered.extend_from_slice(tail);
            self.queued = !tail.is_empty();
        } else {
            out.extend_from_slice(tail);
        }
        self.origin = None;
        out
    }

    pub fn withdraw(&mut self, frame: &mut Vec<u8>) {
        if let Some(mut overlay) = self.overlay.take() {
            frame.append(&mut overlay.restore);
        }
    }

    /// Update a temporary overlay, leaving unchanged cells in place on local
    /// edits. Authoritative writes, resize and detach restore the underlay first.
    pub fn paint(&mut self, terminal: &ShadowTerminal, frame: &mut Vec<u8>) {
        if self.update_overlay(terminal, frame).is_none() {
            self.withdraw(frame);
        }
    }

    fn update_overlay(&mut self, terminal: &ShadowTerminal, frame: &mut Vec<u8>) -> Option<()> {
        if !terminal.can_predict() {
            return None;
        }
        let base = terminal.visible_cursor()?;
        let cols = terminal.cols();
        let rows = terminal.rows();
        let mut hint = Vec::new();
        let next_draft = self.pending_prompt
            && self.submitted.is_some()
            && self.line.is_some()
            && !self.early
            && !self.queued;
        let (origin, text, cursor) = if next_draft {
            let origin = self.origin?;
            let submitted = &self.submitted.as_ref().unwrap().text;
            let draft = self.line.as_ref().unwrap();
            hint.extend_from_slice(submitted);
            let absolute = origin.col + hint.len();
            let next_row = absolute.div_ceil(cols) * cols;
            hint.resize(hint.len() + next_row.saturating_sub(absolute), b' ');
            let cursor = hint.len() + draft.cursor;
            hint.extend_from_slice(&draft.text);
            (origin, hint.as_slice(), cursor)
        } else if self.passthrough {
            return None;
        } else if let Some((origin, line)) = &self.preview {
            (*origin, line.text.as_slice(), line.cursor)
        } else if self.early || self.queued {
            let label = if self.early {
                "draft> "
            } else {
                "[input queued]"
            };
            hint.extend_from_slice(label.as_bytes());
            let mut cursor = hint.len();
            if let Some(line) = &self.line {
                cursor += line.cursor;
                hint.extend_from_slice(&line.text);
            }
            (
                CursorSnapshot {
                    row: rows - 1,
                    col: 0,
                },
                hint.as_slice(),
                cursor,
            )
        } else if let (Some(origin), Some(line)) =
            (self.origin, self.line.as_ref().or(self.submitted.as_ref()))
        {
            (origin, line.text.as_slice(), line.cursor)
        } else {
            return None;
        };
        if text.is_empty() {
            return None;
        }
        let capacity = (rows - origin.row) * cols - origin.col;
        let cursor = cursor.min(capacity.saturating_sub(1));
        let visible = &text[..text.len().min(capacity)];
        let pos = |i: usize| {
            (
                origin.row + (origin.col + i) / cols,
                (origin.col + i) % cols,
            )
        };
        let old = self.overlay.as_ref().filter(|old| old.origin == origin);
        let previous = old.map_or(&[][..], |old| old.text.as_slice());
        let unchanged = visible
            .iter()
            .zip(previous)
            .take_while(|(a, b)| a == b)
            .count();
        let mut restore = Vec::new();
        let mut previous_style = None;
        let mut paint = Vec::new();
        let style = terminal.template_style();
        for i in 0..visible.len().max(previous.len()) {
            let (row, col) = pos(i);
            let cell = terminal.underlay_cell(row, col)?;
            if let Some(&byte) = visible.get(i) {
                if i == 0 || col == 0 {
                    move_to(&mut restore, row, col);
                }
                if previous_style != Some(cell.style) {
                    append_sgr(&mut restore, &cell.style);
                    previous_style = Some(cell.style);
                }
                write!(&mut restore, "{}", cell.ch).unwrap();
                if i >= unchanged {
                    if i == unchanged {
                        append_sgr(&mut paint, &style);
                    }
                    if i == unchanged || col == 0 {
                        move_to(&mut paint, row, col);
                    }
                    paint.push(byte);
                }
            } else {
                move_to(&mut paint, row, col);
                append_sgr(&mut paint, &cell.style);
                write!(&mut paint, "{}", cell.ch).unwrap();
            }
        }
        let cursor = if self.queued {
            (base.row, base.col)
        } else {
            pos(cursor)
        };
        if !paint.is_empty() || old.is_none_or(|old| old.cursor != cursor) {
            if visible.len() < previous.len() {
                append_sgr(&mut paint, &style);
            }
            move_to(&mut paint, cursor.0, cursor.1);
        }
        append_sgr(&mut restore, &style);
        move_to(&mut restore, base.row, base.col);
        let text = visible.to_vec();
        if old.is_none() {
            self.withdraw(frame);
        }
        self.overlay = Some(Overlay {
            origin,
            text,
            cursor,
            restore,
        });
        frame.extend(paint);
        Some(())
    }
}

fn move_to(out: &mut Vec<u8>, row: usize, col: usize) {
    write!(out, "\x1b[{};{}H", row + 1, col + 1).unwrap();
}
