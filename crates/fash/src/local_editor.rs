//! Opt-in local command editing. A draft is never sent from a replayed
//! prompt. Only an explicit submission or a shell editing shortcut sends it.

use crate::emulator::{append_sgr, CursorSnapshot, ShadowTerminal};
use std::io::Write;

const LIMIT: usize = 4096;
const QUERY: &[u8] = b"\x1b[99~";

#[derive(Default)]
struct Line {
    text: Vec<u8>,
    cursor: usize,
}

impl Line {
    fn left_word(&self) -> usize {
        let mut i = self.cursor;
        while i > 0 && !self.text[i - 1].is_ascii_alphanumeric() {
            i -= 1;
        }
        while i > 0 && self.text[i - 1].is_ascii_alphanumeric() {
            i -= 1;
        }
        i
    }

    fn right_word(&self) -> usize {
        let mut i = self.cursor;
        while i < self.text.len() && !self.text[i].is_ascii_alphanumeric() {
            i += 1;
        }
        while i < self.text.len() && self.text[i].is_ascii_alphanumeric() {
            i += 1;
        }
        i
    }

    fn transfer(&self, bracketed: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.text.is_empty() {
            if bracketed {
                out.extend_from_slice(b"\x1b[200~");
            }
            out.extend_from_slice(&self.text);
            if bracketed {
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
    restore: Vec<u8>,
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

    pub fn start(&mut self, terminal: &ShadowTerminal) {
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
                self.outbound = self.input(
                    &pending,
                    terminal
                        .mode()
                        .contains(alacritty_terminal::term::TermMode::BRACKETED_PASTE),
                );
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

    pub fn resize(&mut self, terminal: &ShadowTerminal) {
        if self.line.is_some() && !self.early {
            self.origin = terminal.visible_cursor();
            self.early = self.origin.is_none();
        }
    }

    pub fn disconnect(&mut self) {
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
                match self.sequence.as_slice() {
                    b"\x1b" | b"\x1b[" | b"\x1bO" | b"\x1b[1" | b"\x1b[1;" | b"\x1b[1;5"
                    | b"\x1b[3" | b"\x1b[4" | b"\x1b[1;3" => continue,
                    b"\x1b[D" | b"\x1bOD" => line.cursor = line.cursor.saturating_sub(1),
                    b"\x1b[C" | b"\x1bOC" => line.cursor = (line.cursor + 1).min(line.text.len()),
                    b"\x1b[H" | b"\x1bOH" | b"\x1b[1~" => line.cursor = 0,
                    b"\x1b[F" | b"\x1bOF" | b"\x1b[4~" => line.cursor = line.text.len(),
                    b"\x1bb" | b"\x1b[1;5D" | b"\x1b[1;3D" => line.cursor = line.left_word(),
                    b"\x1bf" | b"\x1b[1;5C" | b"\x1b[1;3C" => line.cursor = line.right_word(),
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
                    let mut out = line.transfer(bracketed);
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
                    let start = line.left_word();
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
        let mut out = line.transfer(bracketed);
        for _ in line.cursor..line.text.len() {
            out.extend_from_slice(b"\x1b[D");
        }
        out.extend_from_slice(action);
        // Never send a query into a running command or the middle of a paste.
        if matches!(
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
        ) {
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
        frame.append(&mut self.restore);
    }

    /// Draw a temporary overlay over blank prompt cells. The saved underlay
    /// is restored before the next authoritative write, resize or detach.
    pub fn paint(&mut self, terminal: &ShadowTerminal, frame: &mut Vec<u8>) {
        if !terminal.can_predict() {
            return;
        }
        let Some(base) = terminal.visible_cursor() else {
            return;
        };
        let cols = terminal.cols();
        let rows = terminal.rows();
        let mut hint = Vec::new();
        let next_draft = self.pending_prompt
            && self.submitted.is_some()
            && self.line.is_some()
            && !self.early
            && !self.queued;
        let (origin, text, cursor) = if next_draft {
            let Some(origin) = self.origin else {
                return;
            };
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
            return;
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
            return;
        };
        if text.is_empty() {
            return;
        }
        let capacity = (rows - origin.row) * cols - origin.col;
        let cursor = cursor.min(capacity.saturating_sub(1));
        let first = if cursor >= capacity {
            cursor + 1 - capacity
        } else {
            0
        };
        let visible = &text[first..text.len().min(first + capacity)];
        let pos = |i: usize| {
            (
                origin.row + (origin.col + i) / cols,
                (origin.col + i) % cols,
            )
        };
        let mut restore = Vec::new();
        let mut previous_style = None;
        let mut paint = Vec::new();
        append_sgr(&mut paint, &terminal.template_style());
        for (i, &byte) in visible.iter().enumerate() {
            let (row, col) = pos(i);
            let Some(cell) = terminal.underlay_cell(row, col) else {
                return;
            };
            if i == 0 || col == 0 {
                move_to(&mut paint, row, col);
                move_to(&mut restore, row, col);
            }
            paint.push(byte);
            if previous_style != Some(cell.style) {
                append_sgr(&mut restore, &cell.style);
                previous_style = Some(cell.style);
            }
            write!(&mut restore, "{}", cell.ch).unwrap();
        }
        let (row, col) = pos(cursor - first);
        if self.queued {
            move_to(&mut paint, base.row, base.col);
        } else {
            move_to(&mut paint, row, col);
        }
        append_sgr(&mut restore, &terminal.template_style());
        move_to(&mut restore, base.row, base.col);
        self.restore = restore;
        frame.extend(paint);
    }
}

fn move_to(out: &mut Vec<u8>, row: usize, col: usize) {
    write!(out, "\x1b[{};{}H", row + 1, col + 1).unwrap();
}
