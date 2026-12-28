//! Local editing at a shell-marked prompt. The PTY still receives the original
//! keystrokes. Only the display is speculative.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::emulator::{CursorSnapshot, ShadowTerminal};

#[derive(Clone, Default)]
struct Line {
    text: Vec<u8>,
    cursor: usize,
}

pub(crate) struct Prompt {
    pub origin: CursorSnapshot,
    confirmed: Line,
    pending: VecDeque<Line>,
    submitted: bool,
    arrow: Vec<u8>,
    deadline: Option<Instant>,
}

impl Prompt {
    pub fn start(terminal: &ShadowTerminal) -> Option<Self> {
        let origin = terminal.visible_cursor()?;
        if !terminal.can_predict() || !Self::blank_tail(terminal, origin, 0) {
            return None;
        }
        Some(Self {
            origin,
            confirmed: Line::default(),
            pending: VecDeque::new(),
            submitted: false,
            arrow: Vec::new(),
            deadline: None,
        })
    }

    fn blank_tail(terminal: &ShadowTerminal, origin: CursorSnapshot, len: usize) -> bool {
        (origin.col + len..terminal.cols())
            .all(|col| terminal.live_char(origin.row, col) == Some(' '))
    }

    fn current(&self) -> &Line {
        self.pending.back().unwrap_or(&self.confirmed)
    }

    /// Include cells deleted since the last confirmation, even when the old
    /// suffix contains spaces. These cells need a temporary blank overlay.
    pub fn overlay(&self) -> Option<(&[u8], usize, usize)> {
        let line = self.pending.back()?;
        Some((&line.text, self.origin.col + line.cursor, self.width()))
    }

    fn width(&self) -> usize {
        self.pending
            .iter()
            .chain([&self.confirmed])
            .map(|line| line.text.len())
            .max()
            .unwrap_or_default()
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Return false on an unsupported edit. The original bytes are forwarded
    /// by the client even when local editing is abandoned.
    pub fn input(&mut self, data: &[u8], cols: usize, now: Instant) -> bool {
        if self.submitted || data.len() > 64 {
            return false;
        }
        for (index, &byte) in data.iter().enumerate() {
            if self.pending.len() >= 256 {
                return false;
            }
            let mut line = self.current().clone();
            if !self.arrow.is_empty() || byte == 0x1b {
                self.arrow.push(byte);
                match self.arrow.as_slice() {
                    b"\x1b" | b"\x1b[" | b"\x1bO" => continue,
                    b"\x1b[D" | b"\x1bOD" if line.cursor > 0 => line.cursor -= 1,
                    b"\x1b[C" | b"\x1bOC" if line.cursor < line.text.len() => line.cursor += 1,
                    _ => return false,
                }
                self.arrow.clear();
            } else {
                match byte {
                    b'\r' | b'\n' => {
                        self.submitted = true;
                        return index + 1 == data.len();
                    }
                    0x08 | 0x7f if line.cursor > 0 => {
                        line.cursor -= 1;
                        line.text.remove(line.cursor);
                    }
                    b' '..=b'~' if self.origin.col + line.text.len() + 1 < cols => {
                        line.text.insert(line.cursor, byte);
                        line.cursor += 1;
                    }
                    _ => return false,
                }
            }
            self.pending.push_back(line);
            self.deadline = Some(now + Duration::from_secs(2));
        }
        true
    }

    fn matches(&self, terminal: &ShadowTerminal, cursor: CursorSnapshot, line: &Line) -> bool {
        cursor.col == self.origin.col + line.cursor
            && line.text.iter().enumerate().all(|(i, &byte)| {
                terminal.live_char(cursor.row, self.origin.col + i) == Some(byte as char)
            })
            && Self::blank_tail(terminal, self.origin, line.text.len())
    }

    /// Shells can coalesce multiple edits into a single redraw. Confirm the
    /// latest matching state and keep any later edits visible.
    pub fn reconcile(&mut self, terminal: &ShadowTerminal) -> bool {
        let Some(cursor) = terminal.visible_cursor() else {
            return false;
        };
        if !terminal.is_grounded() {
            // No overlay is emitted inside an escape sequence. Check the
            // resulting screen once the sequence has finished.
            return true;
        }
        if !terminal.can_predict() || cursor.row != self.origin.row || cursor.col < self.origin.col
        {
            return false;
        }
        if let Some(index) = self
            .pending
            .iter()
            .rposition(|line| self.matches(terminal, cursor, line))
        {
            self.confirmed = self.pending.drain(..=index).next_back().unwrap();
            if self.pending.is_empty() {
                self.deadline = None;
            }
            return true;
        }
        if self.matches(terminal, cursor, &self.confirmed) {
            return true;
        }
        // An insertion/deletion may be split across reads. Allow intermediate
        // states only inside the edited region and with expected characters.
        let width = self.width();
        if self.pending.is_empty()
            || cursor.col > self.origin.col + width
            || !Self::blank_tail(terminal, self.origin, width)
        {
            return false;
        }
        (0..width).all(|i| {
            let ch = terminal.live_char(cursor.row, self.origin.col + i);
            ch == Some(' ')
                || self
                    .pending
                    .iter()
                    .chain([&self.confirmed])
                    .any(|line| line.text.get(i).map(|&b| b as char) == ch)
        })
    }
}
