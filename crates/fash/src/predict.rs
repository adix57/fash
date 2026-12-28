//! Conservative local-echo prediction.
//!
//! The predictor only paints characters after the remote side has proven it
//! echoes ordinary typed input for the current run, only on a slow enough link
//! to benefit, and only on the normal bottom screen with a visible cursor.
//! Anything unusual (Enter, control keys, escape sequences, non-ASCII input,
//! alternate screen, hidden cursor, mismatched echo or expiry) withdraws the
//! prediction and clears trust.

use std::time::{Duration, Instant};

use crate::emulator::{CursorSnapshot, ShadowTerminal};

const SHOW_ABOVE: Duration = Duration::from_millis(30);
const HIDE_BELOW: Duration = Duration::from_millis(15);
const ECHO_SLACK: Duration = Duration::from_millis(150);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Prediction {
    row: usize,
    col: usize,
    ch: char,
    run: u64,
    at: Instant,
}

#[derive(Debug, Default)]
pub struct Predictor {
    pending: Vec<Prediction>,
    run: u64,
    trusted: bool,
    srtt: Option<Duration>,
    awaiting_since: Option<Instant>,
    showing: bool,
    awaiting_redraw: bool,
}

impl Predictor {
    pub fn typed(&mut self, text: &str, cursor: CursorSnapshot, cols: usize, now: Instant) {
        if self.awaiting_redraw {
            self.interrupt();
            return;
        }
        if text.len() > 64 {
            // Pasted or bulk input is not a keystroke echo; never guess it.
            self.interrupt();
            return;
        }
        for ch in text.chars() {
            if !(ch.is_ascii_graphic() || ch == ' ') {
                self.interrupt();
                return;
            }
            let (row, col) = match self.pending.iter().rev().find(|p| p.run == self.run) {
                Some(last) => (last.row, last.col + 1),
                None => (cursor.row, cursor.col),
            };
            if col + 1 >= cols {
                return;
            }
            self.pending.push(Prediction {
                row,
                col,
                ch,
                run: self.run,
                at: now,
            });
        }
    }

    pub fn backspace(&mut self) {
        let run = self.run;
        if let Some(ix) = self.pending.iter().rposition(|p| p.run == run) {
            self.pending.remove(ix);
        } else {
            self.interrupt();
        }
    }

    /// Enter, control input, paste, or any non-echoable byte.
    pub fn interrupt(&mut self) {
        self.pending.clear();
        self.run += 1;
        self.trusted = false;
        self.awaiting_redraw = true;
    }

    pub fn reset(&mut self) {
        self.pending.clear();
        self.interrupt();
    }

    /// Forget pending predictions and trust after authoritative screen state
    /// was established externally (fresh attach, cache restore, or resize).
    pub fn clear(&mut self) {
        self.pending.clear();
        self.run += 1;
        self.trusted = false;
        self.awaiting_redraw = false;
    }

    /// Record that input bytes were sent to the remote so the next output
    /// can produce an RTT sample.
    pub fn sent(&mut self, now: Instant) {
        self.awaiting_since.get_or_insert(now);
    }

    pub fn output(&mut self, emulator: &ShadowTerminal, now: Instant) {
        if let Some(sent) = self.awaiting_since.take() {
            let sample = now.saturating_duration_since(sent);
            let srtt = match self.srtt {
                Some(srtt) => (srtt * 7 + sample) / 8,
                None => sample,
            };
            self.srtt = Some(srtt);
            if srtt > SHOW_ABOVE {
                self.showing = true;
            } else if srtt < HIDE_BELOW {
                self.showing = false;
            }
        }
        self.awaiting_redraw = false;
        let deadline = self.echo_deadline();
        let Some(cursor) = emulator.cursor_point() else {
            self.reset();
            return;
        };
        let run = self.run;
        let had_current = self.pending.iter().any(|p| p.run == run);
        if self
            .pending
            .iter()
            .find(|p| p.run == run)
            .is_some_and(|first| cursor.row != first.row)
        {
            self.reset();
            return;
        }
        let mut wrong = false;
        let mut confirmed_current = false;
        let mut trusted = self.trusted;
        self.pending.retain(|p| {
            let echoed = emulator.live_char(p.row, p.col) == Some(p.ch)
                && (cursor.row > p.row || (cursor.row == p.row && cursor.col > p.col));
            if echoed {
                if p.run == run {
                    confirmed_current = true;
                    if p.ch != ' ' {
                        trusted = true;
                    }
                }
                return false;
            }
            if now.saturating_duration_since(p.at) > deadline {
                wrong = true;
            }
            true
        });
        self.trusted = trusted && (confirmed_current || !had_current);
        if wrong {
            self.reset();
        }
    }

    fn echo_deadline(&self) -> Duration {
        self.srtt.unwrap_or(SHOW_ABOVE) * 2 + ECHO_SLACK
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        let deadline = self.echo_deadline();
        self.pending.iter().map(|p| p.at + deadline).min()
    }

    pub fn expire(&mut self, now: Instant) -> bool {
        let deadline = self.echo_deadline();
        if self
            .pending
            .iter()
            .any(|p| now.saturating_duration_since(p.at) > deadline)
        {
            self.reset();
            return true;
        }
        false
    }

    pub fn overlay(&self) -> (Vec<(usize, usize, char)>, Option<CursorSnapshot>) {
        if !self.showing || !self.trusted {
            return (Vec::new(), None);
        }
        let cells: Vec<_> = self
            .pending
            .iter()
            .filter(|p| p.run == self.run)
            .map(|p| (p.row, p.col, p.ch))
            .collect();
        let cursor = cells
            .last()
            .map(|&(row, col, _)| CursorSnapshot { row, col: col + 1 });
        (cells, cursor)
    }

    pub fn srtt(&self) -> Option<Duration> {
        self.srtt
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RTT: Duration = Duration::from_millis(80);

    struct Remote {
        emulator: ShadowTerminal,
        predictor: Predictor,
        now: Instant,
    }

    impl Remote {
        fn new() -> Self {
            let mut emulator = ShadowTerminal::new(20, 4);
            emulator.feed(b"$ ");
            Self {
                emulator,
                predictor: Predictor::default(),
                now: Instant::now(),
            }
        }

        fn cursor(&self) -> CursorSnapshot {
            self.emulator
                .cursor_point()
                .unwrap_or(CursorSnapshot { row: 0, col: 0 })
        }

        fn type_text(&mut self, text: &str) {
            let cursor = self.cursor();
            self.predictor.typed(text, cursor, 20, self.now);
            self.predictor.sent(self.now);
        }

        fn host_writes(&mut self, bytes: &[u8]) {
            self.now += RTT;
            self.emulator.feed(bytes);
            self.predictor.output(&self.emulator, self.now);
        }

        fn shown(&self) -> String {
            self.predictor.overlay().0.iter().map(|c| c.2).collect()
        }
    }

    #[test]
    fn a_run_shows_predictions_only_after_its_first_echo() {
        let mut r = Remote::new();
        r.type_text("l");
        assert_eq!(r.shown(), "");
        r.host_writes(b"l");
        r.type_text("s");
        assert_eq!(r.shown(), "s");
        assert_eq!(
            r.predictor.overlay().1,
            Some(CursorSnapshot { row: 0, col: 4 })
        );
        r.host_writes(b"s");
        assert_eq!(r.shown(), "");
    }

    #[test]
    fn a_password_prompt_never_paints_what_is_typed() {
        let mut r = Remote::new();
        r.type_text("x");
        r.host_writes(b"x");
        r.type_text("\r");
        r.predictor.interrupt();
        r.host_writes(b"\r\nPassword: ");
        for ch in ["h", "u", "n", "t", "e", "r", "2"] {
            r.type_text(ch);
            assert_eq!(r.shown(), "");
        }
        r.now += Duration::from_secs(1);
        assert!(r.predictor.expire(r.now));
        assert_eq!(r.predictor.next_deadline(), None);
    }

    #[test]
    fn a_wrong_echo_wipes_every_prediction() {
        let mut r = Remote::new();
        r.type_text("a");
        r.host_writes(b"a");
        r.type_text("bc");
        assert_eq!(r.shown(), "bc");
        r.now += Duration::from_secs(1);
        r.host_writes(b"Z");
        assert_eq!(r.shown(), "");
        r.type_text("d");
        assert_eq!(r.shown(), "");
    }

    #[test]
    fn backspace_takes_back_our_own_prediction_only() {
        let mut r = Remote::new();
        r.type_text("a");
        r.host_writes(b"a");
        r.type_text("bc");
        r.predictor.backspace();
        assert_eq!(r.shown(), "b");
        r.host_writes(b"b");
        r.predictor.backspace();
        r.type_text("x");
        assert_eq!(r.shown(), "");
    }

    #[test]
    fn a_fast_link_never_paints_predictions() {
        let mut r = Remote::new();
        for ch in ["a", "b", "c", "d"] {
            r.type_text(ch);
            r.now += Duration::from_millis(2);
            r.emulator.feed(ch.as_bytes());
            r.predictor.output(&r.emulator, r.now);
        }
        r.type_text("e");
        assert_eq!(r.shown(), "");
    }

    #[test]
    fn a_prompt_appearing_mid_run_stops_the_painting() {
        let mut r = Remote::new();
        r.type_text("g");
        r.host_writes(b"g");
        r.type_text("i");
        assert_eq!(r.shown(), "i");
        r.host_writes(b"\r\x1b[KPassphrase: ");
        r.type_text("s");
        assert_eq!(r.shown(), "");
    }

    #[test]
    fn after_enter_nothing_is_predicted_until_the_host_redraws() {
        let mut r = Remote::new();
        r.type_text("a");
        r.host_writes(b"a");
        r.predictor.interrupt();
        r.type_text(" ");
        r.type_text("x");
        assert!(r.predictor.next_deadline().is_none());
    }

    #[test]
    fn a_space_over_a_blank_cell_is_not_an_echo() {
        let mut r = Remote::new();
        r.type_text(" ");
        r.now += RTT;
        let emulator = std::mem::replace(&mut r.emulator, ShadowTerminal::new(1, 1));
        r.predictor.output(&emulator, r.now);
        r.emulator = emulator;
        r.type_text("p");
        assert_eq!(r.shown(), "");
    }

    #[test]
    fn predictions_stop_at_the_line_edge() {
        let mut r = Remote::new();
        r.type_text("a");
        r.host_writes(b"a");
        r.type_text(&"x".repeat(40));
        assert_eq!(r.shown().len(), 20 - 3 - 1);
    }
}
