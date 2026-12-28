//! Conservative local-echo prediction.
//!
//! The predictor only paints characters after the remote side has proven it
//! echoes ordinary typed input for the current run, only on links slow enough
//! to benefit, and only on the normal bottom screen with a visible cursor.
//! Anything unusual (control keys, paste, non-ASCII input, alternate screen,
//! hidden cursor, mismatched echo or expiry) withdraws the prediction and
//! clears trust. Enter holds already-painted predictions until their echo
//! arrives so the line never visibly shrinks and regrows while submitting.

use std::time::{Duration, Instant};

use crate::emulator::{CursorSnapshot, ShadowTerminal};

const SHOW_ABOVE: Duration = Duration::from_millis(12);
const HIDE_BELOW: Duration = Duration::from_millis(6);
const ECHO_SLACK: Duration = Duration::from_millis(600);
const MAX_RTT_FOR_DEADLINE: Duration = Duration::from_millis(500);
const DEADLINE_RTT_FACTOR: u32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Prediction {
    row: usize,
    col: usize,
    ch: char,
    run: u64,
    at: Instant,
}

#[derive(Debug)]
pub struct Predictor {
    pending: Vec<Prediction>,
    run: u64,
    trusted: bool,
    srtt: Option<Duration>,
    network_rtt: Option<Duration>,
    showing: bool,
    awaiting_since: Option<Instant>,
    /// Typed input is accepted for prediction only after the previous
    /// authoritative output has settled. Enter/control input clears this
    /// until output arrives.
    accept_input: bool,
    /// Pending predictions belong to a submitted line and stay visible until
    /// their authoritative echo arrives, but new input is never predicted.
    held: bool,
}

impl Default for Predictor {
    fn default() -> Self {
        Self {
            pending: Vec::new(),
            run: 0,
            trusted: false,
            srtt: None,
            network_rtt: None,
            showing: false,
            awaiting_since: None,
            accept_input: true,
            held: false,
        }
    }
}

impl Predictor {
    /// Update latency from the QUIC connection's own RTT estimate. Unlike
    /// timing application echoes, this cannot be distorted by a fast typing
    /// cadence pairing each echo with a newer keystroke.
    pub fn set_network_rtt(&mut self, rtt: Duration) {
        if rtt.is_zero() {
            // quinn reports zero before the first RTT sample is available.
            return;
        }
        self.network_rtt = Some(rtt);
        self.srtt = Some(rtt);
        self.update_showing(rtt);
    }

    fn update_showing(&mut self, rtt: Duration) {
        if rtt > SHOW_ABOVE {
            self.showing = true;
        } else if rtt < HIDE_BELOW {
            self.showing = false;
        }
    }

    pub fn typed(&mut self, text: &str, cursor: CursorSnapshot, cols: usize, now: Instant) {
        if !self.accept_input || self.held {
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
        if self.held {
            self.interrupt();
            return;
        }
        let run = self.run;
        if let Some(ix) = self.pending.iter().rposition(|p| p.run == run) {
            self.pending.remove(ix);
        } else {
            self.interrupt();
        }
    }

    /// Enter was pressed: keep already-painted predictions visible until the
    /// authoritative echo arrives, but do not predict any new input until the
    /// remote has answered with output.
    pub fn submit(&mut self) {
        self.submit_visible(self.pending.len());
    }

    pub(crate) fn submit_visible(&mut self, visible: usize) {
        self.pending.truncate(visible);
        if !self.showing || !self.trusted {
            self.pending.clear();
        }
        self.trusted = false;
        self.accept_input = false;
        self.held = !self.pending.is_empty();
    }

    /// Control input, paste, or any non-echoable byte.
    pub fn interrupt(&mut self) {
        self.pending.clear();
        self.run += 1;
        self.trusted = false;
        self.held = false;
        self.accept_input = false;
    }

    fn reset_pending(&mut self) {
        self.pending.clear();
        self.run += 1;
        self.trusted = false;
        self.held = false;
    }

    pub fn reset(&mut self) {
        self.reset_pending();
        self.accept_input = false;
    }

    /// Forget pending predictions and trust after authoritative screen state
    /// was established externally (fresh attach, cache restore, or resize).
    pub fn clear(&mut self) {
        self.pending.clear();
        self.run += 1;
        self.trusted = false;
        self.held = false;
        self.accept_input = true;
    }

    /// Record that input bytes were sent to the remote. Only used as an RTT
    /// fallback when no transport RTT is available (unit tests and early
    /// pre-handshake input).
    pub fn sent(&mut self, now: Instant) {
        if self.network_rtt.is_none() {
            self.awaiting_since.get_or_insert(now);
        }
    }

    pub fn output(&mut self, emulator: &ShadowTerminal, now: Instant) {
        if self.network_rtt.is_none() {
            if let Some(sent) = self.awaiting_since.take() {
                let sample = now.saturating_duration_since(sent);
                let srtt = match self.srtt {
                    Some(srtt) => (srtt * 7 + sample) / 8,
                    None => sample,
                };
                self.srtt = Some(srtt);
                self.update_showing(srtt);
            }
        } else {
            self.awaiting_since = None;
        }
        self.accept_input = true;
        let held = self.held;
        let deadline = self.echo_deadline();
        let Some(cursor) = emulator.cursor_point() else {
            self.reset_pending();
            return;
        };
        let run = self.run;
        if let Some(first) = self.pending.iter().find(|p| p.run == run) {
            if cursor.row != first.row || cursor.col < first.col {
                self.reset_pending();
                return;
            }
        }
        let mut wrong = false;
        let mut trusted = self.trusted;
        self.pending.retain(|p| {
            if p.run != run {
                return false;
            }
            let live = emulator.live_char(p.row, p.col);
            let ahead = cursor.row > p.row || (cursor.row == p.row && cursor.col > p.col);
            if ahead && live == Some(p.ch) {
                if !held && p.ch != ' ' {
                    trusted = true;
                }
                return false;
            }
            if ahead {
                // The remote moved past this cell without echoing the
                // predicted character: withdraw immediately rather than
                // masking the real output until the deadline.
                wrong = true;
            }
            if now.saturating_duration_since(p.at) > deadline {
                wrong = true;
            }
            true
        });
        if wrong {
            self.reset_pending();
            return;
        }
        self.trusted = trusted;
        if held && !self.pending.iter().any(|p| p.run == run) {
            self.held = false;
        }
    }

    fn echo_deadline(&self) -> Duration {
        let base = self
            .srtt
            .unwrap_or(Duration::from_millis(80))
            .min(MAX_RTT_FOR_DEADLINE);
        base * DEADLINE_RTT_FACTOR + ECHO_SLACK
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
        if !(self.held || (self.showing && self.trusted)) {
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

    pub(crate) fn status(&self) -> &'static str {
        if self.held {
            "held"
        } else if !self.accept_input {
            "waiting_output"
        } else if !self.showing {
            "below_rtt_threshold"
        } else if !self.trusted {
            "waiting_first_echo"
        } else {
            "trusted"
        }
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

        fn host_writes_after(&mut self, bytes: &[u8], latency: Duration) {
            self.now += latency;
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
    fn a_wrong_echo_wipes_predictions_without_waiting_for_expiry() {
        let mut r = Remote::new();
        r.type_text("a");
        r.host_writes(b"a");
        r.type_text("bc");
        assert_eq!(r.shown(), "bc");
        r.host_writes(b"Z");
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

    #[test]
    fn partial_echo_keeps_the_unconfirmed_tail_painted() {
        let mut r = Remote::new();
        r.type_text("c");
        r.host_writes(b"c");
        r.type_text("lear");
        assert_eq!(r.shown(), "lear");
        r.host_writes(b"le");
        assert_eq!(r.shown(), "ar");
        r.type_text("!");
        assert_eq!(r.shown(), "ar!");
        r.host_writes(b"ar!");
        assert_eq!(r.shown(), "");
    }

    #[test]
    fn enter_holds_pending_predictions_until_their_echo_arrives() {
        let mut r = Remote::new();
        r.type_text("c");
        r.host_writes(b"c");
        r.type_text("lear");
        assert_eq!(r.shown(), "lear");
        r.host_writes(b"le");
        assert_eq!(r.shown(), "ar");

        r.predictor.submit();
        // Enter must not make the unconfirmed tail vanish.
        assert_eq!(r.shown(), "ar");
        // New input is not predicted onto the submitted line.
        r.type_text("x");
        assert_eq!(r.shown(), "ar");

        r.host_writes(b"ar\r\n");
        assert_eq!(r.shown(), "");
        // First input on the next line still waits for a confirming echo.
        r.type_text("z");
        assert_eq!(r.shown(), "");
    }

    #[test]
    fn network_rtt_is_not_distorted_by_fast_typing_cadence() {
        let mut r = Remote::new();
        r.predictor.set_network_rtt(Duration::from_millis(200));
        assert_eq!(r.predictor.srtt(), Some(Duration::from_millis(200)));

        r.type_text("c");
        // Echo arrives after the full RTT even though another key was typed
        // 170 ms after the first.
        r.now += Duration::from_millis(170);
        r.type_text("l");
        let cursor = r.cursor();
        r.predictor.typed("e", cursor, 20, r.now);
        r.host_writes_after(b"c", Duration::from_millis(30));
        assert_eq!(r.predictor.srtt(), Some(Duration::from_millis(200)));
        assert_eq!(r.shown(), "le");

        r.host_writes_after(b"l", Duration::from_millis(170));
        assert_eq!(r.shown(), "e");
        r.host_writes_after(b"e", Duration::from_millis(170));
        assert_eq!(r.shown(), "");
    }

    #[test]
    fn send_submit_keeps_tail_visible_past_old_deadline() {
        let mut r = Remote::new();
        r.type_text("c");
        r.host_writes(b"c");
        r.type_text("lear");
        r.host_writes(b"le");
        r.now += Duration::from_millis(300);
        assert!(r.shown() == "ar");
        assert!(!r.predictor.expire(r.now));
    }
}
