//! Serialized terminal output writer with a safe prediction overlay.
//!
//! Every byte written to the real terminal goes through this type. Raw PTY
//! output is passed through unchanged. The only extra bytes are temporary
//! predicted cells painted on top of the current cursor and immediately
//! restored (cells, cursor, and SGR) before any authoritative output is
//! written or the session ends. When not attached to a TTY the writer is a
//! plain passthrough.

use std::io::{self, Write};
use std::time::Instant;

use crate::emulator::{
    append_restored_modes, append_sgr, RestoreCell, ShadowTerminal, SCREEN_RESET,
};
use crate::predict::Predictor;

/// Local input larger than this is treated as paste/bulk input and is never
/// predicted.
const MAX_PREDICTION_INPUT: usize = 64;

#[derive(Debug)]
struct PaintedCell {
    col: usize,
    ch: char,
    orig: RestoreCell,
}

#[derive(Debug)]
struct Painted {
    base_col: usize,
    end_col: usize,
    cells: Vec<PaintedCell>,
}

pub struct ScreenWriter<W: Write> {
    out: W,
    emulator: ShadowTerminal,
    predictor: Predictor,
    interactive: bool,
    painted: Option<Painted>,
}

impl<W: Write> ScreenWriter<W> {
    pub fn new(out: W, cols: u16, rows: u16, interactive: bool) -> Self {
        Self {
            out,
            emulator: ShadowTerminal::new(cols, rows),
            predictor: Predictor::default(),
            interactive,
            painted: None,
        }
    }

    pub fn inner(&self) -> &W {
        &self.out
    }

    pub fn is_interactive(&self) -> bool {
        self.interactive
    }

    /// Replace the terminal contents with a self-contained cached snapshot
    /// and rebuild the shadow emulator from that exact byte stream.
    pub fn show_cached(&mut self, snapshot: &[u8]) -> io::Result<()> {
        if !self.interactive {
            return Ok(());
        }
        self.withdraw()?;
        self.out.write_all(snapshot)?;
        let cols = self.emulator.cols() as u16;
        let rows = self.emulator.rows() as u16;
        self.emulator = ShadowTerminal::new(cols, rows);
        self.emulator.feed(snapshot);
        self.predictor.clear();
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
        self.withdraw()?;
        let mut prefix = SCREEN_RESET.to_vec();
        if preserve_modes {
            let mode = self.emulator.mode();
            let visible = self.emulator.visible_cursor().is_some();
            append_restored_modes(&mut prefix, mode, visible);
        }
        self.out.write_all(&prefix)?;
        self.out.write_all(replay)?;
        let cols = self.emulator.cols() as u16;
        let rows = self.emulator.rows() as u16;
        self.emulator = ShadowTerminal::new(cols, rows);
        self.emulator.feed(&prefix);
        self.emulator.feed(replay);
        self.predictor.clear();
        self.out.flush()
    }

    /// Write authoritative output bytes (live stream or replay delta).
    pub fn write_authoritative(&mut self, bytes: &[u8], now: Instant) -> io::Result<()> {
        if !self.interactive {
            self.out.write_all(bytes)?;
            return self.out.flush();
        }
        self.withdraw()?;
        self.out.write_all(bytes)?;
        self.emulator.feed(bytes);
        self.predictor.output(&self.emulator, now);
        if !self.emulator.can_predict() {
            self.predictor.reset();
        }
        self.paint()?;
        self.out.flush()
    }

    /// Record that input bytes were sent (or queued for sending) to the remote
    /// so the next output chunk can provide an RTT sample.
    pub fn sent(&mut self, now: Instant) {
        if self.interactive {
            self.predictor.sent(now);
        }
    }

    /// Account for locally typed bytes (after the detach/signal splitter) and
    /// repaint the temporary prediction overlay.
    pub fn local_input(&mut self, data: &[u8], now: Instant) -> io::Result<()> {
        if !self.interactive || data.is_empty() {
            return Ok(());
        }
        self.withdraw()?;
        if data == [0x7f] || data == [0x08] {
            self.predictor.backspace();
        } else if data.len() <= MAX_PREDICTION_INPUT
            && data.iter().all(|b| b.is_ascii_graphic() || *b == b' ')
            && self.emulator.can_predict()
        {
            if let Some(cursor) = self.emulator.visible_cursor() {
                // All bytes are printable ASCII, so UTF-8 cannot fail.
                let text = std::str::from_utf8(data).unwrap_or_default();
                let cols = self.emulator.cols();
                self.predictor.typed(text, cursor, cols, now);
            } else {
                self.predictor.interrupt();
            }
        } else {
            self.predictor.interrupt();
        }
        self.paint()?;
        self.out.flush()
    }

    /// Control input, urgent signals, or detach prefixes withdraw predictions.
    pub fn interrupt_prediction(&mut self) -> io::Result<()> {
        if !self.interactive {
            return Ok(());
        }
        self.withdraw()?;
        self.predictor.interrupt();
        self.out.flush()
    }

    /// Deadline of the earliest pending prediction, if any.
    pub fn next_prediction_deadline(&self) -> Option<Instant> {
        if self.interactive {
            self.predictor.next_deadline()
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
        if !self.predictor.expire(now) {
            return Ok(false);
        }
        self.withdraw()?;
        self.out.flush()?;
        Ok(true)
    }

    /// Authoritative state changed (reconnect, replay, resize): drop all
    /// predicted state without waiting for remote redraw.
    pub fn clear_prediction(&mut self) -> io::Result<()> {
        if !self.interactive {
            return Ok(());
        }
        self.withdraw()?;
        self.predictor.clear();
        self.out.flush()
    }

    pub fn resize(&mut self, cols: u16, rows: u16) -> io::Result<()> {
        if !self.interactive {
            return Ok(());
        }
        self.withdraw()?;
        self.emulator.resize(cols, rows);
        self.predictor.clear();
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
            self.withdraw()?;
            self.predictor.clear();
            self.out.flush()?;
        }
        Ok(())
    }

    fn withdraw(&mut self) -> io::Result<()> {
        let Some(painted) = self.painted.take() else {
            return Ok(());
        };
        if painted.cells.is_empty() {
            return Ok(());
        }
        let mut buf = Vec::with_capacity(64 + painted.cells.len() * 24);
        let left = painted.end_col.saturating_sub(painted.base_col);
        append_move_left(&mut buf, left);

        let mut cur = painted.base_col;
        for cell in &painted.cells {
            if cell.col > cur {
                append_move_right(&mut buf, cell.col - cur);
            }
            append_sgr(&mut buf, &cell.orig.style);
            let mut ch_buf = [0u8; 4];
            buf.extend_from_slice(cell.orig.ch.encode_utf8(&mut ch_buf).as_bytes());
            cur = cell.col + 1;
        }
        let back = cur.saturating_sub(painted.base_col);
        append_move_left(&mut buf, back);
        append_sgr(&mut buf, &self.emulator.template_style());
        self.out.write_all(&buf)
    }

    fn paint(&mut self) -> io::Result<()> {
        if !self.interactive || self.painted.is_some() || !self.emulator.can_predict() {
            return Ok(());
        }
        let (predicted, _) = self.predictor.overlay();
        if predicted.is_empty() {
            return Ok(());
        }
        let Some(base) = self.emulator.visible_cursor() else {
            return Ok(());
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
            return Ok(());
        }

        let style = self.emulator.template_style();
        let mut buf = Vec::with_capacity(32 + cells.len() * 8);
        append_sgr(&mut buf, &style);
        let mut cur = base.col;
        for cell in &cells {
            if cell.col > cur {
                append_move_right(&mut buf, cell.col - cur);
            }
            let mut ch_buf = [0u8; 4];
            buf.extend_from_slice(cell.ch.encode_utf8(&mut ch_buf).as_bytes());
            cur = cell.col + 1;
        }
        let end_col = cur;
        self.out.write_all(&buf)?;
        self.painted = Some(Painted {
            base_col: base.col,
            end_col,
            cells,
        });
        Ok(())
    }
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
        if self.painted.is_some() {
            let _ = self.withdraw();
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
}
