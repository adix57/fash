//! Shadow client-side terminal state.
//!
//! The client keeps its own [`Term`] purely for safe local echo prediction and
//! instant-screen snapshots. Authoritative PTY bytes are still written to the
//! real terminal unchanged; this emulator only mirrors them so the overlay
//! can restore exact underlying cells and so cached screens can be rendered
//! when a new client starts.

use alacritty_terminal::event::VoidListener;
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::cell::{Cell, Flags};
use alacritty_terminal::term::{Config, Term, TermMode};
use std::time::Instant;

use alacritty_terminal::vte::ansi::{Color, CursorShape, NamedColor, Processor, Rgb};

/// Self-contained sequence that returns a terminal to a clean normal screen
/// with default attributes, margins, and modes. Used before a full replay and
/// at the start of cached-screen snapshots.
pub const SCREEN_RESET: &[u8] = b"\x1b[?1049l\x1b[0m\x1b[?25h\x1b[?7h\x1b[?6l\x1b[4l\
\x1b[?1l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1004l\x1b[?1005l\
\x1b[?1006l\x1b[?1007l\x1b[?2004l\x1b[?2026l\x1b>\x1b(B\x0f\x1b[20l\
\x1b[r\x1b[2J\x1b[H";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorSnapshot {
    pub row: usize,
    pub col: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GridSize {
    cols: u16,
    rows: u16,
}

impl GridSize {
    fn new(cols: u16, rows: u16) -> Self {
        Self {
            cols: cols.max(2),
            rows: rows.max(1),
        }
    }
}

impl Dimensions for GridSize {
    fn total_lines(&self) -> usize {
        self.rows as usize
    }

    fn screen_lines(&self) -> usize {
        self.rows as usize
    }

    fn columns(&self) -> usize {
        self.cols as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CellStyle {
    pub fg: Color,
    pub bg: Color,
    pub flags: Flags,
    pub underline_color: Option<Color>,
}

impl CellStyle {
    pub fn of(cell: &Cell) -> Self {
        Self {
            fg: cell.fg,
            bg: cell.bg,
            flags: cell.flags,
            underline_color: cell.underline_color(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreCell {
    pub ch: char,
    pub style: CellStyle,
}

/// Lightweight tracker mirroring whether the raw output stream ends at a
/// safe ground boundary. The vte parser does not expose its internal state, so
/// this conservatively tracks incomplete escape/control strings and UTF-8
/// codepoints. Predicted bytes must never be injected in the middle of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamState {
    Ground,
    Escape,
    EscapeIntermediate,
    CsiEntry,
    CsiParam,
    CsiIntermediate,
    CsiIgnore,
    DcsEntry,
    DcsParam,
    DcsIntermediate,
    DcsIgnore,
    DcsPassthrough,
    OscString,
    SosPmApcString,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PromptSignal {
    Start,
    LocalStart,
    EditKeys { flags: Vec<u8>, word_chars: Vec<u8> },
    Ready { cursor: usize, text: Vec<u8> },
    KeepRemote,
    Finish,
}

#[derive(Debug)]
struct AnsiStream {
    osc: Option<String>,
    signal: Option<PromptSignal>,
    state: StreamState,
    utf8_remaining: u8,
}

impl Default for AnsiStream {
    fn default() -> Self {
        Self {
            osc: None,
            signal: None,
            state: StreamState::Ground,
            utf8_remaining: 0,
        }
    }
}

impl AnsiStream {
    fn grounded(&self) -> bool {
        self.state == StreamState::Ground && self.utf8_remaining == 0
    }

    fn advance(&mut self, bytes: &[u8], stop_at_prompt: bool) -> usize {
        for (index, &byte) in bytes.iter().enumerate() {
            if self.state == StreamState::Ground && self.utf8_remaining > 0 {
                if (0x80..=0xbf).contains(&byte) {
                    self.utf8_remaining -= 1;
                    continue;
                }
                // Malformed sequence: the real parser discards or replaces
                // it; restart at ground with this byte for tracking purposes.
                self.utf8_remaining = 0;
            }
            self.step(byte);
            if stop_at_prompt && self.signal.is_some() {
                return index + 1;
            }
        }
        bytes.len()
    }

    fn step(&mut self, byte: u8) {
        use StreamState::*;
        match self.state {
            Ground => match byte {
                0x1b => self.state = Escape,
                0xc2..=0xdf => self.utf8_remaining = 1,
                0xe0..=0xef => self.utf8_remaining = 2,
                0xf0..=0xf4 => self.utf8_remaining = 3,
                _ => {}
            },
            Escape => match byte {
                0x18 | 0x1a => self.state = Ground,
                0x1b => {}
                0x20..=0x2f => self.state = EscapeIntermediate,
                0x50 => self.state = DcsEntry,
                0x58 | 0x5e | 0x5f => self.state = SosPmApcString,
                0x5b => self.state = CsiEntry,
                0x5d => {
                    self.osc = Some(String::new());
                    self.state = OscString;
                }
                0x30..=0x4f | 0x51..=0x57 | 0x59..=0x5a | 0x5c | 0x60..=0x7e => self.state = Ground,
                _ => {}
            },
            EscapeIntermediate => match byte {
                0x18 | 0x1a => self.state = Ground,
                0x1b => self.state = Escape,
                0x20..=0x2f => {}
                0x30..=0x7e => self.state = Ground,
                _ => {}
            },
            CsiEntry => match byte {
                0x18 | 0x1a => self.state = Ground,
                0x1b => self.state = Escape,
                0x20..=0x2f => self.state = CsiIntermediate,
                0x30..=0x3f => self.state = CsiParam,
                0x40..=0x7e => self.state = Ground,
                _ => {}
            },
            CsiParam => match byte {
                0x18 | 0x1a => self.state = Ground,
                0x1b => self.state = Escape,
                0x20..=0x2f => self.state = CsiIntermediate,
                0x30..=0x3b => {}
                0x3c..=0x3f => self.state = CsiIgnore,
                0x40..=0x7e => self.state = Ground,
                _ => {}
            },
            CsiIntermediate => match byte {
                0x18 | 0x1a => self.state = Ground,
                0x1b => self.state = Escape,
                0x20..=0x2f => {}
                0x30..=0x3f => self.state = CsiIgnore,
                0x40..=0x7e => self.state = Ground,
                _ => {}
            },
            CsiIgnore => match byte {
                0x18 | 0x1a => self.state = Ground,
                0x1b => self.state = Escape,
                0x20..=0x3f => {}
                0x40..=0x7e => self.state = Ground,
                _ => {}
            },
            DcsEntry => match byte {
                0x18 | 0x1a => self.state = Ground,
                0x1b => self.state = Escape,
                0x20..=0x2f => self.state = DcsIntermediate,
                0x30..=0x3f => self.state = DcsParam,
                0x40..=0x7e => self.state = DcsPassthrough,
                _ => {}
            },
            DcsParam => match byte {
                0x18 | 0x1a => self.state = Ground,
                0x1b => self.state = Escape,
                0x20..=0x2f => self.state = DcsIntermediate,
                0x30..=0x3b => {}
                0x3c..=0x3f => self.state = DcsIgnore,
                0x40..=0x7e => self.state = DcsPassthrough,
                _ => {}
            },
            DcsIntermediate => match byte {
                0x18 | 0x1a => self.state = Ground,
                0x1b => self.state = Escape,
                0x20..=0x2f => {}
                0x30..=0x3f => self.state = DcsIgnore,
                0x40..=0x7e => self.state = DcsPassthrough,
                _ => {}
            },
            DcsIgnore => match byte {
                0x18 | 0x1a => self.state = Ground,
                0x1b => self.state = Escape,
                _ => {}
            },
            DcsPassthrough => match byte {
                0x18 | 0x1a | 0x9c => self.state = Ground,
                0x1b => self.state = Escape,
                _ => {}
            },
            OscString => match byte {
                0x07 => {
                    match self.osc.take().as_deref() {
                        Some("777;fash;prompt") => self.signal = Some(PromptSignal::Start),
                        Some("777;fash;local") => self.signal = Some(PromptSignal::LocalStart),
                        Some("777;fash;remote") => self.signal = Some(PromptSignal::KeepRemote),
                        Some(value) if value.starts_with("777;fash;keys;") => {
                            if let Some((flags, word_chars)) = value[14..].split_once(';') {
                                if word_chars.bytes().all(|b| matches!(b, b' '..=b'~')) {
                                    self.signal = Some(PromptSignal::EditKeys {
                                        flags: flags.as_bytes().to_vec(),
                                        word_chars: word_chars.as_bytes().to_vec(),
                                    });
                                }
                            }
                        }
                        Some(value) if value.starts_with("777;fash;line;") => {
                            if let Some((cursor, text)) = value[14..].split_once(';') {
                                if let Ok(cursor) = cursor.parse::<usize>() {
                                    if cursor <= text.len()
                                        && text.len() <= 4096
                                        && text.bytes().all(|b| matches!(b, b' '..=b'~'))
                                    {
                                        self.signal = Some(PromptSignal::Ready {
                                            cursor,
                                            text: text.as_bytes().to_vec(),
                                        });
                                    }
                                }
                            }
                        }
                        Some("777;fash;finish") => self.signal = Some(PromptSignal::Finish),
                        _ => {}
                    }
                    self.state = Ground;
                }
                0x18 | 0x1a => self.state = Ground,
                0x1b => self.state = Escape,
                _ => {
                    if let Some(osc) = &mut self.osc {
                        if byte.is_ascii()
                            && (osc.len() < 16
                                || (osc.starts_with("777;fash;keys;") && osc.len() < 121)
                                || (osc.starts_with("777;fash;line;") && osc.len() < 4115))
                        {
                            osc.push(byte as char);
                        } else {
                            self.osc = None;
                        }
                    }
                }
            },
            SosPmApcString => match byte {
                0x18 | 0x1a => self.state = Ground,
                0x1b => self.state = Escape,
                _ => {}
            },
        }
    }
}

/// Client-side shadow of the terminal screen.
pub struct ShadowTerminal {
    term: Term<VoidListener>,
    parser: Processor,
    stream: AnsiStream,
    cols: usize,
    rows: usize,
}

impl ShadowTerminal {
    pub fn new(cols: u16, rows: u16) -> Self {
        let size = GridSize::new(cols, rows);
        let config = Config {
            // Only the visible screen is needed for prediction and snapshots.
            scrolling_history: 0,
            ..Config::default()
        };
        let term = Term::new(config, &size, VoidListener);
        Self {
            term,
            parser: Processor::new(),
            stream: AnsiStream::default(),
            cols: size.cols as usize,
            rows: size.rows as usize,
        }
    }

    pub fn cols(&self) -> usize {
        self.cols
    }

    pub fn rows(&self) -> usize {
        self.rows
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        self.flush_expired_sync();
        self.stream.advance(bytes, false);
        self.stream.signal = None;
        self.parser.advance(&mut self.term, bytes);
    }

    /// Stop at the marker so the caller can capture the prompt origin before
    /// processing echoes that arrived in the same network read.
    pub(crate) fn feed_live(&mut self, bytes: &[u8]) -> (usize, Option<PromptSignal>) {
        self.flush_expired_sync();
        let consumed = self.stream.advance(bytes, true);
        self.parser.advance(&mut self.term, &bytes[..consumed]);
        let signal = self.stream.signal.take().filter(|_| self.is_grounded());
        (consumed, signal)
    }

    pub(crate) fn discard_prompt_signal(&mut self) {
        self.stream.signal = None;
        self.stream.osc = None;
    }

    /// Flush a synchronized output (DEC mode 2026) buffer whose timeout
    /// elapsed. The processor only enforces the timeout when its owner calls
    /// stop_sync, since this shadow terminal has no event loop timer.
    fn flush_expired_sync(&mut self) {
        if let Some(deadline) = self.parser.sync_timeout().sync_timeout() {
            if Instant::now() >= deadline {
                self.parser.stop_sync(&mut self.term);
            }
        }
    }

    /// Whether the output stream ended on a complete parser boundary and no
    /// synchronized-output update is pending.
    pub fn is_grounded(&self) -> bool {
        self.stream.grounded() && self.parser.sync_timeout().sync_timeout().is_none()
    }

    pub fn resize(&mut self, cols: u16, rows: u16) {
        let size = GridSize::new(cols, rows);
        if size.cols as usize == self.cols && size.rows as usize == self.rows {
            return;
        }
        self.cols = size.cols as usize;
        self.rows = size.rows as usize;
        self.term.resize(size);
    }

    pub fn mode(&self) -> TermMode {
        *self.term.mode()
    }

    pub fn alt_screen(&self) -> bool {
        self.term.mode().contains(TermMode::ALT_SCREEN)
    }

    pub fn display_offset(&self) -> usize {
        self.term.grid().display_offset()
    }

    /// Raw cursor position on the active screen, regardless of visibility.
    pub fn cursor_point(&self) -> Option<CursorSnapshot> {
        let point = self.term.grid().cursor.point;
        let row = usize::try_from(point.line.0).ok()?;
        if row >= self.rows || point.column.0 >= self.cols {
            return None;
        }
        Some(CursorSnapshot {
            row,
            col: point.column.0,
        })
    }

    /// Cursor position as rendered, or `None` when the cursor is hidden or
    /// scrolled off-view.
    pub fn visible_cursor(&self) -> Option<CursorSnapshot> {
        let content = self.term.renderable_content();
        if content.cursor.shape == CursorShape::Hidden {
            return None;
        }
        let point = content.cursor.point;
        let row = point.line.0 + content.display_offset as i32;
        if row < 0 || row >= self.rows as i32 {
            return None;
        }
        Some(CursorSnapshot {
            row: row as usize,
            col: point.column.0,
        })
    }

    /// Whether local suggestion/echo prediction is safe for normal screen
    /// output. Prediction is never allowed in the alternate screen, when
    /// scrolled into history, or when the cursor is hidden.
    pub fn can_predict(&self) -> bool {
        let mode = *self.term.mode();
        self.is_grounded()
            && !mode.intersects(TermMode::ALT_SCREEN | TermMode::INSERT)
            && self.display_offset() == 0
            && self.visible_cursor().is_some()
    }

    pub fn cell(&self, row: usize, col: usize) -> Option<&Cell> {
        if row >= self.rows || col >= self.cols {
            return None;
        }
        Some(&self.term.grid()[Line(row as i32)][Column(col)])
    }

    pub fn live_char(&self, row: usize, col: usize) -> Option<char> {
        self.cell(row, col).map(|cell| cell.c)
    }

    /// Cell to restore under a predicted character. Returns `None` for wide,
    /// zero-width, or control cells so the overlay never has to reconstruct
    /// complex cells using relative cursor moves.
    pub fn underlay_cell(&self, row: usize, col: usize) -> Option<RestoreCell> {
        let cell = self.cell(row, col)?;
        if cell.flags.intersects(
            Flags::WIDE_CHAR | Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER,
        ) {
            return None;
        }
        if cell.zerowidth().is_some_and(|extra| !extra.is_empty()) {
            return None;
        }
        if cell.hyperlink().is_some() {
            return None;
        }
        if cell.c == '\0' || cell.c.is_control() {
            return None;
        }
        Some(RestoreCell {
            ch: cell.c,
            style: CellStyle::of(cell),
        })
    }

    pub fn template_style(&self) -> CellStyle {
        CellStyle::of(&self.term.grid().cursor.template)
    }

    /// Render the current visible screen as a self-contained ANSI sequence
    /// that clears and redraws the screen, restores cursor position, cursor
    /// visibility, wrap/origin/insert modes, and the active SGR pen.
    pub fn render_snapshot(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.cols * self.rows + 256);
        out.extend_from_slice(SCREEN_RESET);
        // Keep the cursor hidden and autowrap off while painting cells so
        // writes at the right margin cannot wrap or scroll.
        out.extend_from_slice(b"\x1b[?25l\x1b[?7l");

        let mut current_style: Option<CellStyle> = None;
        for row in 0..self.rows {
            let last = (0..self.cols)
                .rev()
                .find(|&col| !self.cell_is_default_blank(row, col));
            let Some(last_col) = last else {
                continue;
            };
            out.extend_from_slice(format!("\x1b[{};1H", row + 1).as_bytes());
            for col in 0..=last_col {
                let Some(cell) = self.cell(row, col) else {
                    continue;
                };
                if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                    // The preceding wide character already advanced two
                    // columns in the terminal.
                    continue;
                }
                let style = CellStyle::of(cell);
                if current_style != Some(style) {
                    append_sgr(&mut out, &style);
                    current_style = Some(style);
                }
                let ch = if cell.c == '\0' || cell.c.is_control() {
                    ' '
                } else {
                    cell.c
                };
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                if let Some(extra) = cell.zerowidth() {
                    for &zw in extra {
                        out.extend_from_slice(zw.encode_utf8(&mut buf).as_bytes());
                    }
                }
            }
        }

        let mode = *self.term.mode();
        let visible = self.term.renderable_content().cursor.shape != CursorShape::Hidden;
        let cursor = self.term.grid().cursor.point;
        let row = cursor.line.0.max(0) as usize + 1;
        let col = cursor.column.0.min(self.cols.saturating_sub(1)) + 1;
        out.extend_from_slice(format!("\x1b[{row};{col}H").as_bytes());
        append_sgr(&mut out, &self.template_style());
        append_restored_modes(&mut out, mode, visible);
        out
    }

    pub fn can_save_snapshot(&self) -> bool {
        self.is_grounded() && !self.alt_screen() && self.display_offset() == 0
    }

    fn cell_is_default_blank(&self, row: usize, col: usize) -> bool {
        let Some(cell) = self.cell(row, col) else {
            return true;
        };
        cell.c == ' '
            && cell.fg == Color::Named(NamedColor::Foreground)
            && cell.bg == Color::Named(NamedColor::Background)
            && cell.flags.difference(Flags::WRAPLINE).is_empty()
            && cell.underline_color().is_none()
            && cell.zerowidth().is_none_or(|extra| extra.is_empty())
    }
}

/// Append terminal mode restores after [`SCREEN_RESET`]. Cursor visibility,
/// wrapping, origin, and insert mode are always emitted; input/reporting modes
/// are emitted only when active because `SCREEN_RESET` clears them.
pub fn append_restored_modes(out: &mut Vec<u8>, mode: TermMode, cursor_visible: bool) {
    out.extend_from_slice(if mode.contains(TermMode::LINE_WRAP) {
        b"\x1b[?7h"
    } else {
        b"\x1b[?7l"
    });
    out.extend_from_slice(if mode.contains(TermMode::ORIGIN) {
        b"\x1b[?6h"
    } else {
        b"\x1b[?6l"
    });
    out.extend_from_slice(if mode.contains(TermMode::INSERT) {
        b"\x1b[4h"
    } else {
        b"\x1b[4l"
    });
    out.extend_from_slice(if cursor_visible {
        b"\x1b[?25h"
    } else {
        b"\x1b[?25l"
    });
    if mode.contains(TermMode::APP_CURSOR) {
        out.extend_from_slice(b"\x1b[?1h");
    }
    if mode.contains(TermMode::APP_KEYPAD) {
        out.extend_from_slice(b"\x1b=");
    }
    if mode.contains(TermMode::ALT_SCREEN) {
        // Snapshots are never taken in the alternate screen; this only
        // matters when seeding a replayed session that was already in it.
        out.extend_from_slice(b"\x1b[?1049h");
    }
    if mode.contains(TermMode::BRACKETED_PASTE) {
        out.extend_from_slice(b"\x1b[?2004h");
    }
    if mode.contains(TermMode::FOCUS_IN_OUT) {
        out.extend_from_slice(b"\x1b[?1004h");
    }
    if mode.contains(TermMode::ALTERNATE_SCROLL) {
        out.extend_from_slice(b"\x1b[?1007h");
    }
    if mode.contains(TermMode::LINE_FEED_NEW_LINE) {
        out.extend_from_slice(b"\x1b[20h");
    }
    if mode.intersects(TermMode::MOUSE_MODE) {
        let tracking = if mode.contains(TermMode::MOUSE_MOTION) {
            1003
        } else if mode.contains(TermMode::MOUSE_DRAG) {
            1002
        } else {
            1000
        };
        out.extend_from_slice(format!("\x1b[?{tracking}h").as_bytes());
        if mode.contains(TermMode::SGR_MOUSE) {
            out.extend_from_slice(b"\x1b[?1006h");
        } else if mode.contains(TermMode::UTF8_MOUSE) {
            out.extend_from_slice(b"\x1b[?1005h");
        }
    }
}

/// Append an SGR sequence that resets all attributes and then applies
/// `style`'s colors and flags.
pub fn append_sgr(out: &mut Vec<u8>, style: &CellStyle) {
    out.extend_from_slice(b"\x1b[0");
    if style.flags.contains(Flags::BOLD) {
        out.extend_from_slice(b";1");
    }
    if style.flags.contains(Flags::DIM) {
        out.extend_from_slice(b";2");
    }
    if style.flags.contains(Flags::ITALIC) {
        out.extend_from_slice(b";3");
    }
    if style.flags.contains(Flags::UNDERCURL) {
        out.extend_from_slice(b";4:3");
    } else if style.flags.contains(Flags::DOTTED_UNDERLINE) {
        out.extend_from_slice(b";4:4");
    } else if style.flags.contains(Flags::DASHED_UNDERLINE) {
        out.extend_from_slice(b";4:5");
    } else if style.flags.contains(Flags::DOUBLE_UNDERLINE) {
        out.extend_from_slice(b";4:2");
    } else if style.flags.contains(Flags::UNDERLINE) {
        out.extend_from_slice(b";4");
    }
    if style.flags.contains(Flags::INVERSE) {
        out.extend_from_slice(b";7");
    }
    if style.flags.contains(Flags::HIDDEN) {
        out.extend_from_slice(b";8");
    }
    if style.flags.contains(Flags::STRIKEOUT) {
        out.extend_from_slice(b";9");
    }
    append_color_param(out, style.fg, false);
    append_color_param(out, style.bg, true);
    if let Some(color) = style.underline_color {
        append_extended_color(out, 58, color);
    }
    out.push(b'm');
}

fn append_color_param(out: &mut Vec<u8>, color: Color, background: bool) {
    match color {
        Color::Spec(Rgb { r, g, b }) => {
            let prefix = if background { 48 } else { 38 };
            out.extend_from_slice(format!(";{prefix};2;{r};{g};{b}").as_bytes());
        }
        Color::Indexed(index) => {
            let prefix = if background { 48 } else { 38 };
            out.extend_from_slice(format!(";{prefix};5;{index}").as_bytes());
        }
        Color::Named(named) => {
            let code = named_color_code(named, background);
            if let Some(code) = code {
                out.extend_from_slice(format!(";{code}").as_bytes());
            }
        }
    }
}

fn append_extended_color(out: &mut Vec<u8>, base: u8, color: Color) {
    match color {
        Color::Spec(Rgb { r, g, b }) => {
            out.extend_from_slice(format!(";{base};2;{r};{g};{b}").as_bytes());
        }
        Color::Indexed(index) => {
            out.extend_from_slice(format!(";{base};5;{index}").as_bytes());
        }
        Color::Named(named) => {
            let code = named_color_code(named, false);
            if let Some(code) = code {
                out.extend_from_slice(format!(";{code}").as_bytes());
            }
        }
    }
}

fn named_color_code(named: NamedColor, background: bool) -> Option<u8> {
    let raw = named as usize;
    match named {
        NamedColor::Black
        | NamedColor::Red
        | NamedColor::Green
        | NamedColor::Yellow
        | NamedColor::Blue
        | NamedColor::Magenta
        | NamedColor::Cyan
        | NamedColor::White => {
            let offset = if background { 40 } else { 30 };
            Some(offset + raw as u8)
        }
        NamedColor::BrightBlack
        | NamedColor::BrightRed
        | NamedColor::BrightGreen
        | NamedColor::BrightYellow
        | NamedColor::BrightBlue
        | NamedColor::BrightMagenta
        | NamedColor::BrightCyan
        | NamedColor::BrightWhite => {
            let offset = if background { 100 } else { 90 };
            Some(offset + (raw - NamedColor::BrightBlack as usize) as u8)
        }
        NamedColor::DimBlack
        | NamedColor::DimRed
        | NamedColor::DimGreen
        | NamedColor::DimYellow
        | NamedColor::DimBlue
        | NamedColor::DimMagenta
        | NamedColor::DimCyan
        | NamedColor::DimWhite => {
            let offset = if background { 40 } else { 30 };
            Some(offset + (raw - NamedColor::DimBlack as usize) as u8)
        }
        NamedColor::Foreground | NamedColor::BrightForeground | NamedColor::DimForeground => {
            Some(if background { 49 } else { 39 })
        }
        NamedColor::Background => Some(if background { 49 } else { 39 }),
        NamedColor::Cursor => Some(if background { 49 } else { 39 }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grid_chars(term: &ShadowTerminal) -> Vec<Vec<char>> {
        (0..term.rows())
            .map(|r| {
                (0..term.cols())
                    .map(|c| term.live_char(r, c).unwrap_or(' '))
                    .collect()
            })
            .collect()
    }

    #[test]
    fn snapshot_roundtrips_screen_and_cursor() {
        let mut source = ShadowTerminal::new(20, 4);
        source.feed(b"\x1b[1;31mred\x1b[0m plain\r\nsecond line");
        let snapshot = source.render_snapshot();
        let mut restored = ShadowTerminal::new(20, 4);
        restored.feed(&snapshot);
        assert_eq!(grid_chars(&source), grid_chars(&restored));
        assert_eq!(source.cursor_point(), restored.cursor_point());
        assert_eq!(source.template_style(), restored.template_style());
        assert_eq!(
            source.visible_cursor().is_some(),
            restored.visible_cursor().is_some()
        );
    }

    #[test]
    fn detects_alt_screen_and_hidden_cursor() {
        let mut term = ShadowTerminal::new(20, 4);
        assert!(term.can_predict());
        term.feed(b"\x1b[?25l");
        assert!(!term.can_predict());
        term.feed(b"\x1b[?25h\x1b[?1049h");
        assert!(term.alt_screen());
        assert!(!term.can_predict());
    }

    #[test]
    fn underlay_rejects_wide_and_hyperlink_cells() {
        let mut term = ShadowTerminal::new(10, 2);
        term.feed("a界b".as_bytes());
        assert!(term.underlay_cell(0, 0).is_some());
        assert!(term.underlay_cell(0, 1).is_none());
        assert!(term.underlay_cell(0, 2).is_none());
        assert!(term.underlay_cell(0, 3).is_some());

        let mut linked = ShadowTerminal::new(10, 2);
        linked.feed(b"\x1b]8;;https://example.com\x1b\\L\x1b]8;;\x1b\\");
        assert!(linked.underlay_cell(0, 0).is_none());
    }

    #[test]
    fn insert_mode_uses_ansi_mode_4_and_resets_cleanly() {
        let mut term = ShadowTerminal::new(10, 2);
        term.feed(b"\x1b[?4h");
        assert!(!term.mode().contains(TermMode::INSERT));
        term.feed(b"\x1b[4h");
        assert!(term.mode().contains(TermMode::INSERT));
        assert!(!term.can_predict());
        term.feed(SCREEN_RESET);
        assert!(!term.mode().contains(TermMode::INSERT));
    }

    #[test]
    fn partial_escape_sequences_and_osc_are_not_grounded() {
        let mut term = ShadowTerminal::new(20, 4);
        term.feed(b"ok\x1b[3");
        assert!(!term.is_grounded());
        assert!(!term.can_predict());
        assert!(!term.can_save_snapshot());
        term.feed(b"2mgreen");
        assert!(term.is_grounded());
        assert!(term.can_predict());
        term.feed(b"\x1b]0;title");
        assert!(!term.is_grounded());
        term.feed(b"\x07");
        assert!(term.is_grounded());
        term.feed(b"\x1bPq");
        assert!(!term.is_grounded());
        term.feed(b"\x1b\\");
        assert!(term.is_grounded());
    }

    #[test]
    fn synchronized_output_blocks_until_esu() {
        let mut term = ShadowTerminal::new(20, 4);
        term.feed(b"\x1b[?2026h");
        assert!(!term.is_grounded());
        assert!(!term.can_predict());
        assert!(!term.can_save_snapshot());
        term.feed(b"hello\x1b[?2026l");
        assert!(term.is_grounded());
        assert_eq!(term.live_char(0, 0), Some('h'));
        assert_eq!(term.live_char(0, 4), Some('o'));
    }

    #[test]
    fn snapshot_roundtrips_reporting_and_keyboard_modes() {
        let mut source = ShadowTerminal::new(20, 4);
        source.feed(b"\x1b[4h\x1b[?1h\x1b=\x1b[?2004h\x1b[?1002h\x1b[?1006h\x1b[?1004h");
        let modes = source.mode();
        assert!(modes.contains(TermMode::INSERT));
        assert!(modes.contains(TermMode::APP_CURSOR));
        assert!(modes.contains(TermMode::APP_KEYPAD));
        assert!(modes.contains(TermMode::BRACKETED_PASTE));
        assert!(modes.contains(TermMode::MOUSE_DRAG));
        assert!(modes.contains(TermMode::SGR_MOUSE));
        assert!(modes.contains(TermMode::FOCUS_IN_OUT));

        let snapshot = source.render_snapshot();
        let mut restored = ShadowTerminal::new(20, 4);
        restored.feed(&snapshot);
        assert_eq!(restored.mode() & modes, modes);
    }
}
