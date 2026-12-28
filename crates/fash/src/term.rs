use std::io::IsTerminal;
use std::sync::Once;

use crossterm::terminal;
use fash_proto::SignalKind;

/// RAII guard that enables terminal raw mode and always restores it on drop.
/// Also installs a panic hook that restores the terminal before the default
/// panic message is printed.
pub struct RawModeGuard {
    active: bool,
}

impl RawModeGuard {
    pub fn enter() -> anyhow::Result<Self> {
        install_panic_hook();
        let active = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
        if active {
            terminal::enable_raw_mode()?;
        }
        Ok(Self { active })
    }

    pub fn is_active(&self) -> bool {
        self.active
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = terminal::disable_raw_mode();
        }
    }
}

pub fn install_panic_hook() {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let _ = terminal::disable_raw_mode();
            previous(info);
        }));
    });
}

/// Current terminal size, with an 80x24 fallback when not a TTY.
pub fn terminal_size() -> (u16, u16) {
    match terminal::size() {
        Ok((cols, rows)) => (cols.max(1), rows.max(1)),
        Err(_) => (80, 24),
    }
}

/// Subscribe to SIGWINCH.
#[cfg(unix)]
pub fn window_change_signal() -> std::io::Result<tokio::signal::unix::Signal> {
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())
}

/// State machine for the detach escape sequence:
///
/// * `detach_key` then `d` -> detach (returned as `true`)
/// * `detach_key` then `detach_key` -> forward one literal `detach_key`
/// * `detach_key` then any other byte -> forward `detach_key` and that byte
/// * a lone trailing `detach_key` is flushed as a literal byte on EOF
#[derive(Debug, Clone)]
pub struct DetachMachine {
    detach_key: u8,
    pending: bool,
    allow_draft: bool,
    draft_requested: bool,
}

impl DetachMachine {
    pub fn new(detach_key: u8) -> Self {
        Self {
            detach_key,
            pending: false,
            allow_draft: false,
            draft_requested: false,
        }
    }

    pub(crate) fn enable_draft(&mut self) {
        self.allow_draft = true;
    }

    pub(crate) fn take_draft_request(&mut self) -> bool {
        std::mem::take(&mut self.draft_requested)
    }

    pub fn is_pending(&self) -> bool {
        self.pending
    }

    /// Process input bytes. Accumulates raw bytes to send to the PTY in
    /// `data` and out-of-band signals in `urgent`. Returns `true` if a detach
    /// request was encountered.
    pub fn process(
        &mut self,
        input: &[u8],
        data: &mut Vec<u8>,
        urgent: &mut Vec<SignalKind>,
    ) -> bool {
        for &byte in input {
            if self.pending {
                self.pending = false;
                if self.allow_draft && byte == b'e' {
                    self.draft_requested = true;
                    continue;
                }
                if byte == b'd' {
                    return true;
                } else if byte == self.detach_key {
                    data.push(self.detach_key);
                    continue;
                } else {
                    // Escaped prefix: forward the prefix literally followed by
                    // the byte without interpreting it.
                    data.push(self.detach_key);
                    data.push(byte);
                    continue;
                }
            }
            if byte == self.detach_key {
                self.pending = true;
            } else {
                match byte {
                    0x03 => urgent.push(SignalKind::Interrupt),
                    0x1c => urgent.push(SignalKind::Quit),
                    0x1a => urgent.push(SignalKind::Suspend),
                    other => data.push(other),
                }
            }
        }
        false
    }

    /// Flush a pending prefix byte (used on stdin EOF).
    pub fn flush_pending(&mut self, data: &mut Vec<u8>) {
        if self.pending {
            self.pending = false;
            data.push(self.detach_key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detach_sequence_detaches() {
        let mut m = DetachMachine::new(0x1d);
        let mut data = Vec::new();
        let mut urgent = Vec::new();
        assert!(!m.process(b"echo hi", &mut data, &mut urgent));
        assert_eq!(data, b"echo hi");
        data.clear();
        assert!(m.process(&[0x1d, b'd'], &mut data, &mut urgent));
        assert!(data.is_empty());
        assert!(urgent.is_empty());
    }

    #[test]
    fn double_prefix_forwards_literal() {
        let mut m = DetachMachine::new(0x1d);
        let mut data = Vec::new();
        let mut urgent = Vec::new();
        assert!(!m.process(&[0x1d, 0x1d], &mut data, &mut urgent));
        assert_eq!(data, &[0x1d]);
        data.clear();
        assert!(!m.process(b"d", &mut data, &mut urgent));
        assert_eq!(data, b"d");
    }

    #[test]
    fn prefix_then_other_forwards_both_including_split_chunks() {
        let mut m = DetachMachine::new(0x1d);
        let mut data = Vec::new();
        let mut urgent = Vec::new();
        assert!(!m.process(&[0x1d], &mut data, &mut urgent));
        assert!(m.is_pending());
        assert!(!m.process(b"x", &mut data, &mut urgent));
        assert_eq!(data, &[0x1d, b'x']);
    }

    #[test]
    fn signals_are_intercepted_out_of_band() {
        let mut m = DetachMachine::new(0x1d);
        let mut data = Vec::new();
        let mut urgent = Vec::new();
        assert!(!m.process(b"a\x03b\x1c\x1a", &mut data, &mut urgent));
        assert_eq!(data, b"ab");
        assert_eq!(
            urgent,
            vec![SignalKind::Interrupt, SignalKind::Quit, SignalKind::Suspend]
        );
    }

    #[test]
    fn lone_prefix_flushes_on_eof() {
        let mut m = DetachMachine::new(0x1d);
        let mut data = Vec::new();
        let mut urgent = Vec::new();
        assert!(!m.process(&[0x1d], &mut data, &mut urgent));
        m.flush_pending(&mut data);
        assert_eq!(data, &[0x1d]);
        assert!(!m.is_pending());
    }
}
