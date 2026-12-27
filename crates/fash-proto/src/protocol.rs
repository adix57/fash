use serde::{Deserialize, Serialize};

/// Wire protocol version carried in [`ClientMessage::Hello`].
pub const PROTOCOL_VERSION: u16 = 1;

/// ALPN protocol identifier used by QUIC/TLS.
pub const ALPN_PROTOCOL: &[u8] = b"fash/1";

/// Maximum payload size of a single control frame (16 MiB).
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

/// Out-of-band signals injected into the PTY from the control stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignalKind {
    /// Ctrl-C (0x03) -> SIGINT to the foreground process group.
    Interrupt,
    /// Ctrl-\\ (0x1c) -> SIGQUIT.
    Quit,
    /// Ctrl-Z (0x1a) -> SIGTSTP.
    Suspend,
    /// Ctrl-D / EOF-like terminate signal via the tty (0x04) is left to the
    /// data stream; this variant sends SIGHUP to the session leader via the
    /// terminal hangup character.
    Terminate,
}

impl SignalKind {
    /// The control byte written to the PTY master so the line discipline
    /// delivers the signal to the foreground process group.
    pub const fn control_byte(self) -> u8 {
        match self {
            SignalKind::Interrupt => 0x03,
            SignalKind::Quit => 0x1c,
            SignalKind::Suspend => 0x1a,
            SignalKind::Terminate => 0x04,
        }
    }
}

/// Summary of a live session returned by [`ServerMessage::SessionList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub id: String,
    pub name: String,
    pub pid: u32,
    pub uptime_secs: u64,
    pub attached: bool,
}

/// Control-stream frames sent by the client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientMessage {
    Hello {
        version: u16,
        client: String,
    },
    ListSessions,
    AttachOrCreate {
        session_id: Option<String>,
        name: Option<String>,
        cols: u16,
        rows: u16,
    },
    Resize {
        cols: u16,
        rows: u16,
    },
    UrgentSignal(SignalKind),
    Detach,
    KillSession(String),
    Ping(u64),
}

/// Control-stream frames sent by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerMessage {
    Pong(u64),
    SessionList(Vec<SessionInfo>),
    Attached {
        session_id: String,
        replay_bytes: Vec<u8>,
    },
    SessionExited(i32),
    Error(String),
}

/// Human-readable protocol version string for `Hello`.
pub fn client_ident() -> String {
    format!("fash/{}", env!("CARGO_PKG_VERSION"))
}
