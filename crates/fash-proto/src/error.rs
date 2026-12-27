use std::path::PathBuf;

/// Shared error type for protocol framing, TLS material loading, and
/// permission validation.
#[derive(Debug, thiserror::Error)]
pub enum ProtoError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("postcard encode error: {0}")]
    Encode(String),

    #[error("postcard decode error: {0}")]
    Decode(String),

    #[error("frame length {len} exceeds maximum {max}")]
    FrameTooLarge { len: usize, max: usize },

    #[error("truncated frame")]
    TruncatedFrame,

    #[error("empty frame")]
    EmptyFrame,

    #[error("insecure permissions {mode:04o} on {path}: group/other access is forbidden")]
    InsecurePermissions { path: PathBuf, mode: u32 },

    #[error("no certificates found in {0}")]
    NoCertificates(PathBuf),

    #[error("no private key found in {0}")]
    NoPrivateKey(PathBuf),

    #[error("invalid certificate in {path}: {source}")]
    InvalidCertificate {
        path: PathBuf,
        source: rustls::Error,
    },

    #[error("TLS configuration error: {0}")]
    Tls(String),

    #[error("QUIC configuration error: {0}")]
    Quic(String),
}
