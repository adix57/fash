//! Shared protocol, framing, TLS/mTLS, and permission helpers for `fash`.

pub mod error;
pub mod frame;
pub mod perms;
pub mod protocol;
pub mod tls;

pub use error::ProtoError;
pub use frame::{decode_frame, decode_payload, encode_frame, read_frame, write_frame};
pub use perms::{check_private_file, file_mode};
pub use protocol::{
    client_ident, ClientMessage, ServerMessage, SessionInfo, SignalKind, ALPN_PROTOCOL,
    MAX_FRAME_LEN, PROTOCOL_VERSION,
};
pub use tls::{
    build_client_config, build_client_tls, build_server_config, build_server_tls,
    build_transport_config, install_crypto_provider, load_certs, load_private_key, load_root_store,
    ring_crypto_provider,
};
