use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::ClientSessionStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};

use crate::error::ProtoError;
use crate::perms::check_private_file;
use crate::protocol::ALPN_PROTOCOL;

/// The explicit crypto provider used by every TLS/QUIC builder in the
/// workspace. Using an explicit `ring` provider means behaviour does not depend
/// on implicit feature selection.
#[allow(deprecated)]
pub fn ring_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Install the `ring` provider as the process-wide default. Idempotent: calling
/// it again when a provider is already installed is a no-op.
pub fn install_crypto_provider() -> Result<(), ProtoError> {
    if rustls::crypto::CryptoProvider::get_default().is_some() {
        return Ok(());
    }
    #[allow(deprecated)]
    match rustls::crypto::ring::default_provider().install_default() {
        Ok(()) => Ok(()),
        // Another thread may have installed the same provider between the
        // fast-path check above and this call.
        Err(_) if rustls::crypto::CryptoProvider::get_default().is_some() => Ok(()),
        Err(_) => Err(ProtoError::Tls(
            "failed to install ring crypto provider".into(),
        )),
    }
}

/// Load all certificates from a PEM file.
pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, ProtoError> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(ProtoError::Io)?;
    if certs.is_empty() {
        return Err(ProtoError::NoCertificates(path.to_path_buf()));
    }
    Ok(certs)
}

/// Load a private key (PKCS#8, PKCS#1, or SEC1 PEM) from a file. Enforces
/// owner-only permissions before reading the key material.
pub fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, ProtoError> {
    check_private_file(path)?;
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let key = rustls_pemfile::private_key(&mut reader).map_err(ProtoError::Io)?;
    key.ok_or_else(|| ProtoError::NoPrivateKey(path.to_path_buf()))
}

/// Load a PEM CA bundle into a `RootCertStore`, rejecting invalid certificates.
pub fn load_root_store(path: &Path) -> Result<RootCertStore, ProtoError> {
    let certs = load_certs(path)?;
    let mut store = RootCertStore::empty();
    for cert in certs {
        store
            .add(cert)
            .map_err(|source| ProtoError::InvalidCertificate {
                path: path.to_path_buf(),
                source,
            })?;
    }
    Ok(store)
}

/// Build a rustls server configuration requiring client certificates signed by
/// `ca_cert` (mutual TLS 1.3). Early data is enabled for QUIC 0-RTT with the
/// required `u32::MAX` limit.
pub fn build_server_tls(
    ca_cert: &Path,
    server_cert: &Path,
    server_key: &Path,
) -> Result<ServerConfig, ProtoError> {
    let provider = ring_crypto_provider();
    let roots = Arc::new(load_root_store(ca_cert)?);
    let verifier = WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
        .build()
        .map_err(|e| ProtoError::Tls(format!("client verifier: {e}")))?;
    let certs = load_certs(server_cert)?;
    let key = load_private_key(server_key)?;

    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ProtoError::Tls(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| ProtoError::Tls(e.to_string()))?;

    cfg.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    cfg.max_early_data_size = u32::MAX;
    cfg.send_tls13_tickets = 4;
    Ok(cfg)
}

/// Build a rustls client configuration that validates the server against
/// `ca_cert` and always presents the client certificate/key (mutual TLS 1.3).
/// `session_store` supplies persistent 0-RTT ticket storage.
pub fn build_client_tls(
    ca_cert: &Path,
    client_cert: &Path,
    client_key: &Path,
    session_store: Option<Arc<dyn ClientSessionStore>>,
) -> Result<ClientConfig, ProtoError> {
    let provider = ring_crypto_provider();
    let roots = load_root_store(ca_cert)?;
    let certs = load_certs(client_cert)?;
    let key = load_private_key(client_key)?;

    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ProtoError::Tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(|e| ProtoError::Tls(e.to_string()))?;

    cfg.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    cfg.enable_early_data = true;
    if let Some(store) = session_store {
        cfg.resumption = rustls::client::Resumption::store(store);
    }
    Ok(cfg)
}

/// Build a tuned QUIC transport configuration. Independent stream windows keep
/// the control stream responsive while the data stream carries heavy output.
pub fn build_transport_config(
    keep_alive: Duration,
    max_idle: Duration,
) -> Result<quinn::TransportConfig, ProtoError> {
    use quinn::{IdleTimeout, TransportConfig, VarInt};

    let mut transport = TransportConfig::default();
    transport.keep_alive_interval(Some(keep_alive));
    let idle = IdleTimeout::try_from(max_idle)
        .map_err(|e| ProtoError::Quic(format!("invalid idle timeout: {e}")))?;
    transport.max_idle_timeout(Some(idle));
    transport.max_concurrent_bidi_streams(VarInt::from_u32(16));
    transport.max_concurrent_uni_streams(VarInt::from_u32(16));
    // 8 MiB per-stream receive window, 16 MiB per-connection window.
    transport.stream_receive_window(VarInt::from_u32(8 * 1024 * 1024));
    transport.receive_window(VarInt::from_u32(16 * 1024 * 1024));
    transport.send_window(16 * 1024 * 1024);
    Ok(transport)
}

/// Build the full `quinn::ServerConfig` with mTLS and tuned transport.
pub fn build_server_config(
    ca_cert: &Path,
    server_cert: &Path,
    server_key: &Path,
    keep_alive: Duration,
    max_idle: Duration,
) -> Result<quinn::ServerConfig, ProtoError> {
    let tls = build_server_tls(ca_cert, server_cert, server_key)?;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|e| ProtoError::Quic(format!("QUIC server TLS config: {e}")))?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    cfg.transport_config(Arc::new(build_transport_config(keep_alive, max_idle)?));
    Ok(cfg)
}

/// Build the full `quinn::ClientConfig` with mTLS, optional persistent ticket
/// store, and tuned transport.
pub fn build_client_config(
    ca_cert: &Path,
    client_cert: &Path,
    client_key: &Path,
    session_store: Option<Arc<dyn ClientSessionStore>>,
    keep_alive: Duration,
    max_idle: Duration,
) -> Result<quinn::ClientConfig, ProtoError> {
    let tls = build_client_tls(ca_cert, client_cert, client_key, session_store)?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| ProtoError::Quic(format!("QUIC client TLS config: {e}")))?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
    cfg.transport_config(Arc::new(build_transport_config(keep_alive, max_idle)?));
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn transport_tuning_reflects_inputs() {
        let t = build_transport_config(Duration::from_secs(5), Duration::from_secs(30)).unwrap();
        let dbg = format!("{t:?}");
        assert!(dbg.contains("keep_alive_interval: Some(5s)"), "{dbg}");
        assert!(dbg.contains("max_idle_timeout: Some(30000)"), "{dbg}");
        assert!(dbg.contains("stream_receive_window: 8388608"), "{dbg}");
    }

    #[test]
    fn crypto_provider_install_is_idempotent() {
        install_crypto_provider().unwrap();
        install_crypto_provider().unwrap();
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());
    }
}
