use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rustls::client::danger::ServerCertVerifier;
use rustls::client::{
    ClientSessionStore, ResolvesClientCert, Tls12ClientSessionValue, Tls13ClientSessionValue,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::ServerName;
use rustls::NamedGroup;

use crate::config::default_tickets_dir;

const MAGIC: &[u8; 8] = b"FASHTKT1";
const FILE_SUFFIX: &str = "ticket";

#[derive(Debug, thiserror::Error)]
pub enum TicketError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("ticket path {0} is not a private directory")]
    NotPrivateDir(PathBuf),
    #[error("HOME/XDG_STATE_HOME is not set")]
    NoStateDir,
}

#[derive(Debug, Default)]
struct StoreState {
    kx_hints: HashMap<String, NamedGroup>,
    tickets: HashMap<String, Vec<u8>>,
}

/// Persistent TLS 1.3 ticket store backing a directory of owner-only files.
///
/// Rustls calls [`Self::insert_tls13_ticket`] when the server sends
/// NewSessionTicket messages. The opaque ticket (including the resumption
/// secret) is persisted as a `0600` file; on the next process start,
/// [`Self::take_tls13_ticket_persistent`] reconstructs a rustls
/// `Tls13ClientSessionValue` bound to the current TLS configuration and
/// consumes the file.
#[derive(Debug)]
pub struct PersistentTicketStore {
    dir: PathBuf,
    scope: String,
    state: Mutex<StoreState>,
}

impl PersistentTicketStore {
    /// Open (or create) the ticket directory with mode 0700 and load any
    /// existing ticket files, tightening their permissions to 0600.
    pub fn open(dir: PathBuf) -> Result<Arc<Self>, TicketError> {
        Self::open_scoped(dir, String::new())
    }

    /// Open the ticket store scoped to a trust configuration (CA, client
    /// identity, and server name). Tickets from another scope are never
    /// loaded or returned, so a ticket obtained under one TLS identity cannot
    /// bypass certificate verification for a differently configured target.
    pub fn open_scoped(dir: PathBuf, scope: String) -> Result<Arc<Self>, TicketError> {
        ensure_private_dir(&dir)?;
        let store = Self {
            dir,
            scope,
            state: Mutex::new(StoreState::default()),
        };
        store.load_existing();
        Ok(Arc::new(store))
    }

    /// Open the default ticket directory (`~/.local/state/fash/tickets`).
    pub fn open_default() -> Result<Arc<Self>, TicketError> {
        let dir = default_tickets_dir().map_err(|_| TicketError::NoStateDir)?;
        Self::open(dir)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn ticket_count(&self) -> usize {
        lock_state(&self.state).tickets.len()
    }

    pub fn has_ticket(&self, server_name: &str) -> bool {
        let key = self.scoped_key(server_name);
        lock_state(&self.state).tickets.contains_key(&key)
    }

    fn scoped_key(&self, server_name: &str) -> String {
        if self.scope.is_empty() {
            server_name.to_string()
        } else {
            format!("{}\x1f{server_name}", self.scope)
        }
    }

    fn owns_key(&self, key: &str) -> bool {
        if self.scope.is_empty() {
            true
        } else {
            key.strip_prefix(&self.scope)
                .is_some_and(|rest| rest.starts_with('\x1f'))
        }
    }

    #[cfg(test)]
    fn file_path(&self, server_name: &str) -> PathBuf {
        self.file_path_for_key(&self.scoped_key(server_name))
    }

    fn file_path_for_key(&self, key: &str) -> PathBuf {
        self.dir
            .join(format!("{:016x}.{}", fnv1a64(key.as_bytes()), FILE_SUFFIX))
    }

    fn load_existing(&self) {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) => {
                tracing::debug!(dir = %self.dir.display(), "failed to read ticket dir: {e}");
                return;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some(FILE_SUFFIX) {
                continue;
            }
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(_) => continue,
            };
            if !meta.file_type().is_file() {
                // Refuse to follow symlinks or read directories.
                continue;
            }
            if let Err(e) = tighten_file(&path) {
                tracing::warn!(path = %path.display(), "failed to tighten ticket permissions: {e}");
                continue;
            }
            let bytes = match std::fs::read(&path) {
                Ok(bytes) => bytes,
                Err(e) => {
                    tracing::warn!(path = %path.display(), "failed to read ticket file: {e}");
                    continue;
                }
            };
            if let Some((key, ticket)) = decode_file(&bytes) {
                if !self.owns_key(&key) {
                    continue;
                }
                let expected = self.file_path_for_key(&key);
                if expected == path {
                    lock_state(&self.state).tickets.insert(key, ticket);
                }
            }
        }
    }

    #[cfg(test)]
    fn persist(&self, server_name: &str, ticket: &[u8]) {
        let key = self.scoped_key(server_name);
        self.persist_key(&key, ticket);
    }

    fn persist_key(&self, key: &str, ticket: &[u8]) {
        if let Err(e) = self.write_ticket_file(key, ticket) {
            tracing::warn!(dir = %self.dir.display(), "failed to persist TLS ticket: {e}");
        }
    }

    fn write_ticket_file(&self, key: &str, ticket: &[u8]) -> Result<(), TicketError> {
        ensure_private_dir(&self.dir)?;
        let final_path = self.file_path_for_key(key);
        let data = encode_file(key, ticket);
        static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let temp_path = self.dir.join(format!(
            ".{:016x}.{}.{}.tmp",
            fnv1a64(key.as_bytes()),
            std::process::id(),
            seq
        ));

        let write_result = (|| -> Result<(), TicketError> {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&temp_path).map_err(|source| TicketError::Io {
                path: temp_path.clone(),
                source,
            })?;
            file.write_all(&data).map_err(|source| TicketError::Io {
                path: temp_path.clone(),
                source,
            })?;
            file.flush().map_err(|source| TicketError::Io {
                path: temp_path.clone(),
                source,
            })?;
            drop(file);
            tighten_file(&temp_path).map_err(|source| TicketError::Io {
                path: temp_path.clone(),
                source,
            })?;
            std::fs::rename(&temp_path, &final_path).map_err(|source| TicketError::Io {
                path: final_path.clone(),
                source,
            })?;
            Ok(())
        })();

        if write_result.is_err() {
            let _ = std::fs::remove_file(&temp_path);
        }
        write_result
    }

    fn remove_ticket_file(&self, key: &str) {
        let path = self.file_path_for_key(key);
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!(path = %path.display(), "failed to remove consumed ticket: {e}");
            }
        }
    }
}

impl ClientSessionStore for PersistentTicketStore {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: NamedGroup) {
        let key = self.scoped_key(server_name.to_str().as_ref());
        lock_state(&self.state).kx_hints.insert(key, group);
    }

    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<NamedGroup> {
        let key = self.scoped_key(server_name.to_str().as_ref());
        lock_state(&self.state).kx_hints.get(&key).copied()
    }

    fn set_tls12_session(
        &self,
        _server_name: ServerName<'static>,
        _value: Tls12ClientSessionValue,
    ) {
        // fash requires TLS 1.3; TLS 1.2 sessions are not stored.
    }

    fn tls12_session(&self, _server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        None
    }

    fn remove_tls12_session(&self, _server_name: &ServerName<'static>) {}

    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: Tls13ClientSessionValue,
    ) {
        let key = self.scoped_key(server_name.to_str().as_ref());
        let raw = value.to_persisted();
        lock_state(&self.state)
            .tickets
            .insert(key.clone(), raw.clone());
        self.persist_key(&key, &raw);
    }

    fn take_tls13_ticket(
        &self,
        _server_name: &ServerName<'static>,
    ) -> Option<Tls13ClientSessionValue> {
        // Reconstructing a ticket requires the active crypto provider and
        // configuration bindings; rustls calls take_tls13_ticket_persistent
        // instead (see the vendored patch).
        None
    }

    fn take_tls13_ticket_persistent(
        &self,
        server_name: &ServerName<'static>,
        provider: &Arc<CryptoProvider>,
        server_cert_verifier: &Arc<dyn ServerCertVerifier>,
        client_creds: &Arc<dyn ResolvesClientCert>,
    ) -> Option<Tls13ClientSessionValue> {
        let key = self.scoped_key(server_name.to_str().as_ref());
        let raw = lock_state(&self.state).tickets.remove(&key)?;
        // A ticket is single-use; consume the persisted copy as well so it can
        // never be replayed by a later process.
        self.remove_ticket_file(&key);
        Tls13ClientSessionValue::from_persisted(
            &raw,
            provider.as_ref(),
            server_cert_verifier,
            client_creds,
        )
    }
}

fn lock_state(mutex: &Mutex<StoreState>) -> std::sync::MutexGuard<'_, StoreState> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn ensure_private_dir(dir: &Path) -> Result<(), TicketError> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(TicketError::NotPrivateDir(dir.to_path_buf()));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dir).map_err(|source| TicketError::Io {
                path: dir.to_path_buf(),
                source,
            })?;
        }
        Err(source) => {
            return Err(TicketError::Io {
                path: dir.to_path_buf(),
                source,
            })
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(
            |source| TicketError::Io {
                path: dir.to_path_buf(),
                source,
            },
        )?;
    }
    Ok(())
}

fn tighten_file(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    let _ = File::open(path)?;
    Ok(())
}

fn encode_file(server_name: &str, ticket: &[u8]) -> Vec<u8> {
    let name = server_name.as_bytes();
    let mut out = Vec::with_capacity(8 + 2 + name.len() + 4 + ticket.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(&(ticket.len() as u32).to_be_bytes());
    out.extend_from_slice(ticket);
    out
}

fn decode_file(data: &[u8]) -> Option<(String, Vec<u8>)> {
    if data.len() < 8 + 2 || &data[..8] != MAGIC {
        return None;
    }
    let mut pos = 8;
    let name_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let name_end = pos.checked_add(name_len)?;
    let name = String::from_utf8(data.get(pos..name_end)?.to_vec()).ok()?;
    pos = name_end;
    let len_end = pos.checked_add(4)?;
    let ticket_len = u32::from_be_bytes(data.get(pos..len_end)?.try_into().ok()?) as usize;
    pos = len_end;
    let ticket_end = pos.checked_add(ticket_len)?;
    if ticket_end != data.len() {
        return None;
    }
    let ticket = data.get(pos..ticket_end)?.to_vec();
    Some((name, ticket))
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn creates_private_dir_and_persists_files_0600() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("tickets");
        let store = PersistentTicketStore::open(dir.clone()).unwrap();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );

        store.persist("127.0.0.1", b"opaque-ticket-bytes");
        let path = store.file_path("127.0.0.1");
        assert!(path.exists());
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let (name, ticket) = decode_file(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(name, "127.0.0.1");
        assert_eq!(ticket, b"opaque-ticket-bytes");
        let reopened = PersistentTicketStore::open(dir.clone()).unwrap();
        assert!(reopened.has_ticket("127.0.0.1"));
        assert_eq!(reopened.ticket_count(), 1);
    }

    #[test]
    fn tightens_existing_permissions_and_ignores_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("tickets");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let store = PersistentTicketStore::open(dir.clone()).unwrap();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let file = store.file_path("example");
        std::fs::write(&file, encode_file("example", b"abc")).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();

        let other = root.path().join("secret");
        std::fs::write(&other, encode_file("example", b"evil")).unwrap();
        let link = store.file_path("link");
        std::os::unix::fs::symlink(&other, &link).unwrap();

        let reopened = PersistentTicketStore::open(dir.clone()).unwrap();
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(reopened.has_ticket("example"));
        // The symlink target and link are ignored, never read into the store.
        assert!(!reopened.has_ticket("link"));
        assert_eq!(reopened.ticket_count(), 1);
    }

    #[test]
    fn rejects_symlink_ticket_dir() {
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real");
        std::fs::create_dir_all(&real).unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(matches!(
            PersistentTicketStore::open(link).unwrap_err(),
            TicketError::NotPrivateDir(_)
        ));
    }

    #[test]
    fn scoped_stores_do_not_share_tickets() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("tickets");
        let a = PersistentTicketStore::open_scoped(dir.clone(), "scope-a".into()).unwrap();
        a.persist("example", b"ticket-a");
        assert!(a.file_path("example").exists());
        assert_ne!(a.file_path("example"), {
            let b = PersistentTicketStore::open_scoped(dir.clone(), "scope-b".into()).unwrap();
            b.file_path("example")
        });

        let b = PersistentTicketStore::open_scoped(dir.clone(), "scope-b".into()).unwrap();
        assert!(!b.has_ticket("example"));
        assert_eq!(b.ticket_count(), 0);
        let a = PersistentTicketStore::open_scoped(dir, "scope-a".into()).unwrap();
        assert!(a.has_ticket("example"));
        assert_eq!(a.ticket_count(), 1);
    }

    #[test]
    fn roundtrip_file_encoding_and_corruption_rejected() {
        let data = encode_file("host.example", b"\x00\x01\x02");
        assert_eq!(
            decode_file(&data).unwrap(),
            ("host.example".into(), vec![0, 1, 2])
        );
        let mut truncated = data.clone();
        truncated.pop();
        assert!(decode_file(&truncated).is_none());
        let mut bad_magic = data.clone();
        bad_magic[0] = b'X';
        assert!(decode_file(&bad_magic).is_none());
    }
}
