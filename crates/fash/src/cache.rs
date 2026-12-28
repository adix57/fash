//! Private cache of rendered terminal screens for instant attach.
//!
//! Files live under the per-user state directory (`0700` dir, `0600` files),
//! contain rendered ANSI plus the session id and output offset they represent,
//! and are validated against the target, attach key, terminal size, age, and
//! the session id/offset returned by the server before being used.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::config::Target;

const MAGIC: &[u8; 8] = b"FASHSRC1";
const CACHE_VERSION: u32 = 1;
const FILE_SUFFIX: &str = "screen";
const MAX_SCREEN_ANSI: usize = 4 * 1024 * 1024;
const MAX_CACHE_AGE_SECS: u64 = 30 * 24 * 60 * 60;
const MAX_FUTURE_SKEW_SECS: u64 = 300;

#[derive(Debug, thiserror::Error)]
pub enum CacheError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("screen cache path {0} is not a private directory")]
    NotPrivateDir(PathBuf),
    #[error("screen cache payload too large: {0} bytes")]
    TooLarge(usize),
    #[error("screen cache encode failed: {0}")]
    Encode(String),
}

#[derive(Debug, Clone)]
pub struct CachedScreen {
    pub session_id: String,
    pub cols: u16,
    pub rows: u16,
    pub stream_offset: u64,
    pub screen_ansi: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
struct CacheFile {
    version: u32,
    target: String,
    key: String,
    session_id: String,
    cols: u16,
    rows: u16,
    stream_offset: u64,
    saved_unix_secs: u64,
    screen_ansi: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ScreenCache {
    dir: PathBuf,
}

impl ScreenCache {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn file_path(&self, target: &str, key: &str) -> PathBuf {
        let mut material = Vec::with_capacity(target.len() + key.len() + 1);
        material.extend_from_slice(target.as_bytes());
        material.push(0);
        material.extend_from_slice(key.as_bytes());
        self.dir
            .join(format!("{:016x}.{}", fnv1a64(&material), FILE_SUFFIX))
    }

    /// Load a cached screen. Any permission, integrity, age, or validation
    /// failure fails closed and returns `None`.
    pub fn load(
        &self,
        target: &str,
        key: &str,
        expected_cols: u16,
        expected_rows: u16,
    ) -> Option<CachedScreen> {
        if !is_private_dir(&self.dir) {
            return None;
        }
        let path = self.file_path(target, key);
        if !is_private_regular_file(&path) {
            return None;
        }
        let meta = std::fs::symlink_metadata(&path).ok()?;
        if meta.len() > (MAX_SCREEN_ANSI as u64 + 64 * 1024) {
            return None;
        }
        let bytes = std::fs::read(&path).ok()?;
        let file = decode_file(&bytes)?;
        if file.version != CACHE_VERSION
            || file.target != target
            || file.key != key
            || file.cols != expected_cols
            || file.rows != expected_rows
            || file.screen_ansi.len() > MAX_SCREEN_ANSI
        {
            return None;
        }
        let now = unix_now();
        if file.saved_unix_secs > now.saturating_add(MAX_FUTURE_SKEW_SECS) {
            return None;
        }
        if now.saturating_sub(file.saved_unix_secs) > MAX_CACHE_AGE_SECS {
            return None;
        }
        Some(CachedScreen {
            session_id: file.session_id,
            cols: file.cols,
            rows: file.rows,
            stream_offset: file.stream_offset,
            screen_ansi: file.screen_ansi,
        })
    }

    pub fn save(&self, target: &str, key: &str, snapshot: &CachedScreen) -> Result<(), CacheError> {
        if snapshot.screen_ansi.len() > MAX_SCREEN_ANSI {
            return Err(CacheError::TooLarge(snapshot.screen_ansi.len()));
        }
        ensure_private_dir(&self.dir)?;
        let file = CacheFile {
            version: CACHE_VERSION,
            target: target.to_string(),
            key: key.to_string(),
            session_id: snapshot.session_id.clone(),
            cols: snapshot.cols,
            rows: snapshot.rows,
            stream_offset: snapshot.stream_offset,
            saved_unix_secs: unix_now(),
            screen_ansi: snapshot.screen_ansi.clone(),
        };
        let payload =
            postcard::to_allocvec(&file).map_err(|e| CacheError::Encode(e.to_string()))?;
        let mut data = Vec::with_capacity(MAGIC.len() + payload.len());
        data.extend_from_slice(MAGIC);
        data.extend_from_slice(&payload);

        let final_path = self.file_path(target, key);
        static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let temp_path = self
            .dir
            .join(format!(".screen-{}-{seq}.tmp", std::process::id()));

        let result = (|| -> Result<(), CacheError> {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut handle = options.open(&temp_path).map_err(|source| CacheError::Io {
                path: temp_path.clone(),
                source,
            })?;
            handle.write_all(&data).map_err(|source| CacheError::Io {
                path: temp_path.clone(),
                source,
            })?;
            handle.flush().map_err(|source| CacheError::Io {
                path: temp_path.clone(),
                source,
            })?;
            drop(handle);
            tighten_file(&temp_path).map_err(|source| CacheError::Io {
                path: temp_path.clone(),
                source,
            })?;
            std::fs::rename(&temp_path, &final_path).map_err(|source| CacheError::Io {
                path: final_path.clone(),
                source,
            })?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temp_path);
        }
        result
    }

    pub fn save_keys(
        &self,
        target: &str,
        keys: &[String],
        snapshot: &CachedScreen,
    ) -> Result<(), CacheError> {
        for key in keys {
            self.save(target, key, snapshot)?;
        }
        Ok(())
    }
}

fn decode_file(data: &[u8]) -> Option<CacheFile> {
    let payload = data.strip_prefix(MAGIC)?;
    let (file, rest) = postcard::take_from_bytes::<CacheFile>(payload).ok()?;
    if !rest.is_empty() {
        return None;
    }
    Some(file)
}

/// Stable identity of a host target for cache keying.
pub fn target_fingerprint(target: &Target) -> String {
    format!(
        "{}:{}|{}|{}",
        target.address, target.port, target.server_name, target.label
    )
}

pub fn session_cache_key(session_id: &str) -> String {
    format!("session:{session_id}")
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_private_dir(dir: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return false;
        }
    }
    true
}

fn is_private_regular_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return false;
        }
    }
    true
}

fn ensure_private_dir(dir: &Path) -> Result<(), CacheError> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(CacheError::NotPrivateDir(dir.to_path_buf()));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dir).map_err(|source| CacheError::Io {
                path: dir.to_path_buf(),
                source,
            })?;
        }
        Err(source) => {
            return Err(CacheError::Io {
                path: dir.to_path_buf(),
                source,
            })
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(
            |source| CacheError::Io {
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
    Ok(())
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

    fn sample() -> CachedScreen {
        CachedScreen {
            session_id: "abc123".into(),
            cols: 80,
            rows: 24,
            stream_offset: 42,
            screen_ansi: b"\x1b[2Jhello".to_vec(),
        }
    }

    #[test]
    fn roundtrip_and_private_permissions() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("screens");
        let cache = ScreenCache::new(dir.clone());
        cache.save("target", "key", &sample()).unwrap();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let path = cache.file_path("target", "key");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let loaded = cache.load("target", "key", 80, 24).unwrap();
        assert_eq!(loaded.session_id, "abc123");
        assert_eq!(loaded.stream_offset, 42);
        assert_eq!(loaded.screen_ansi, b"\x1b[2Jhello");
    }

    #[test]
    fn rejects_non_private_or_mismatched_entries() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("screens");
        let cache = ScreenCache::new(dir.clone());
        cache.save("target", "key", &sample()).unwrap();
        let path = cache.file_path("target", "key");

        assert!(cache.load("other", "key", 80, 24).is_none());
        assert!(cache.load("target", "other", 80, 24).is_none());
        assert!(cache.load("target", "key", 81, 24).is_none());

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(cache.load("target", "key", 80, 24).is_none());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(cache.load("target", "key", 80, 24).is_some());

        std::fs::write(&path, b"corrupt").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(cache.load("target", "key", 80, 24).is_none());
    }

    #[test]
    fn rejects_symlinks_and_non_private_dir() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("screens");
        let cache = ScreenCache::new(dir.clone());
        cache.save("target", "key", &sample()).unwrap();

        let link = root.path().join("link");
        std::os::unix::fs::symlink(cache.file_path("target", "key"), &link).unwrap();
        let symlink_cache = ScreenCache::new(root.path().to_path_buf());
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        // A file created through a symlink name is not read.
        assert!(symlink_cache.load("target", "key", 80, 24).is_none());

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(cache.load("target", "key", 80, 24).is_none());

        let real = root.path().join("real");
        std::fs::create_dir_all(&real).unwrap();
        let dir_link = root.path().join("dir-link");
        std::os::unix::fs::symlink(&real, &dir_link).unwrap();
        let linked = ScreenCache::new(dir_link);
        assert!(linked.save("target", "key", &sample()).is_err());
        assert!(linked.load("target", "key", 80, 24).is_none());
    }

    #[test]
    fn rejects_stale_and_future_entries() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("screens");
        let cache = ScreenCache::new(dir.clone());
        cache.save("target", "key", &sample()).unwrap();
        let path = cache.file_path("target", "key");
        let bytes = std::fs::read(&path).unwrap();
        let payload = bytes.strip_prefix(MAGIC).unwrap();
        let (mut file, rest) = postcard::take_from_bytes::<CacheFile>(payload).unwrap();
        assert!(rest.is_empty());

        file.saved_unix_secs = unix_now().saturating_sub(MAX_CACHE_AGE_SECS + 10);
        write_private_file(&path, &encode_for_test(&file));
        assert!(cache.load("target", "key", 80, 24).is_none());

        file.saved_unix_secs = unix_now().saturating_add(MAX_FUTURE_SKEW_SECS + 10);
        write_private_file(&path, &encode_for_test(&file));
        assert!(cache.load("target", "key", 80, 24).is_none());
    }

    fn encode_for_test(file: &CacheFile) -> Vec<u8> {
        let payload = postcard::to_allocvec(file).unwrap();
        let mut data = MAGIC.to_vec();
        data.extend_from_slice(&payload);
        data
    }

    fn write_private_file(path: &Path, data: &[u8]) {
        std::fs::write(path, data).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}
