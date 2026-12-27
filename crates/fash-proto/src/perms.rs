use std::path::Path;

use crate::error::ProtoError;

/// Fail-closed permission check: config files and private keys must not be
/// accessible by group or other (`mode & 0o077 == 0`).
#[cfg(unix)]
pub fn check_private_file(path: &Path) -> Result<(), ProtoError> {
    use std::os::unix::fs::PermissionsExt;

    let meta = std::fs::metadata(path)?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(ProtoError::InsecurePermissions {
            path: path.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn check_private_file(_path: &Path) -> Result<(), ProtoError> {
    Ok(())
}

/// Mode of a file/directory, masked to permission bits.
#[cfg(unix)]
pub fn file_mode(path: &Path) -> Result<u32, ProtoError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path)?;
    Ok(meta.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
pub fn file_mode(_path: &Path) -> Result<u32, ProtoError> {
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn rejects_group_and_world_readable_config_or_key() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "fash-perms-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("secret.key");
        std::fs::write(&file, b"not-a-real-key").unwrap();

        for (mode, should_pass) in [
            (0o644, false),
            (0o640, false),
            (0o604, false),
            (0o660, false),
            (0o601, false),
            (0o600, true),
            (0o400, true),
        ] {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            let res = check_private_file(&file);
            assert_eq!(res.is_ok(), should_pass, "mode {mode:o} check gave {res:?}");
            if let Err(ProtoError::InsecurePermissions { mode: got, .. }) = res {
                assert_eq!(got, mode);
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
