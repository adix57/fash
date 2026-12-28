use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use fash_proto::check_private_file;
use serde::Deserialize;

/// Default QUIC port for `fashd`.
pub const DEFAULT_PORT: u16 = 7420;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub network: NetworkConfig,
    pub tls: TlsConfig,
    #[serde(default)]
    pub pty: PtyConfig,
    #[serde(default)]
    pub auth: AuthConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    /// Client certificate fingerprint to Unix account mappings used by system mode.
    #[serde(default)]
    pub users: Vec<ClientUserMapping>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientUserMapping {
    pub client_cert_sha256: String,
    pub unix_user: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemUser {
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
    pub shell: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    /// Explicit VPN IP to bind to. Mutually exclusive with `interface`.
    #[serde(default)]
    pub bind_ip: Option<IpAddr>,
    /// Network interface whose first address is used. Mutually exclusive with
    /// `bind_ip`.
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_keepalive_secs")]
    pub keepalive_interval_secs: u64,
    #[serde(default = "default_idle_timeout_secs")]
    pub max_idle_timeout_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    pub ca_cert: PathBuf,
    pub server_cert: PathBuf,
    pub server_key: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtyConfig {
    #[serde(default)]
    pub shell: Option<String>,
    #[serde(default = "default_prewarm_count")]
    pub prewarm_count: usize,
    #[serde(default = "default_max_sessions")]
    pub max_sessions: usize,
    #[serde(default = "default_replay_buffer_bytes")]
    pub replay_buffer_bytes: usize,
    #[serde(default = "default_term")]
    pub default_term: String,
}

impl Default for PtyConfig {
    fn default() -> Self {
        Self {
            shell: None,
            prewarm_count: default_prewarm_count(),
            max_sessions: default_max_sessions(),
            replay_buffer_bytes: default_replay_buffer_bytes(),
            default_term: default_term(),
        }
    }
}

fn default_port() -> u16 {
    DEFAULT_PORT
}
fn default_keepalive_secs() -> u64 {
    5
}
fn default_idle_timeout_secs() -> u64 {
    30
}
fn default_prewarm_count() -> usize {
    1
}
fn default_max_sessions() -> usize {
    32
}
fn default_replay_buffer_bytes() -> usize {
    64 * 1024
}
fn default_term() -> String {
    "xterm-256color".to_string()
}

/// Resolved PTY settings consumed by the session manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtySettings {
    pub shell: String,
    pub user: Option<SystemUser>,
    pub prewarm_count: usize,
    pub max_sessions: usize,
    pub replay_buffer_bytes: usize,
    pub default_term: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid config {path}: {source}")]
    Parse {
        path: PathBuf,
        source: toml::de::Error,
    },
    #[error("invalid config: {0}")]
    Validation(String),
    #[error(transparent)]
    Proto(#[from] fash_proto::ProtoError),
}

/// Default server config path: `~/.config/fash/fashd.toml`.
pub fn default_config_path() -> Result<PathBuf, ConfigError> {
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .ok_or_else(|| ConfigError::Validation("HOME is not set".into()))?;
    Ok(PathBuf::from(home)
        .join(".config")
        .join("fash")
        .join("fashd.toml"))
}

/// Expand a leading `~` and resolve relative paths against `base_dir`.
pub fn resolve_path(raw: &Path, base_dir: &Path) -> Result<PathBuf, ConfigError> {
    let expanded = if let Ok(rest) = raw.strip_prefix("~") {
        let home = std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .ok_or_else(|| ConfigError::Validation("HOME is not set (cannot expand ~)".into()))?;
        PathBuf::from(home).join(rest)
    } else {
        raw.to_path_buf()
    };
    if expanded.is_absolute() {
        Ok(expanded)
    } else {
        Ok(base_dir.join(expanded))
    }
}

impl ServerConfig {
    /// Parse and validate a config from a TOML string without touching the
    /// filesystem. Used by unit tests and by [`Self::load`].
    pub fn from_toml_str(text: &str) -> Result<Self, ConfigError> {
        let cfg: ServerConfig = toml::from_str(text).map_err(|source| ConfigError::Parse {
            path: PathBuf::from("<memory>"),
            source,
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load a config file fail-closed: the file itself must not be group/other
    /// accessible, and relative/TLS paths are resolved against its directory.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        check_private_file(path)?;
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let mut cfg: ServerConfig = toml::from_str(&text).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source,
        })?;
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        cfg.tls.ca_cert = resolve_path(&cfg.tls.ca_cert, base_dir)?;
        cfg.tls.server_cert = resolve_path(&cfg.tls.server_cert, base_dir)?;
        cfg.tls.server_key = resolve_path(&cfg.tls.server_key, base_dir)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate schema invariants that serde cannot express.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let net = &self.network;
        match (&net.bind_ip, &net.interface) {
            (Some(_), Some(_)) => {
                return Err(ConfigError::Validation(
                    "specify exactly one of network.bind_ip or network.interface, not both".into(),
                ));
            }
            (None, None) => {
                return Err(ConfigError::Validation(
                    "network.bind_ip or network.interface is required".into(),
                ));
            }
            (None, Some(iface)) if iface.trim().is_empty() => {
                return Err(ConfigError::Validation(
                    "network.interface must not be empty".into(),
                ));
            }
            _ => {}
        }
        if net.port == 0 {
            return Err(ConfigError::Validation(
                "network.port must be non-zero".into(),
            ));
        }
        if net.keepalive_interval_secs == 0 {
            return Err(ConfigError::Validation(
                "network.keepalive_interval_secs must be > 0".into(),
            ));
        }
        if net.max_idle_timeout_secs == 0 {
            return Err(ConfigError::Validation(
                "network.max_idle_timeout_secs must be > 0".into(),
            ));
        }
        if net.keepalive_interval_secs >= net.max_idle_timeout_secs {
            return Err(ConfigError::Validation(
                "network.keepalive_interval_secs must be less than max_idle_timeout_secs".into(),
            ));
        }
        let pty = &self.pty;
        if pty.max_sessions == 0 {
            return Err(ConfigError::Validation(
                "pty.max_sessions must be > 0".into(),
            ));
        }
        if pty.prewarm_count > pty.max_sessions {
            return Err(ConfigError::Validation(
                "pty.prewarm_count must not exceed pty.max_sessions".into(),
            ));
        }
        if pty.replay_buffer_bytes == 0 {
            return Err(ConfigError::Validation(
                "pty.replay_buffer_bytes must be > 0".into(),
            ));
        }
        if pty.default_term.trim().is_empty() {
            return Err(ConfigError::Validation(
                "pty.default_term must not be empty".into(),
            ));
        }
        if let Some(shell) = &pty.shell {
            if shell.trim().is_empty() {
                return Err(ConfigError::Validation(
                    "pty.shell must not be empty".into(),
                ));
            }
        }
        let mut fingerprints = BTreeSet::new();
        let mut unix_users = BTreeSet::new();
        for mapping in &self.auth.users {
            if mapping.unix_user.trim().is_empty() {
                return Err(ConfigError::Validation(
                    "auth.users unix_user must not be empty".into(),
                ));
            }
            if mapping.client_cert_sha256.len() != 64
                || !mapping
                    .client_cert_sha256
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit())
            {
                return Err(ConfigError::Validation(format!(
                    "client_cert_sha256 for '{}' must be 64 hexadecimal characters",
                    mapping.unix_user
                )));
            }
            if !fingerprints.insert(mapping.client_cert_sha256.to_ascii_lowercase()) {
                return Err(ConfigError::Validation(
                    "auth.users contains a duplicate client certificate fingerprint".into(),
                ));
            }
            if !unix_users.insert(mapping.unix_user.clone()) {
                return Err(ConfigError::Validation(format!(
                    "auth.users contains more than one client certificate for Unix user '{}'",
                    mapping.unix_user
                )));
            }
        }
        Ok(())
    }

    /// Resolve PTY settings, falling back to `$SHELL` then `/bin/sh`.
    pub fn pty_settings(&self) -> Result<PtySettings, ConfigError> {
        let shell = self
            .pty
            .shell
            .clone()
            .or_else(|| std::env::var("SHELL").ok().filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| "/bin/sh".to_string());
        if shell.trim().is_empty() {
            return Err(ConfigError::Validation(
                "pty.shell must not be empty".into(),
            ));
        }
        Ok(PtySettings {
            shell,
            user: None,
            prewarm_count: self.pty.prewarm_count,
            max_sessions: self.pty.max_sessions,
            replay_buffer_bytes: self.pty.replay_buffer_bytes,
            default_term: self.pty.default_term.clone(),
        })
    }

    /// Resolve configured certificate mappings to Unix accounts for system mode.
    pub fn system_user_settings(&self) -> Result<Vec<(String, PtySettings)>, ConfigError> {
        if self.auth.users.is_empty() {
            return Err(ConfigError::Validation(
                "system mode requires at least one auth.users mapping".into(),
            ));
        }
        let mut result = Vec::with_capacity(self.auth.users.len());
        for mapping in &self.auth.users {
            let account = nix::unistd::User::from_name(&mapping.unix_user)
                .map_err(|e| {
                    ConfigError::Validation(format!(
                        "look up Unix user '{}': {e}",
                        mapping.unix_user
                    ))
                })?
                .ok_or_else(|| {
                    ConfigError::Validation(format!(
                        "Unix user '{}' does not exist",
                        mapping.unix_user
                    ))
                })?;
            if account.uid.as_raw() == 0 {
                return Err(ConfigError::Validation(
                    "system-mode mappings to the root account are not allowed".into(),
                ));
            }
            let shell = self
                .pty
                .shell
                .clone()
                .unwrap_or_else(|| account.shell.to_string_lossy().into_owned());
            if shell.trim().is_empty() {
                return Err(ConfigError::Validation(format!(
                    "Unix user '{}' has no usable login shell",
                    mapping.unix_user
                )));
            }
            let user = SystemUser {
                username: account.name.clone(),
                uid: account.uid.as_raw(),
                gid: account.gid.as_raw(),
                home: account.dir,
                shell: shell.clone(),
            };
            result.push((
                mapping.client_cert_sha256.to_ascii_lowercase(),
                PtySettings {
                    shell,
                    user: Some(user),
                    prewarm_count: self.pty.prewarm_count,
                    max_sessions: self.pty.max_sessions,
                    replay_buffer_bytes: self.pty.replay_buffer_bytes,
                    default_term: self.pty.default_term.clone(),
                },
            ));
        }
        Ok(result)
    }

    /// Resolve the UDP bind address, applying the VPN-only wildcard refusal.
    pub fn resolve_bind_addr(&self, allow_insecure_bind: bool) -> Result<SocketAddr, ConfigError> {
        let ip = if let Some(ip) = self.network.bind_ip {
            ip
        } else if let Some(iface) = &self.network.interface {
            interface_address(iface).ok_or_else(|| {
                ConfigError::Validation(format!(
                    "interface '{iface}' not found or has no IPv4/IPv6 address"
                ))
            })?
        } else {
            return Err(ConfigError::Validation(
                "network.bind_ip or network.interface is required".into(),
            ));
        };
        if ip.is_unspecified() && !allow_insecure_bind {
            return Err(ConfigError::Validation(format!(
                "refusing to bind wildcard address {ip}; bind a VPN IP/interface or pass --allow-insecure-bind"
            )));
        }
        Ok(SocketAddr::new(ip, self.network.port))
    }
}

/// Resolve the first address (preferring IPv4) of a network interface via
/// `getifaddrs(3)`.
#[cfg(unix)]
fn interface_address(name: &str) -> Option<IpAddr> {
    use std::ffi::CStr;

    let c_name = std::ffi::CString::new(name).ok()?;
    let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs initializes `addrs` on success; checked below.
    let rc = unsafe { libc::getifaddrs(&mut addrs) };
    if rc != 0 || addrs.is_null() {
        return None;
    }

    let mut ipv4: Option<IpAddr> = None;
    let mut ipv6: Option<IpAddr> = None;
    let mut cur = addrs;
    while !cur.is_null() {
        // SAFETY: `cur` is a valid node in the getifaddrs linked list.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
            // SAFETY: ifa_name is a valid NUL-terminated C string.
            let ifa_name = unsafe { CStr::from_ptr(ifa.ifa_name) };
            if ifa_name == c_name.as_c_str() {
                // SAFETY: ifa_addr points to a sockaddr of the family in sa_family.
                let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
                if family == libc::AF_INET && ipv4.is_none() {
                    // SAFETY: family == AF_INET guarantees sockaddr_in layout.
                    let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                    let bytes = sin.sin_addr.s_addr.to_ne_bytes();
                    ipv4 = Some(IpAddr::V4(Ipv4Addr::from(bytes)));
                } else if family == libc::AF_INET6 && ipv6.is_none() {
                    // SAFETY: family == AF_INET6 guarantees sockaddr_in6 layout.
                    let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                    ipv6 = Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)));
                }
            }
        }
        cur = ifa.ifa_next;
    }
    // SAFETY: addrs was allocated by getifaddrs.
    unsafe { libc::freeifaddrs(addrs) };
    ipv4.or(ipv6)
}

#[cfg(not(unix))]
fn interface_address(_name: &str) -> Option<IpAddr> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
[network]
bind_ip = "10.8.0.2"
port = 7420
keepalive_interval_secs = 5
max_idle_timeout_secs = 30

[tls]
ca_cert = "/etc/fash/ca.crt"
server_cert = "/etc/fash/server.crt"
server_key = "/etc/fash/server.key"

[pty]
shell = "/bin/bash"
prewarm_count = 2
max_sessions = 8
replay_buffer_bytes = 65536
default_term = "xterm-256color"
"#;

    #[test]
    fn parses_valid_config_with_defaults() {
        let cfg = ServerConfig::from_toml_str(VALID).unwrap();
        assert_eq!(cfg.network.port, 7420);
        assert_eq!(cfg.pty.prewarm_count, 2);
        assert_eq!(cfg.pty.max_sessions, 8);
        assert_eq!(cfg.pty.replay_buffer_bytes, 65536);

        let minimal = r#"
[network]
bind_ip = "127.0.0.1"
[tls]
ca_cert = "ca.crt"
server_cert = "server.crt"
server_key = "server.key"
"#;
        let cfg = ServerConfig::from_toml_str(minimal).unwrap();
        assert_eq!(cfg.network.port, 7420);
        assert_eq!(cfg.pty.prewarm_count, 1);
        assert_eq!(cfg.pty.max_sessions, 32);
        assert_eq!(cfg.pty.replay_buffer_bytes, 64 * 1024);
        assert_eq!(cfg.pty.default_term, "xterm-256color");
    }

    #[test]
    fn installed_user_daemon_template_has_valid_config_syntax() {
        let cfg =
            ServerConfig::from_toml_str(include_str!("../../../deploy/fashd-user.toml")).unwrap();
        assert_eq!(cfg.network.bind_ip, Some("127.0.0.1".parse().unwrap()));
        assert!(cfg.auth.users.is_empty());
    }

    #[test]
    fn installed_system_template_has_valid_config_syntax() {
        let cfg =
            ServerConfig::from_toml_str(include_str!("../../../deploy/fashd-system.toml")).unwrap();
        assert_eq!(cfg.network.bind_ip, Some("127.0.0.1".parse().unwrap()));
        assert_eq!(cfg.auth.users.len(), 1);
    }

    #[test]
    fn parses_system_certificate_user_mappings() {
        let mut text = VALID.to_string();
        text.push_str("\n[[auth.users]]\nunix_user = \"adix57\"\nclient_cert_sha256 = \"");
        text.push_str(&"ab".repeat(32));
        text.push_str("\"\n");
        let cfg = ServerConfig::from_toml_str(&text).unwrap();
        assert_eq!(cfg.auth.users.len(), 1);
        assert_eq!(cfg.auth.users[0].unix_user, "adix57");
        assert_eq!(cfg.auth.users[0].client_cert_sha256, "ab".repeat(32));
    }

    #[test]
    fn rejects_bad_or_duplicate_system_user_mappings() {
        let mut bad_hash = VALID.to_string();
        bad_hash
            .push_str("\n[[auth.users]]\nunix_user = \"adix57\"\nclient_cert_sha256 = \"bad\"\n");
        assert!(ServerConfig::from_toml_str(&bad_hash).is_err());

        let mut duplicate = VALID.to_string();
        for fingerprint in ["ab".repeat(32), "AB".repeat(32)] {
            duplicate.push_str(&format!(
                "\n[[auth.users]]\nunix_user = \"same-user\"\nclient_cert_sha256 = \"{fingerprint}\"\n"
            ));
        }
        assert!(ServerConfig::from_toml_str(&duplicate).is_err());
    }

    #[test]
    fn system_mode_refuses_root_account_mapping() {
        let mut text = VALID.to_string();
        text.push_str("\n[[auth.users]]\nunix_user = \"root\"\nclient_cert_sha256 = \"");
        text.push_str(&"ab".repeat(32));
        text.push_str("\"\n");
        let cfg = ServerConfig::from_toml_str(&text).unwrap();
        assert!(cfg.system_user_settings().is_err());
    }

    #[test]
    fn rejects_unknown_fields_everywhere() {
        for bad in [
            VALID.replace("[network]", "[network]\nmystery = 1"),
            VALID.replace(
                "replay_buffer_bytes = 65536",
                "replay_buffer_bytes = 65536\nbogus = true",
            ),
            VALID.replace(
                "server_key = \"/etc/fash/server.key\"",
                "server_key = \"/etc/fash/server.key\"\nextra = 1",
            ),
            format!("{VALID}\nunknown_top = 1\n"),
        ] {
            let err = ServerConfig::from_toml_str(&bad).unwrap_err();
            assert!(
                matches!(err, ConfigError::Parse { .. }),
                "unexpected: {err}"
            );
        }
    }

    #[test]
    fn rejects_missing_or_conflicting_bind_and_bad_numbers() {
        let no_bind = VALID.replace("bind_ip = \"10.8.0.2\"", "");
        assert!(ServerConfig::from_toml_str(&no_bind).is_err());

        let both = VALID.replace(
            "bind_ip = \"10.8.0.2\"",
            "bind_ip = \"10.8.0.2\"\ninterface = \"wg0\"",
        );
        assert!(ServerConfig::from_toml_str(&both).is_err());

        let zero_sessions = VALID.replace("max_sessions = 8", "max_sessions = 0");
        assert!(ServerConfig::from_toml_str(&zero_sessions).is_err());

        let startup = VALID.replace("prewarm_count = 2", "prewarm_count = 9");
        assert!(ServerConfig::from_toml_str(&startup).is_err());

        let keepalive_ge_idle = VALID.replace(
            "keepalive_interval_secs = 5",
            "keepalive_interval_secs = 30",
        );
        assert!(ServerConfig::from_toml_str(&keepalive_ge_idle).is_err());
    }

    #[test]
    fn refuses_wildcard_bind_without_flag() {
        let cfg = ServerConfig::from_toml_str(&VALID.replace("10.8.0.2", "0.0.0.0")).unwrap();
        let err = cfg.resolve_bind_addr(false).unwrap_err();
        assert!(err.to_string().contains("wildcard"));
        assert_eq!(
            cfg.resolve_bind_addr(true).unwrap(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 7420)
        );

        let v6 = ServerConfig::from_toml_str(&VALID.replace("10.8.0.2", "::")).unwrap();
        assert!(v6.resolve_bind_addr(false).is_err());
        assert!(v6.resolve_bind_addr(true).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn load_rejects_insecure_config_permissions_and_resolves_paths() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("fashd.toml");
        let text = VALID
            .replace("/etc/fash/ca.crt", "ca.crt")
            .replace("/etc/fash/server.crt", "server.crt")
            .replace("/etc/fash/server.key", "server.key");
        std::fs::write(&cfg_path, text).unwrap();

        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = ServerConfig::load(&cfg_path).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Proto(fash_proto::ProtoError::InsecurePermissions { .. })
        ));

        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let cfg = ServerConfig::load(&cfg_path).unwrap();
        assert_eq!(cfg.tls.ca_cert, dir.path().join("ca.crt"));
        assert_eq!(cfg.tls.server_cert, dir.path().join("server.crt"));
        assert_eq!(cfg.tls.server_key, dir.path().join("server.key"));
    }
}
