use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use fash_proto::check_private_file;
use serde::Deserialize;

/// Default QUIC port used when a host omits `port`.
pub const DEFAULT_PORT: u16 = 7420;
/// Default detach prefix: Ctrl-] (`0x1d`).
pub const DEFAULT_DETACH_KEY: u8 = 0x1d;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    #[serde(default)]
    pub defaults: Defaults,
    #[serde(default)]
    pub hosts: BTreeMap<String, HostConfig>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Defaults {
    #[serde(default)]
    pub ca_cert: Option<PathBuf>,
    #[serde(default)]
    pub client_cert: Option<PathBuf>,
    #[serde(default)]
    pub client_key: Option<PathBuf>,
    #[serde(default)]
    pub detach_key: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    pub address: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub ca_cert: Option<PathBuf>,
    #[serde(default)]
    pub client_cert: Option<PathBuf>,
    #[serde(default)]
    pub client_key: Option<PathBuf>,
    #[serde(default)]
    pub detach_key: Option<String>,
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
    #[error(transparent)]
    Tls(#[from] rustls::Error),
}

/// A resolved connection target (host entry or explicit raw address).
#[derive(Debug, Clone)]
pub struct Target {
    pub label: String,
    pub address: String,
    pub port: u16,
    pub server_name: String,
    pub ca_cert: PathBuf,
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
    pub detach_key: u8,
    /// Persistent ticket store directory. Callers/tests may override this;
    /// normally `~/.local/state/fash/tickets`.
    pub tickets_dir: PathBuf,
    /// Private instant-screen cache directory. Normally
    /// `~/.local/state/fash/screens`.
    pub screens_dir: PathBuf,
}

/// Default client config path: `~/.config/fash/config.toml`.
pub fn default_config_path() -> Result<PathBuf, ConfigError> {
    let home = home_dir()?;
    Ok(home.join(".config").join("fash").join("config.toml"))
}

/// Default persistent ticket directory, honoring `XDG_STATE_HOME`.
pub fn default_tickets_dir() -> Result<PathBuf, ConfigError> {
    if let Some(state) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(state).join("fash").join("tickets"));
    }
    Ok(home_dir()?
        .join(".local")
        .join("state")
        .join("fash")
        .join("tickets"))
}

/// Default private instant-screen cache directory, honoring `XDG_STATE_HOME`.
pub fn default_screens_dir() -> Result<PathBuf, ConfigError> {
    if let Some(state) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(state).join("fash").join("screens"));
    }
    Ok(home_dir()?
        .join(".local")
        .join("state")
        .join("fash")
        .join("screens"))
}

fn home_dir() -> Result<PathBuf, ConfigError> {
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .ok_or_else(|| ConfigError::Validation("HOME is not set".into()))?;
    Ok(PathBuf::from(home))
}

fn expand_path(raw: &Path, base_dir: &Path) -> Result<PathBuf, ConfigError> {
    if let Ok(rest) = raw.strip_prefix("~") {
        let home = home_dir()?;
        return Ok(home.join(rest));
    }
    if raw.is_absolute() {
        Ok(raw.to_path_buf())
    } else {
        Ok(base_dir.join(raw))
    }
}

fn resolve_required(
    value: Option<&PathBuf>,
    fallback: Option<&PathBuf>,
    base_dir: &Path,
    field: &str,
    host: &str,
) -> Result<PathBuf, ConfigError> {
    let raw = value.or(fallback).ok_or_else(|| {
        ConfigError::Validation(format!(
            "host '{host}' is missing {field} (set it in [hosts.{host}] or [defaults])"
        ))
    })?;
    expand_path(raw, base_dir)
}

/// Parse the detach key setting. Accepts a single character (for example
/// `"]"`, which means Ctrl-], or a literal control character such as
/// `"\u001d"`). Printable ASCII is converted to its Ctrl- form.
pub fn parse_detach_key(raw: &str) -> Result<u8, ConfigError> {
    let mut chars = raw.chars();
    let ch = chars
        .next()
        .ok_or_else(|| ConfigError::Validation("detach_key must not be empty".into()))?;
    if chars.next().is_some() {
        return Err(ConfigError::Validation(
            "detach_key must be a single character".into(),
        ));
    }
    let code = ch as u32;
    if code > 0x7f {
        return Err(ConfigError::Validation(
            "detach_key must be an ASCII character or control byte".into(),
        ));
    }
    let byte = code as u8;
    if byte < 0x20 || byte == 0x7f {
        Ok(byte)
    } else {
        Ok(byte & 0x1f)
    }
}

impl ClientConfig {
    /// Parse and validate a config from TOML text without filesystem access.
    pub fn from_toml_str(text: &str) -> Result<Self, ConfigError> {
        let cfg: ClientConfig = toml::from_str(text).map_err(|source| ConfigError::Parse {
            path: PathBuf::from("<memory>"),
            source,
        })?;
        cfg.validate_schema()?;
        Ok(cfg)
    }

    fn validate_schema(&self) -> Result<(), ConfigError> {
        if let Some(key) = &self.defaults.detach_key {
            parse_detach_key(key)?;
        }
        for (name, host) in &self.hosts {
            if name.trim().is_empty() {
                return Err(ConfigError::Validation(
                    "host name must not be empty".into(),
                ));
            }
            if host.address.trim().is_empty() {
                return Err(ConfigError::Validation(format!(
                    "host '{name}' has empty address"
                )));
            }
            if let Some(port) = host.port {
                if port == 0 {
                    return Err(ConfigError::Validation(format!("host '{name}' has port 0")));
                }
            }
            if let Some(key) = &host.detach_key {
                parse_detach_key(key)?;
            }
            if host.client_key.is_some()
                && host.client_cert.is_none()
                && self.defaults.client_cert.is_none()
            {
                return Err(ConfigError::Validation(format!(
                    "host '{name}' sets client_key but has no client_cert"
                )));
            }
        }
        Ok(())
    }

    /// Load a client config fail-closed: the config file must be private
    /// (`mode & 0o077 == 0`).
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        check_private_file(path)?;
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let cfg: ClientConfig = toml::from_str(&text).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source,
        })?;
        cfg.validate_schema()?;
        Ok(cfg)
    }

    /// Resolve a named host entry into a concrete [`Target`].
    pub fn resolve_host(&self, name: &str, config_dir: &Path) -> Result<Target, ConfigError> {
        let host = self
            .hosts
            .get(name)
            .ok_or_else(|| ConfigError::Validation(format!("unknown host profile '{name}'")))?;
        let (address, embedded_port) =
            split_host_port(&host.address, host.port.unwrap_or(DEFAULT_PORT));
        let port = host.port.unwrap_or(embedded_port);
        if port == 0 {
            return Err(ConfigError::Validation(format!("host '{name}' has port 0")));
        }
        let server_name = host.server_name.clone().unwrap_or_else(|| address.clone());
        if server_name.trim().is_empty() {
            return Err(ConfigError::Validation(format!(
                "host '{name}' has empty server_name"
            )));
        }
        let ca_cert = resolve_required(
            host.ca_cert.as_ref(),
            self.defaults.ca_cert.as_ref(),
            config_dir,
            "ca_cert",
            name,
        )?;
        let client_cert = resolve_required(
            host.client_cert.as_ref(),
            self.defaults.client_cert.as_ref(),
            config_dir,
            "client_cert",
            name,
        )?;
        let client_key = resolve_required(
            host.client_key.as_ref(),
            self.defaults.client_key.as_ref(),
            config_dir,
            "client_key",
            name,
        )?;
        let detach_key = match host
            .detach_key
            .as_ref()
            .or(self.defaults.detach_key.as_ref())
        {
            Some(raw) => parse_detach_key(raw)?,
            None => DEFAULT_DETACH_KEY,
        };
        Ok(Target {
            label: name.to_string(),
            address,
            port,
            server_name,
            ca_cert,
            client_cert,
            client_key,
            detach_key,
            tickets_dir: default_tickets_dir()?,
            screens_dir: default_screens_dir()?,
        })
    }

    /// Resolve an ad-hoc host/address argument (anything not matching a host
    /// profile name) using `[defaults]` certificate paths.
    pub fn resolve_raw(&self, raw: &str, config_dir: &Path) -> Result<Target, ConfigError> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(ConfigError::Validation("host must not be empty".into()));
        }
        let (address, port) = split_host_port(raw, DEFAULT_PORT);
        if port == 0 {
            return Err(ConfigError::Validation("port must not be 0".into()));
        }
        let ca_cert = resolve_required(
            None,
            self.defaults.ca_cert.as_ref(),
            config_dir,
            "ca_cert",
            raw,
        )?;
        let client_cert = resolve_required(
            None,
            self.defaults.client_cert.as_ref(),
            config_dir,
            "client_cert",
            raw,
        )?;
        let client_key = resolve_required(
            None,
            self.defaults.client_key.as_ref(),
            config_dir,
            "client_key",
            raw,
        )?;
        let detach_key = match self.defaults.detach_key.as_ref() {
            Some(value) => parse_detach_key(value)?,
            None => DEFAULT_DETACH_KEY,
        };
        Ok(Target {
            label: raw.to_string(),
            server_name: address.clone(),
            address,
            port,
            ca_cert,
            client_cert,
            client_key,
            detach_key,
            tickets_dir: default_tickets_dir()?,
            screens_dir: default_screens_dir()?,
        })
    }

    /// Resolve the target for a CLI invocation: a profile name, a raw
    /// `host[:port]`, or (when omitted) the sole/`default` profile.
    pub fn resolve_target_arg(
        &self,
        arg: Option<&str>,
        config_dir: &Path,
    ) -> Result<Target, ConfigError> {
        match arg {
            Some(name) => {
                if self.hosts.contains_key(name) {
                    self.resolve_host(name, config_dir)
                } else {
                    self.resolve_raw(name, config_dir)
                }
            }
            None => {
                if self.hosts.contains_key("default") {
                    self.resolve_host("default", config_dir)
                } else if self.hosts.len() == 1 {
                    let name = self.hosts.keys().next().map(String::as_str).unwrap_or("");
                    self.resolve_host(name, config_dir)
                } else if self.hosts.is_empty() {
                    Err(ConfigError::Validation(
                        "no host profile configured; run `fash <host>` or add [hosts.<name>]"
                            .into(),
                    ))
                } else {
                    Err(ConfigError::Validation(
                        "multiple host profiles configured; specify one of them".into(),
                    ))
                }
            }
        }
    }

    /// Validate everything `fash config check` should validate: paths resolve,
    /// TLS material loads, and the client key is owner-only.
    pub fn validate_all(&self, config_dir: &Path) -> Result<Vec<Target>, ConfigError> {
        let mut targets = Vec::new();
        if self.hosts.is_empty() {
            // Validate defaults paths only if provided.
            if let Some(key) = &self.defaults.client_key {
                let path = expand_path(key, config_dir)?;
                check_private_file(&path)?;
            }
            return Ok(targets);
        }
        for name in self.hosts.keys() {
            let target = self.resolve_host(name, config_dir)?;
            check_private_file(&target.client_key)?;
            let _ = fash_proto::build_client_tls(
                &target.ca_cert,
                &target.client_cert,
                &target.client_key,
                None,
            )?;
            targets.push(target);
        }
        Ok(targets)
    }
}

/// Split `host`, `host:port`, `[v6]:port`, or bare IPv6 into host string and
/// optional port.
pub fn split_host_port(raw: &str, default_port: u16) -> (String, u16) {
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return (ip.to_string(), default_port);
    }
    if let Some(rest) = raw.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = rest[..end].to_string();
            let after = &rest[end + 1..];
            if let Some(port_str) = after.strip_prefix(':') {
                if let Ok(port) = port_str.parse::<u16>() {
                    return (host, port);
                }
            }
            return (host, default_port);
        }
    }
    if let Some((host, port_str)) = raw.rsplit_once(':') {
        if !host.contains(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                return (host.to_string(), port);
            }
        }
    }
    (raw.to_string(), default_port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const VALID: &str = r#"
[defaults]
ca_cert = "~/certs/ca.crt"
client_cert = "client.crt"
client_key = "client.key"
detach_key = "]"

[hosts.dev]
address = "10.8.0.2"
port = 7420
server_name = "10.8.0.2"

[hosts.other]
address = "10.8.0.3"
"#;

    #[test]
    fn installed_client_template_has_valid_config_syntax() {
        let cfg =
            ClientConfig::from_toml_str(include_str!("../../../deploy/fash-client.toml")).unwrap();
        assert_eq!(cfg.defaults.detach_key.as_deref(), Some("]"));
        assert!(cfg.hosts.is_empty());
    }

    #[test]
    fn parses_strict_schema_and_resolves_paths() {
        let cfg = ClientConfig::from_toml_str(VALID).unwrap();
        assert_eq!(cfg.hosts.len(), 2);
        let dir = Path::new("/tmp/fash-cfg");
        let dev = cfg.resolve_host("dev", dir).unwrap();
        assert_eq!(dev.address, "10.8.0.2");
        assert_eq!(dev.port, 7420);
        assert_eq!(dev.client_cert, dir.join("client.crt"));
        assert_eq!(dev.client_key, dir.join("client.key"));
        let home = std::env::var("HOME").unwrap();
        assert_eq!(dev.ca_cert, PathBuf::from(home).join("certs/ca.crt"));
        assert_eq!(dev.detach_key, 0x1d);

        let other = cfg.resolve_host("other", dir).unwrap();
        assert_eq!(other.port, DEFAULT_PORT);
        assert_eq!(other.server_name, "10.8.0.3");

        let raw = cfg.resolve_raw("127.0.0.1:9000", dir).unwrap();
        assert_eq!(raw.address, "127.0.0.1");
        assert_eq!(raw.port, 9000);
        assert_eq!(raw.server_name, "127.0.0.1");
    }

    #[test]
    fn rejects_unknown_fields_and_bad_values() {
        let bad_unknown = format!("{VALID}\nmystery = 1\n");
        assert!(matches!(
            ClientConfig::from_toml_str(&bad_unknown).unwrap_err(),
            ConfigError::Parse { .. }
        ));
        let bad_host = VALID.replace("address = \"10.8.0.2\"", "address = \"10.8.0.2\"\nfoo = 1");
        assert!(matches!(
            ClientConfig::from_toml_str(&bad_host).unwrap_err(),
            ConfigError::Parse { .. }
        ));
        let bad_defaults = VALID.replace("detach_key = \"]\"", "detach_key = \"]\"\nbar = 1");
        assert!(matches!(
            ClientConfig::from_toml_str(&bad_defaults).unwrap_err(),
            ConfigError::Parse { .. }
        ));
        let bad_port = VALID.replace("port = 7420", "port = 0");
        assert!(ClientConfig::from_toml_str(&bad_port).is_err());
        let bad_key = VALID.replace("detach_key = \"]\"", "detach_key = \"ab\"");
        assert!(ClientConfig::from_toml_str(&bad_key).is_err());
    }

    #[test]
    fn detach_key_accepts_byte_and_control_char() {
        assert_eq!(parse_detach_key("]").unwrap(), 0x1d);
        assert_eq!(parse_detach_key("\u{1d}").unwrap(), 0x1d);
        assert_eq!(parse_detach_key("a").unwrap(), 0x01);
        assert!(parse_detach_key("").is_err());
        assert!(parse_detach_key("é").is_err());
    }

    #[test]
    fn splits_hosts_and_ipv6() {
        assert_eq!(split_host_port("::1", 7420), ("::1".into(), 7420));
        assert_eq!(split_host_port("[::1]:9000", 7420), ("::1".into(), 9000));
        assert_eq!(
            split_host_port("example.com:1234", 7420),
            ("example.com".into(), 1234)
        );
        assert_eq!(
            split_host_port("example.com", 7420),
            ("example.com".into(), 7420)
        );
    }

    #[test]
    fn default_target_selection() {
        let one = r#"
[defaults]
ca_cert = "ca.crt"
client_cert = "client.crt"
client_key = "client.key"
[hosts.dev]
address = "10.0.0.1"
"#;
        let cfg = ClientConfig::from_toml_str(one).unwrap();
        assert_eq!(
            cfg.resolve_target_arg(None, Path::new("/tmp"))
                .unwrap()
                .label,
            "dev"
        );

        let none = r#"
[defaults]
ca_cert = "ca.crt"
client_cert = "client.crt"
client_key = "client.key"
"#;
        let cfg = ClientConfig::from_toml_str(none).unwrap();
        let raw = cfg
            .resolve_target_arg(Some("127.0.0.1"), Path::new("/tmp"))
            .unwrap();
        assert_eq!(raw.address, "127.0.0.1");
        assert!(cfg.resolve_target_arg(None, Path::new("/tmp")).is_err());
    }

    #[test]
    fn load_fails_closed_on_group_readable_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, VALID).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            ClientConfig::load(&path).unwrap_err(),
            ConfigError::Proto(fash_proto::ProtoError::InsecurePermissions { .. })
        ));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(ClientConfig::load(&path).is_ok());
    }
}
