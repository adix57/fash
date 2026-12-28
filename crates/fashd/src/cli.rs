use std::path::PathBuf;

use clap::Parser;

/// fashd — persistent QUIC/mTLS shell daemon ("Fast Shell").
#[derive(Debug, Parser)]
#[command(name = "fashd", version, about, long_about = None)]
pub struct Cli {
    /// Path to fashd.toml (default: ~/.config/fash/fashd.toml, or /etc/fash/config.toml with --system).
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Run as the system daemon and map client certificates to local Unix users.
    #[arg(long)]
    pub system: bool,

    /// Permit binding a wildcard address (0.0.0.0 or ::). This exposes the
    /// daemon beyond a private VPN interface and is refused by default.
    #[arg(long)]
    pub allow_insecure_bind: bool,
}

#[cfg(test)]
mod tests {
    use super::Cli;
    use clap::Parser;

    #[test]
    fn parses_system_mode_config_path() {
        let cli = Cli::try_parse_from(["fashd", "--system", "--config", "/etc/fash/config.toml"])
            .unwrap();
        assert!(cli.system);
        assert_eq!(
            cli.config.as_deref(),
            Some(std::path::Path::new("/etc/fash/config.toml"))
        );
    }
}
