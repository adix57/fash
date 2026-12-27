use std::path::PathBuf;

use clap::Parser;

/// fashd — persistent QUIC/mTLS shell daemon ("Fast Shell").
#[derive(Debug, Parser)]
#[command(name = "fashd", version, about, long_about = None)]
pub struct Cli {
    /// Path to fashd.toml (default: ~/.config/fash/fashd.toml).
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Permit binding a wildcard address (0.0.0.0 or ::). This exposes the
    /// daemon beyond a private VPN interface and is refused by default.
    #[arg(long)]
    pub allow_insecure_bind: bool,
}
