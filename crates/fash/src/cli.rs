use std::path::PathBuf;

use clap::{Parser, Subcommand};

/// fash — fast, persistent remote shell over QUIC + mTLS.
#[derive(Debug, Parser)]
#[command(name = "fash", version, about, long_about = None)]
pub struct Cli {
    /// Path to config.toml (default: ~/.config/fash/config.toml).
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Enable local editing at integrated Bash and Zsh prompts (enabled by default).
    #[arg(long, global = true, conflicts_with = "no_local_edit")]
    pub local_edit: bool,

    /// Disable local command editing for shell sessions.
    #[arg(long, global = true)]
    pub no_local_edit: bool,

    /// Record interactive input timings and editor decisions in a new private file.
    #[arg(long, global = true, value_name = "PATH")]
    pub input_log: Option<PathBuf>,

    /// Host profile name or raw host[:port] to use.
    #[arg(short = 'H', long = "host", global = true, value_name = "HOST")]
    pub host: Option<String>,

    #[command(subcommand)]
    pub command: Option<Command>,

    /// Host profile or raw host[:port] to attach to (shorthand for no subcommand).
    #[arg(value_name = "PROFILE_OR_HOST")]
    pub profile_or_host: Option<String>,
}

impl Cli {
    pub fn local_edit_enabled(&self) -> bool {
        !self.no_local_edit
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Create a new named session and attach to it.
    New {
        /// Session name (generated when omitted).
        #[arg(value_name = "NAME")]
        name: Option<String>,
    },
    /// List live sessions on the host.
    Ls,
    /// Attach to an existing session by id or name.
    Attach {
        #[arg(value_name = "ID_OR_NAME")]
        target: String,
    },
    /// Kill a session by id or name.
    Kill {
        #[arg(value_name = "ID_OR_NAME")]
        target: String,
    },
    /// Configuration utilities.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
}

#[derive(Debug, Subcommand)]
pub enum ConfigAction {
    /// Validate config schema, permissions, and TLS material.
    Check,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(args)
    }

    #[test]
    fn parses_subcommands() {
        let cli = parse(&["fash", "ls"]).unwrap();
        assert!(matches!(cli.command, Some(Command::Ls)));
        assert!(cli.profile_or_host.is_none());

        let cli = parse(&["fash", "new", "work"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::New { name: Some(ref n) }) if n == "work"
        ));

        let cli = parse(&["fash", "new"]).unwrap();
        assert!(matches!(cli.command, Some(Command::New { name: None })));
        assert!(cli.local_edit_enabled());

        let cli = parse(&["fash", "new", "--no-local-edit"]).unwrap();
        assert!(!cli.local_edit_enabled());
        assert!(parse(&["fash", "new", "--local-edit", "--no-local-edit"]).is_err());

        let cli = parse(&["fash", "attach", "abc123"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Attach { ref target }) if target == "abc123"
        ));

        let cli = parse(&["fash", "kill", "main"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Kill { ref target }) if target == "main"
        ));

        let cli = parse(&["fash", "config", "check"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Config {
                action: ConfigAction::Check
            })
        ));
    }

    #[test]
    fn parses_profile_shorthand_and_global_options() {
        let cli = parse(&["fash", "dev"]).unwrap();
        assert!(cli.command.is_none());
        assert_eq!(cli.profile_or_host.as_deref(), Some("dev"));

        let cli = parse(&["fash", "-H", "dev"]).unwrap();
        assert!(cli.command.is_none());
        assert_eq!(cli.host.as_deref(), Some("dev"));
        assert!(cli.profile_or_host.is_none());

        let cli = parse(&["fash", "--config", "/tmp/c.toml", "ls"]).unwrap();
        assert!(matches!(cli.command, Some(Command::Ls)));
        assert_eq!(
            cli.config.as_deref(),
            Some(std::path::Path::new("/tmp/c.toml"))
        );

        // Global flags may also appear after the subcommand.
        let cli = parse(&["fash", "ls", "--config", "/tmp/c.toml", "-H", "dev"]).unwrap();
        assert!(matches!(cli.command, Some(Command::Ls)));
        assert_eq!(cli.host.as_deref(), Some("dev"));
        assert_eq!(
            cli.config.as_deref(),
            Some(std::path::Path::new("/tmp/c.toml"))
        );

        let cli = parse(&["fash", "-H", "dev", "new", "x"]).unwrap();
        assert_eq!(cli.host.as_deref(), Some("dev"));
        assert!(matches!(
            cli.command,
            Some(Command::New { name: Some(ref n) }) if n == "x"
        ));
    }

    #[test]
    fn rejects_invalid_invocations() {
        assert!(parse(&["fash", "attach"]).is_err());
        assert_eq!(
            parse(&["fash", "config"]).unwrap_err().kind(),
            ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        );
        assert!(parse(&["fash", "unknown-subcommand"]).is_ok());
        // Any token that is not a known subcommand is parsed as a profile.
        let cli = parse(&["fash", "unknown-subcommand"]).unwrap();
        assert!(cli.command.is_none());
        assert_eq!(cli.profile_or_host.as_deref(), Some("unknown-subcommand"));
    }
}
