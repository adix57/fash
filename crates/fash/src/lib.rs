//! `fash` — thin native client for `fashd`.

pub mod cache;
pub mod cli;
pub mod client;
pub mod config;
pub mod emulator;
mod input_log;
mod local_editor;
pub mod predict;
mod prompt;
pub mod term;
pub mod tickets;
mod udp;
pub mod writer;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};

use crate::cli::{Cli, Command, ConfigAction};
use crate::client::{AttachRequest, Transport};
use crate::config::{ClientConfig, Target};

fn load_config(cli: &Cli) -> Result<(ClientConfig, PathBuf)> {
    let path = match &cli.config {
        Some(path) => path.clone(),
        None => config::default_config_path().context("resolve default config path")?,
    };
    let cfg =
        ClientConfig::load(&path).with_context(|| format!("load config {}", path.display()))?;
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    Ok((cfg, dir))
}

fn resolve_target(cfg: &ClientConfig, dir: &Path, host_arg: Option<&str>) -> Result<Target> {
    cfg.resolve_target_arg(host_arg, dir)
        .context("resolve host target")
}

fn generate_session_name() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let pid = u64::from(std::process::id());
    let mut x = nanos ^ pid.rotate_left(17) ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    format!("session-{:08x}", x as u32)
}

/// Execute a parsed CLI invocation; returns the process exit code.
pub async fn run(cli: Cli) -> Result<i32> {
    if cli.command.is_some() && cli.profile_or_host.is_some() {
        bail!("pass the host with --host/-H when using a subcommand");
    }
    if (cli.input_log.is_some() || cli.local_edit || cli.no_local_edit)
        && matches!(
            cli.command,
            Some(Command::Ls | Command::Kill { .. } | Command::Config { .. })
        )
    {
        bail!("input logging and local editing options require a shell session");
    }
    let (cfg, config_dir) = load_config(&cli)?;

    if let Some(Command::Config { action }) = &cli.command {
        match action {
            ConfigAction::Check => {
                let targets = cfg.validate_all(&config_dir).context("validate config")?;
                if targets.is_empty() {
                    println!("ok: configuration valid (no hosts configured)");
                } else {
                    for target in &targets {
                        println!(
                            "ok: host '{}' -> {}:{} (server_name={})",
                            target.label, target.address, target.port, target.server_name
                        );
                    }
                }
                return Ok(0);
            }
        }
    }

    let host_arg: Option<String> = match &cli.command {
        None => {
            if cli.profile_or_host.is_some() && cli.host.is_some() {
                bail!("specify the host either as a positional argument or with --host, not both");
            }
            cli.profile_or_host.clone().or_else(|| cli.host.clone())
        }
        Some(_) => cli.host.clone(),
    };

    let target = resolve_target(&cfg, &config_dir, host_arg.as_deref())?;
    let transport = Transport::new(target)
        .await
        .context("connect transport setup")?;

    match &cli.command {
        None => client::attach_with_log(
            &transport,
            AttachRequest::Default,
            cli.input_log.as_deref(),
            cli.local_edit_enabled(),
        )
        .await
        .context("attach"),
        Some(Command::New { name }) => {
            let name = match name {
                Some(name) if !name.trim().is_empty() => name.clone(),
                Some(_) => bail!("session name must not be empty"),
                None => generate_session_name(),
            };
            client::attach_with_log(
                &transport,
                AttachRequest::New(name),
                cli.input_log.as_deref(),
                cli.local_edit_enabled(),
            )
            .await
            .context("create session")
        }
        Some(Command::Ls) => {
            let sessions = transport.list_sessions().await.context("list sessions")?;
            println!(
                "{:<14} {:<24} {:>7} {:>8}  ATTACHED",
                "ID", "NAME", "PID", "UPTIME"
            );
            for s in sessions {
                println!(
                    "{:<14} {:<24} {:>7} {:>7}s  {}",
                    s.id,
                    s.name,
                    s.pid,
                    s.uptime_secs,
                    if s.attached { "yes" } else { "no" }
                );
            }
            Ok(0)
        }
        Some(Command::Attach { target }) => client::attach_with_log(
            &transport,
            AttachRequest::Target(target.clone()),
            cli.input_log.as_deref(),
            cli.local_edit_enabled(),
        )
        .await
        .context("attach"),
        Some(Command::Kill { target }) => {
            transport
                .kill_session(target)
                .await
                .with_context(|| format!("kill session {target}"))?;
            println!("killed {target}");
            Ok(0)
        }
        Some(Command::Config { .. }) => Ok(0),
    }
}
