use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use fash_proto::{build_server_config, install_crypto_provider};
use fashd::cli::Cli;
use fashd::config::{default_config_path, ServerConfig};
use fashd::manager::SessionManager;
use fashd::server;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

fn spawn_signal_task(shutdown: CancellationToken) -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).context("install SIGTERM handler")?;
        let mut sigint = signal(SignalKind::interrupt()).context("install SIGINT handler")?;
        tokio::spawn(async move {
            tokio::select! {
                _ = sigterm.recv() => tracing::info!("received SIGTERM, shutting down"),
                _ = sigint.recv() => tracing::info!("received SIGINT, shutting down"),
            }
            shutdown.cancel();
        });
    }
    #[cfg(not(unix))]
    {
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                tracing::info!("received Ctrl-C, shutting down");
            }
            shutdown.cancel();
        });
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    init_tracing();
    install_crypto_provider().context("initialise TLS crypto provider")?;

    let config_path = match cli.config {
        Some(path) => path,
        None => default_config_path().context("resolve default config path")?,
    };
    let cfg = ServerConfig::load(&config_path)
        .with_context(|| format!("load config {}", config_path.display()))?;
    let bind_addr = cfg
        .resolve_bind_addr(cli.allow_insecure_bind)
        .context("resolve bind address")?;
    let pty_settings = cfg.pty_settings().context("resolve PTY settings")?;

    let quic_config = build_server_config(
        &cfg.tls.ca_cert,
        &cfg.tls.server_cert,
        &cfg.tls.server_key,
        Duration::from_secs(cfg.network.keepalive_interval_secs),
        Duration::from_secs(cfg.network.max_idle_timeout_secs),
    )
    .context("build QUIC server TLS configuration")?;

    let endpoint = quinn::Endpoint::server(quic_config, bind_addr)
        .with_context(|| format!("bind QUIC endpoint on {bind_addr}"))?;
    let local_addr = endpoint.local_addr().context("query bound address")?;
    tracing::info!(%local_addr, "fashd listening");

    let manager = SessionManager::start(pty_settings).await;

    let shutdown = CancellationToken::new();
    spawn_signal_task(shutdown.clone())?;

    let serve_result = server::serve(endpoint, manager.clone(), shutdown).await;
    manager.shutdown().await;
    serve_result
}
