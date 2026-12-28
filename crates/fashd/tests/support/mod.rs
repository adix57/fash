#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use fash::client::AttachedSession;
use fash::config::Target;
use fashd::config::PtySettings;
use fashd::manager::SessionManager;
use fashd::server;
use quinn::Endpoint;
use tempfile::TempDir;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub struct TestServer {
    pub dir: TempDir,
    pub addr: SocketAddr,
    pub manager: Arc<SessionManager>,
    pub certs: PathBuf,
    pub shell: PathBuf,
    shutdown: CancellationToken,
    task: Option<JoinHandle<anyhow::Result<()>>>,
}

impl TestServer {
    pub async fn start(prewarm: usize, max_sessions: usize) -> Result<Self> {
        Self::start_with(prewarm, max_sessions, 64 * 1024).await
    }

    pub async fn start_with(
        prewarm: usize,
        max_sessions: usize,
        replay_buffer_bytes: usize,
    ) -> Result<Self> {
        Self::start_mode(prewarm, max_sessions, replay_buffer_bytes, false).await
    }

    pub async fn start_system(prewarm: usize, max_sessions: usize) -> Result<Self> {
        Self::start_mode(prewarm, max_sessions, 64 * 1024, true).await
    }

    async fn start_mode(
        prewarm: usize,
        max_sessions: usize,
        replay_buffer_bytes: usize,
        system_mode: bool,
    ) -> Result<Self> {
        let dir = tempfile::tempdir().context("create temp dir")?;
        let certs = dir.path().join("certs");
        let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("scripts")
            .join("gen-certs.sh");
        let output = Command::new("bash")
            .arg(&script)
            .arg(&certs)
            .arg("IP:127.0.0.1,DNS:localhost")
            .output()
            .context("run gen-certs.sh")?;
        if !output.status.success() {
            bail!(
                "gen-certs.sh failed: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let shell = dir.path().join("test-shell.sh");
        std::fs::write(
            &shell,
            "#!/bin/sh\nexec /bin/bash --norc --noprofile \"$@\"\n",
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&shell, std::fs::Permissions::from_mode(0o755))?;
        }

        let settings = PtySettings {
            shell: shell.to_string_lossy().into_owned(),
            user: None,
            prewarm_count: prewarm,
            max_sessions,
            replay_buffer_bytes,
            default_term: "xterm-256color".to_string(),
        };
        let manager = SessionManager::start(settings).await;

        let server_config = fash_proto::build_server_config(
            &certs.join("ca.crt"),
            &certs.join("server.crt"),
            &certs.join("server.key"),
            Duration::from_secs(5),
            Duration::from_secs(30),
        )?;
        let endpoint = Endpoint::server(server_config, "127.0.0.1:0".parse()?)?;
        let addr = endpoint.local_addr()?;
        let shutdown = CancellationToken::new();
        let task = if system_mode {
            let client_certs = fash_proto::load_certs(&certs.join("client.crt"))?;
            let fingerprint = server::client_certificate_sha256(client_certs[0].as_ref());
            tokio::spawn(server::serve_system(
                endpoint,
                std::collections::HashMap::from([(fingerprint, manager.clone())]),
                shutdown.clone(),
            ))
        } else {
            tokio::spawn(server::serve(endpoint, manager.clone(), shutdown.clone()))
        };
        tokio::time::sleep(Duration::from_millis(20)).await;

        Ok(Self {
            dir,
            addr,
            manager,
            certs,
            shell,
            shutdown,
            task: Some(task),
        })
    }

    pub fn target(&self, tickets_name: &str) -> Target {
        Target {
            label: "test".to_string(),
            address: "127.0.0.1".to_string(),
            port: self.addr.port(),
            server_name: "127.0.0.1".to_string(),
            ca_cert: self.certs.join("ca.crt"),
            client_cert: self.certs.join("client.crt"),
            client_key: self.certs.join("client.key"),
            detach_key: 0x1d,
            tickets_dir: self.dir.path().join(tickets_name),
            screens_dir: self.dir.path().join("screens"),
        }
    }

    pub fn target_with_certs(&self, certs: &std::path::Path, tickets_name: &str) -> Target {
        Target {
            label: "wrong".to_string(),
            address: "127.0.0.1".to_string(),
            port: self.addr.port(),
            server_name: "127.0.0.1".to_string(),
            ca_cert: certs.join("ca.crt"),
            client_cert: certs.join("client.crt"),
            client_key: certs.join("client.key"),
            detach_key: 0x1d,
            tickets_dir: self.dir.path().join(tickets_name),
            screens_dir: self.dir.path().join("screens"),
        }
    }

    pub async fn shutdown(&mut self) {
        self.shutdown.cancel();
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
        }
        self.manager.shutdown().await;
    }
}

pub async fn read_until(
    session: &mut AttachedSession,
    needle: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut collected = Vec::new();
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        if contains(&collected, needle) {
            return Ok(collected);
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            bail!(
                "timed out waiting for {:?}; collected {} bytes: {:?}",
                String::from_utf8_lossy(needle),
                collected.len(),
                String::from_utf8_lossy(&collected[collected.len().saturating_sub(2000)..])
            );
        }
        match tokio::time::timeout(deadline - now, session.read_output(&mut buf)).await {
            Ok(Ok(Some(n))) if n > 0 => collected.extend_from_slice(&buf[..n]),
            Ok(Ok(_)) => bail!(
                "data stream closed while waiting for {:?}; collected {:?}",
                String::from_utf8_lossy(needle),
                String::from_utf8_lossy(&collected)
            ),
            Ok(Err(e)) => bail!("data stream read error: {e}"),
            Err(_) => {
                bail!(
                    "timed out waiting for {:?}; collected {} bytes: {:?}",
                    String::from_utf8_lossy(needle),
                    collected.len(),
                    String::from_utf8_lossy(&collected[collected.len().saturating_sub(2000)..])
                )
            }
        }
    }
}

pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

pub async fn send_and_expect(
    session: &mut AttachedSession,
    command: &str,
    expected: &str,
    timeout: Duration,
) -> Result<Vec<u8>> {
    session
        .send_input(format!("{command}\n").as_bytes())
        .await
        .with_context(|| format!("send command {command:?}"))?;
    read_until(session, expected.as_bytes(), timeout).await
}

pub async fn detach_and_close(session: &mut AttachedSession) {
    let _ = session
        .send_control(&fash_proto::ClientMessage::Detach)
        .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    session.close();
    let _ = tokio::time::timeout(Duration::from_secs(1), session.connection.closed()).await;
}

pub async fn wait_for<F, Fut>(timeout: Duration, mut predicate: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if predicate().await {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Returns true once the process has been completely reaped (no /proc entry
/// and not a lingering zombie).
pub async fn wait_process_reaped(pid: u32, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let proc_path = format!("/proc/{pid}/stat");
        match std::fs::read_to_string(&proc_path) {
            Err(_) => return true,
            Ok(stat) => {
                let state = stat
                    .rsplit_once(')')
                    .and_then(|(_, rest)| rest.trim_start().chars().next());
                if state == Some('Z') {
                    if tokio::time::Instant::now() >= deadline {
                        return false;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    continue;
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
