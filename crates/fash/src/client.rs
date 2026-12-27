use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use fash_proto::{
    client_ident, install_crypto_provider, read_frame, write_frame, ClientMessage, ServerMessage,
    SessionInfo, SignalKind, PROTOCOL_VERSION,
};
use quinn::{Connection, Endpoint, RecvStream, SendStream, VarInt, ZeroRttAccepted};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::config::Target;
use crate::term::{self, DetachMachine, RawModeGuard};
use crate::tickets::PersistentTicketStore;

const KEEP_ALIVE: Duration = Duration::from_secs(5);
const MAX_IDLE: Duration = Duration::from_secs(30);

/// Application-level error returned by the server in a `ServerMessage::Error`
/// frame. Distinguished from transport errors so reconnection can stop
/// immediately when a session no longer exists.
#[derive(Debug, thiserror::Error)]
#[error("server error: {0}")]
pub struct ServerError(pub String);

/// A live attachment established by [`Transport::open_attach`]. The raw QUIC
/// streams are exposed so callers (including tests) can drive the protocol
/// directly.
pub struct AttachedSession {
    pub connection: Connection,
    pub session_id: String,
    pub replay_bytes: Vec<u8>,
    pub control_send: SendStream,
    pub control_recv: RecvStream,
    pub data_send: SendStream,
    pub data_recv: RecvStream,
    /// True if the client attempted 0-RTT (a cached ticket was available).
    pub used_0rtt: bool,
    /// True if the server accepted the 0-RTT early data.
    pub zero_rtt_accepted: bool,
}

impl AttachedSession {
    pub async fn send_control(&mut self, msg: &ClientMessage) -> Result<()> {
        write_frame(&mut self.control_send, msg).await?;
        self.control_send.flush().await?;
        Ok(())
    }

    pub async fn read_control(&mut self) -> Result<Option<ServerMessage>> {
        Ok(read_frame(&mut self.control_recv).await?)
    }

    pub async fn send_input(&mut self, data: &[u8]) -> Result<()> {
        self.data_send.write_all(data).await?;
        self.data_send.flush().await?;
        Ok(())
    }

    pub async fn read_output(&mut self, buf: &mut [u8]) -> Result<Option<usize>> {
        Ok(self.data_recv.read(buf).await?)
    }

    pub fn close(&self) {
        self.connection.close(VarInt::from_u32(0), b"done");
    }
}

/// Connected transport to one fashd target. Holds the UDP endpoint and
/// persistent ticket store so reconnects reuse the same socket and can use
/// 0-RTT.
pub struct Transport {
    target: Target,
    remote_addr: SocketAddr,
    endpoint: Endpoint,
    store: Arc<PersistentTicketStore>,
}

impl Transport {
    pub async fn new(target: Target) -> Result<Self> {
        install_crypto_provider().context("initialise TLS crypto provider")?;
        let remote_addr = resolve_target(&target).await?;
        let store = PersistentTicketStore::open(target.tickets_dir.clone())
            .context("open persistent ticket store")?;
        let client_config = fash_proto::build_client_config(
            &target.ca_cert,
            &target.client_cert,
            &target.client_key,
            Some(store.clone()),
            KEEP_ALIVE,
            MAX_IDLE,
        )
        .context("build QUIC client TLS configuration")?;
        let bind_addr = if remote_addr.is_ipv4() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        };
        let socket = std::net::UdpSocket::bind(bind_addr)
            .with_context(|| format!("bind QUIC client socket on {bind_addr}"))?;
        let mut endpoint = Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            socket,
            Arc::new(crate::udp::FragmentingRuntime),
        )
        .with_context(|| format!("create QUIC client endpoint on {bind_addr}"))?;
        endpoint.set_default_client_config(client_config);
        Ok(Self {
            target,
            remote_addr,
            endpoint,
            store,
        })
    }

    pub fn target(&self) -> &Target {
        &self.target
    }

    pub fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn ticket_store(&self) -> &Arc<PersistentTicketStore> {
        &self.store
    }

    async fn open_connection(&self) -> Result<(Connection, Option<ZeroRttAccepted>)> {
        let connecting = self
            .endpoint
            .connect(self.remote_addr, &self.target.server_name)
            .with_context(|| {
                format!(
                    "start QUIC connection to {} ({})",
                    self.remote_addr, self.target.server_name
                )
            })?;
        match connecting.into_0rtt() {
            Ok((connection, accepted)) => Ok((connection, Some(accepted))),
            Err(connecting) => {
                let connection = connecting.await.with_context(|| {
                    format!("QUIC/mTLS handshake with {} failed", self.remote_addr)
                })?;
                Ok((connection, None))
            }
        }
    }

    /// Send `Hello` plus the given RPC frames on Stream 0 and read the
    /// matching response. Retries once over a fresh 1-RTT connection if the
    /// server rejected 0-RTT early data.
    async fn rpc_call(&self, frames: Vec<ClientMessage>, kind: RpcKind) -> Result<ServerMessage> {
        let mut retried = false;
        loop {
            let (conn, zero_rtt) = self.open_connection().await?;
            let early = zero_rtt.is_some();
            let mut all_frames = Vec::with_capacity(frames.len() + 1);
            all_frames.push(ClientMessage::Hello {
                version: PROTOCOL_VERSION,
                client: client_ident(),
            });
            all_frames.extend(frames.iter().cloned());

            let open_result: Result<(SendStream, RecvStream)> = async {
                let (mut send, recv) = conn.open_bi().await.context("open control stream")?;
                for msg in &all_frames {
                    write_frame(&mut send, msg).await?;
                }
                send.flush().await?;
                Ok((send, recv))
            }
            .await;

            let accepted = match zero_rtt {
                Some(fut) => fut.await,
                None => false,
            };
            if early && !accepted {
                conn.close(VarInt::from_u32(0), b"0rtt rejected");
                if !retried {
                    retried = true;
                    continue;
                }
                bail!("server rejected 0-RTT and retry failed");
            }
            if early && open_result.is_err() && !retried {
                conn.close(VarInt::from_u32(0), b"0rtt retry");
                retried = true;
                continue;
            }

            let (_send, mut recv) = open_result?;
            let response = match read_frame::<_, ServerMessage>(&mut recv)
                .await
                .context("read RPC response")?
            {
                Some(ServerMessage::Error(msg)) => {
                    conn.close(VarInt::from_u32(0), b"server error");
                    return Err(anyhow::Error::new(ServerError(msg)));
                }
                Some(msg) => msg,
                None => {
                    conn.close(VarInt::from_u32(0), b"eof");
                    bail!("server closed control stream before responding");
                }
            };

            let ok = match (&kind, &response) {
                (RpcKind::List, ServerMessage::SessionList(_)) => true,
                (RpcKind::Ping(expected), ServerMessage::Pong(got)) => expected == got,
                (RpcKind::Kill(expected), ServerMessage::Pong(got)) => expected == got,
                _ => false,
            };
            if !ok {
                conn.close(VarInt::from_u32(0), b"unexpected");
                bail!("unexpected server response: {response:?}");
            }
            conn.close(VarInt::from_u32(0), b"done");
            return Ok(response);
        }
    }

    pub async fn list_sessions(&self) -> Result<Vec<SessionInfo>> {
        match self
            .rpc_call(vec![ClientMessage::ListSessions], RpcKind::List)
            .await?
        {
            ServerMessage::SessionList(sessions) => Ok(sessions),
            other => bail!("unexpected response to ListSessions: {other:?}"),
        }
    }

    pub async fn ping(&self, nonce: u64) -> Result<()> {
        self.rpc_call(vec![ClientMessage::Ping(nonce)], RpcKind::Ping(nonce))
            .await?;
        Ok(())
    }

    pub async fn kill_session(&self, target: &str) -> Result<()> {
        let barrier = next_nonce();
        self.rpc_call(
            vec![
                ClientMessage::KillSession(target.to_string()),
                ClientMessage::Ping(barrier),
            ],
            RpcKind::Kill(barrier),
        )
        .await?;
        Ok(())
    }

    /// Open an attached session. `session_id = Some` reconnects to an exact
    /// session; `name = Some` creates a new named session; both `None`
    /// attaches to the most recent session or creates one.
    pub async fn open_attach(
        &self,
        session_id: Option<&str>,
        name: Option<&str>,
        cols: u16,
        rows: u16,
    ) -> Result<AttachedSession> {
        let cols = cols.max(1);
        let rows = rows.max(1);
        let mut retried = false;
        loop {
            let (conn, zero_rtt) = self.open_connection().await?;
            let early = zero_rtt.is_some();

            let attach_msg = ClientMessage::AttachOrCreate {
                session_id: session_id.map(str::to_string),
                name: name.map(str::to_string),
                cols,
                rows,
            };
            let hello = ClientMessage::Hello {
                version: PROTOCOL_VERSION,
                client: client_ident(),
            };

            let open_result: Result<(SendStream, RecvStream, SendStream, RecvStream)> = async {
                let (mut ctrl_send, ctrl_recv) =
                    conn.open_bi().await.context("open control stream")?;
                let (mut data_send, data_recv) =
                    conn.open_bi().await.context("open data stream")?;
                // QUIC peers only learn about a peer-initiated stream once a
                // STREAM frame arrives. Emit an empty STREAM frame so Stream 1
                // becomes visible (with zero raw bytes delivered to the PTY)
                // before the server sends Attached.
                let _ = data_send.write(&[]).await.context("activate data stream")?;
                write_frame(&mut ctrl_send, &hello).await?;
                write_frame(&mut ctrl_send, &attach_msg).await?;
                ctrl_send.flush().await?;
                Ok((ctrl_send, ctrl_recv, data_send, data_recv))
            }
            .await;

            let accepted = match zero_rtt {
                Some(fut) => fut.await,
                None => false,
            };
            if early && !accepted {
                conn.close(VarInt::from_u32(0), b"0rtt rejected");
                if !retried {
                    retried = true;
                    continue;
                }
                bail!("server rejected 0-RTT and retry failed");
            }
            if early && open_result.is_err() && !retried {
                conn.close(VarInt::from_u32(0), b"0rtt retry");
                retried = true;
                continue;
            }

            let (ctrl_send, mut ctrl_recv, data_send, data_recv) = open_result?;
            match read_frame::<_, ServerMessage>(&mut ctrl_recv)
                .await
                .context("read Attached response")?
            {
                Some(ServerMessage::Attached {
                    session_id,
                    replay_bytes,
                }) => {
                    return Ok(AttachedSession {
                        connection: conn,
                        session_id,
                        replay_bytes,
                        control_send: ctrl_send,
                        control_recv: ctrl_recv,
                        data_send,
                        data_recv,
                        used_0rtt: early,
                        zero_rtt_accepted: accepted,
                    });
                }
                Some(ServerMessage::Error(msg)) => {
                    conn.close(VarInt::from_u32(0), b"server error");
                    return Err(anyhow::Error::new(ServerError(msg)));
                }
                Some(other) => {
                    conn.close(VarInt::from_u32(0), b"unexpected");
                    bail!("unexpected server response: {other:?}");
                }
                None => {
                    conn.close(VarInt::from_u32(0), b"eof");
                    bail!("server closed control stream before Attached");
                }
            }
        }
    }
}

enum RpcKind {
    List,
    Ping(u64),
    Kill(u64),
}

fn next_nonce() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NONCE: AtomicU64 = AtomicU64::new(1);
    let seq = NONCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    nanos ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

async fn resolve_target(target: &Target) -> Result<SocketAddr> {
    if let Ok(ip) = target.address.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, target.port));
    }
    let addrs = tokio::net::lookup_host((target.address.as_str(), target.port))
        .await
        .with_context(|| format!("resolve {}:{}", target.address, target.port))?;
    let mut first: Option<SocketAddr> = None;
    for addr in addrs {
        if first.is_none() {
            first = Some(addr);
        }
        if addr.is_ipv4() {
            return Ok(addr);
        }
    }
    first.ok_or_else(|| anyhow!("{} resolved to no addresses", target.address))
}

async fn write_stdout(data: &[u8]) -> Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let mut out = tokio::io::stdout();
    out.write_all(data).await.context("write to stdout")?;
    out.flush().await.context("flush stdout")?;
    Ok(())
}

fn spawn_output_task(mut recv: RecvStream) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut out = tokio::io::stdout();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match recv.read(&mut buf).await {
                Ok(Some(n)) if n > 0 => {
                    if out.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    if out.flush().await.is_err() {
                        break;
                    }
                }
                Ok(Some(0)) => continue,
                Ok(Some(_)) | Ok(None) => break,
                Err(_) => break,
            }
        }
    })
}

struct LiveHandles {
    connection: Connection,
    control_tx: mpsc::UnboundedSender<ClientMessage>,
    data_tx: mpsc::UnboundedSender<Vec<u8>>,
    server_rx: mpsc::Receiver<ServerMessage>,
    output_task: JoinHandle<()>,
    control_writer: JoinHandle<()>,
    data_writer: JoinHandle<()>,
    control_reader: JoinHandle<()>,
}

impl LiveHandles {
    fn abort_all(&self) {
        self.output_task.abort();
        self.control_writer.abort();
        self.data_writer.abort();
        self.control_reader.abort();
    }
}

fn spawn_live_session(session: AttachedSession) -> LiveHandles {
    let AttachedSession {
        connection,
        control_send,
        control_recv,
        data_send,
        data_recv,
        ..
    } = session;

    let output_task = spawn_output_task(data_recv);

    let (control_tx, mut control_out_rx) = mpsc::unbounded_channel::<ClientMessage>();
    let control_writer = tokio::spawn(async move {
        let mut send = control_send;
        while let Some(msg) = control_out_rx.recv().await {
            if write_frame(&mut send, &msg).await.is_err() {
                break;
            }
            if send.flush().await.is_err() {
                break;
            }
        }
    });

    let (data_tx, mut data_out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let data_writer = tokio::spawn(async move {
        let mut send = data_send;
        while let Some(chunk) = data_out_rx.recv().await {
            if send.write_all(&chunk).await.is_err() {
                break;
            }
            if send.flush().await.is_err() {
                break;
            }
        }
    });

    let (server_tx, server_rx) = mpsc::channel::<ServerMessage>(64);
    let control_reader = tokio::spawn(async move {
        let mut recv = control_recv;
        loop {
            match read_frame::<_, ServerMessage>(&mut recv).await {
                Ok(Some(msg)) => {
                    if server_tx.send(msg).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
    });

    LiveHandles {
        connection,
        control_tx,
        data_tx,
        server_rx,
        output_task,
        control_writer,
        data_writer,
        control_reader,
    }
}

async fn wait_sigwinch(sig: &mut Option<tokio::signal::unix::Signal>) {
    match sig {
        Some(signal) => {
            let _ = signal.recv().await;
        }
        None => std::future::pending::<()>().await,
    }
}

fn jittered_delay(base: Duration) -> Duration {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let seed = nanos ^ (u64::from(std::process::id()).rotate_left(19));
    let base_ms = base.as_millis().max(1) as u64;
    let jitter_span = (base_ms / 5).max(1);
    let jitter = seed % jitter_span;
    Duration::from_millis(base_ms.saturating_sub(jitter).max(1))
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

enum LiveEnd {
    Detached,
    Exited(i32),
    Lost,
}

/// Attach interactively to a remote session (or create one), using the local
/// terminal in raw mode. Handles SIGWINCH -> Resize, the detach sequence,
/// output flooding via independent tasks, and silent auto-reconnect with
/// exponential backoff (250 ms -> 4 s, jittered) to the same session ID.
///
/// Returns the local exit code: 0 on detach or clean exit, or the remote
/// session's exit code when the child process exits.
pub async fn attach_interactive(
    transport: &Transport,
    session_id: Option<&str>,
    name: Option<&str>,
) -> Result<i32> {
    let detach_key = transport.target().detach_key;
    let (mut cols, mut rows) = term::terminal_size();
    let initial = transport
        .open_attach(session_id, name, cols, rows)
        .await
        .context("attach to session")?;
    let raw_guard = RawModeGuard::enter()?;
    if raw_guard.is_active() {
        let (c, r) = term::terminal_size();
        cols = c;
        rows = r;
    }

    let current_session_id = initial.session_id.clone();

    let (input_tx, mut input_rx) = mpsc::channel::<Vec<u8>>(64);
    let stdin_task = tokio::spawn(async move {
        let mut stdin = tokio::io::stdin();
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match stdin.read(&mut buf).await {
                Ok(0) => {
                    let _ = input_tx.send(Vec::new()).await;
                    break;
                }
                Ok(n) => {
                    if input_tx.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
                Err(_) => {
                    let _ = input_tx.send(Vec::new()).await;
                    break;
                }
            }
        }
    });
    let _stdin_guard = AbortOnDrop(stdin_task);

    let mut sigwinch = term::window_change_signal().ok();
    let mut machine = DetachMachine::new(detach_key);
    let mut pending_data: Vec<Vec<u8>> = Vec::new();
    let mut pending_urgent: Vec<SignalKind> = Vec::new();
    let mut current: Option<AttachedSession> = Some(initial);

    loop {
        let session = match current.take() {
            Some(session) => session,
            None => {
                let mut delay = Duration::from_millis(250);
                loop {
                    let (c, r) = term::terminal_size();
                    cols = c;
                    rows = r;
                    match transport
                        .open_attach(Some(&current_session_id), None, cols, rows)
                        .await
                    {
                        Ok(session) => break session,
                        Err(e) => {
                            if e.downcast_ref::<ServerError>().is_some() {
                                return Err(e);
                            }
                            tracing::debug!("reconnect attempt failed: {e:#}");
                            let deadline = tokio::time::Instant::now() + jittered_delay(delay);
                            loop {
                                tokio::select! {
                                    _ = tokio::time::sleep_until(deadline) => break,
                                    maybe = input_rx.recv() => match maybe {
                                        Some(bytes) if bytes.is_empty() => return Ok(0),
                                        Some(bytes) => {
                                            let mut data = Vec::new();
                                            let mut urgent = Vec::new();
                                            if machine.process(&bytes, &mut data, &mut urgent) {
                                                return Ok(0);
                                            }
                                            if !data.is_empty() {
                                                pending_data.push(data);
                                            }
                                            pending_urgent.extend(urgent);
                                        }
                                        None => return Ok(0),
                                    }
                                }
                            }
                            delay = (delay * 2).min(Duration::from_secs(4));
                        }
                    }
                }
            }
        };

        write_stdout(&session.replay_bytes).await?;
        tracing::debug!(
            session = %session.session_id,
            replay_len = session.replay_bytes.len(),
            used_0rtt = session.used_0rtt,
            accepted_0rtt = session.zero_rtt_accepted,
            "attached"
        );

        let mut live = spawn_live_session(session);
        for data in pending_data.drain(..) {
            let _ = live.data_tx.send(data);
        }
        for kind in pending_urgent.drain(..) {
            let _ = live.control_tx.send(ClientMessage::UrgentSignal(kind));
        }

        let connection = live.connection.clone();
        let control_tx = live.control_tx.clone();
        let data_tx = live.data_tx.clone();
        let closed = connection.closed();
        tokio::pin!(closed);

        let end = loop {
            tokio::select! {
                _ = &mut closed => break LiveEnd::Lost,
                maybe_msg = live.server_rx.recv() => match maybe_msg {
                    Some(ServerMessage::SessionExited(code)) => break LiveEnd::Exited(code),
                    Some(ServerMessage::Error(msg)) => {
                        tracing::debug!("server error while attached: {msg}");
                    }
                    Some(other) => {
                        tracing::debug!("ignoring control frame while attached: {other:?}");
                    }
                    None => break LiveEnd::Lost,
                },
                maybe_input = input_rx.recv() => match maybe_input {
                    Some(bytes) if bytes.is_empty() => {
                        let mut data = Vec::new();
                        machine.flush_pending(&mut data);
                        if !data.is_empty() {
                            let _ = data_tx.send(data);
                        }
                        let _ = control_tx.send(ClientMessage::Detach);
                        tokio::time::sleep(Duration::from_millis(80)).await;
                        break LiveEnd::Detached;
                    }
                    Some(bytes) => {
                        let mut data = Vec::new();
                        let mut urgent = Vec::new();
                        let detach = machine.process(&bytes, &mut data, &mut urgent);
                        for kind in urgent {
                            let _ = control_tx.send(ClientMessage::UrgentSignal(kind));
                        }
                        if !data.is_empty() {
                            let _ = data_tx.send(data);
                        }
                        if detach {
                            let _ = control_tx.send(ClientMessage::Detach);
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            break LiveEnd::Detached;
                        }
                    }
                    None => break LiveEnd::Detached,
                },
                _ = wait_sigwinch(&mut sigwinch) => {
                    let (c, r) = term::terminal_size();
                    if (c, r) != (cols, rows) {
                        cols = c;
                        rows = r;
                        let _ = control_tx.send(ClientMessage::Resize { cols, rows });
                    }
                },
            }
        };

        match end {
            LiveEnd::Detached => {
                live.abort_all();
                drop(live);
                return Ok(0);
            }
            LiveEnd::Exited(code) => {
                // Let the output task drain any final PTY bytes after the
                // server's data stream FIN before tearing it down.
                let _ =
                    tokio::time::timeout(Duration::from_millis(1000), &mut live.output_task).await;
                live.abort_all();
                drop(live);
                return Ok(code);
            }
            LiveEnd::Lost => {
                live.abort_all();
                connection.close(VarInt::from_u32(0), b"reconnect");
                drop(live);
                // Loop around; `current` is None so we reconnect with backoff.
            }
        }
    }
}
