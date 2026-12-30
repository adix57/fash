use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use fash_proto::{
    client_ident, install_crypto_provider, read_frame, write_frame, ClientMessage, ServerMessage,
    SessionInfo, SignalKind, PROTOCOL_VERSION,
};
use quinn::{Connection, Endpoint, RecvStream, SendStream, VarInt, ZeroRttAccepted};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::cache::{self, CachedScreen, ScreenCache};
use crate::config::Target;
use crate::input_log::{InputLog, Key, KeyDecoder, LogFile};
use crate::term::{self, DetachMachine, RawModeGuard};
use crate::tickets::PersistentTicketStore;
use crate::writer::{plan_replay, ReplayPlan, ScreenWriter};

const KEEP_ALIVE: Duration = Duration::from_secs(5);
const MAX_IDLE: Duration = Duration::from_secs(30);
/// Bound the initial wait for a shell, including retries. An established
/// session can still reconnect indefinitely.
const INITIAL_ATTACH_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a piped/non-TTY session may stay quiet after stdin EOF before the
/// client detaches. Activity (including live output) refreshes this deadline.
const EOF_IDLE_GRACE: Duration = Duration::from_millis(500);
/// Bounded drain after sending Detach during piped-session teardown.
const DETACH_DRAIN_GRACE: Duration = Duration::from_millis(150);
/// How often an active interactive session persists its screen snapshot.
const SCREEN_CACHE_INTERVAL: Duration = Duration::from_secs(2);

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
    /// Session output offset just past `replay_bytes`.
    pub replay_end: u64,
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
#[derive(Clone)]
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
        let scope = ticket_scope(&target).context("compute TLS ticket scope")?;
        let store = PersistentTicketStore::open_scoped(target.tickets_dir.clone(), scope)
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
        let msg = ClientMessage::AttachOrCreate {
            session_id: session_id.map(str::to_string),
            name: name.map(str::to_string),
            cols,
            rows,
        };
        self.open_attach_request(msg).await
    }

    /// Attach to an existing session resolved by exact id or latest name.
    /// The server resolves the target in a single connection/round trip and
    /// never creates a session.
    pub async fn open_attach_target(
        &self,
        target: &str,
        cols: u16,
        rows: u16,
    ) -> Result<AttachedSession> {
        let msg = ClientMessage::AttachTarget {
            target: target.to_string(),
            cols: cols.max(1),
            rows: rows.max(1),
        };
        self.open_attach_request(msg).await
    }

    async fn open_attach_request(&self, attach_msg: ClientMessage) -> Result<AttachedSession> {
        let mut retried = false;
        loop {
            let (conn, zero_rtt) = self.open_connection().await?;
            let early = zero_rtt.is_some();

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
                    replay_end,
                }) => {
                    return Ok(AttachedSession {
                        connection: conn,
                        session_id,
                        replay_bytes,
                        replay_end,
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

/// Bind persisted TLS 1.3 tickets to the exact trust configuration that
/// obtained them: CA, client identity, and server name. A ticket issued under
/// one CA/client must never be resumable when the configuration changes.
fn ticket_scope(target: &Target) -> Result<String> {
    use ring::digest::{Context, SHA256};

    let mut ctx = Context::new(&SHA256);
    ctx.update(target.server_name.as_bytes());
    ctx.update(&[0]);
    for path in [&target.ca_cert, &target.client_cert, &target.client_key] {
        let bytes =
            std::fs::read(path).with_context(|| format!("read TLS material {}", path.display()))?;
        ctx.update(&(bytes.len() as u64).to_be_bytes());
        ctx.update(&bytes);
    }
    let digest = ctx.finish();
    let mut out = String::with_capacity(digest.as_ref().len() * 2);
    for byte in digest.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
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

/// What the initial attach should do. Reconnects always target the exact
/// session id returned by the first successful attach.
#[derive(Debug, Clone)]
pub enum AttachRequest {
    /// Attach to the most recent live session or create one.
    Default,
    /// Create a new named session and attach to it.
    New(String),
    /// Attach to an existing session resolved by exact id or latest name.
    Target(String),
}

struct InputBatch {
    id: u64,
    read_at: Instant,
    keys: Vec<Key>,
    bytes: Vec<u8>,
}

struct NetworkInput {
    id: u64,
    queued_at: Instant,
    bytes: Vec<u8>,
}

impl NetworkInput {
    fn new(id: u64, bytes: Vec<u8>) -> Self {
        Self {
            id,
            queued_at: Instant::now(),
            bytes,
        }
    }
}

struct NetworkOutput {
    chunk: u64,
    read_at: Instant,
    bytes: Vec<u8>,
}

impl NetworkOutput {
    fn render<W: std::io::Write>(
        &self,
        writer: &mut ScreenWriter<W>,
        log: &InputLog,
        connection: u64,
    ) -> std::io::Result<()> {
        let now = Instant::now();
        let at = writer.write_live_output(&self.bytes, now, self.read_at)?;
        log.event_at(at, format_args!(
            "event=output_rendered connection={connection} chunk={} frame={} queue_us={} elapsed_us={}",
            self.chunk,
            writer.frame_number(),
            now.duration_since(self.read_at).as_micros(),
            at.duration_since(self.read_at).as_micros()
        ));
        Ok(())
    }
}

struct LiveHandles {
    connection: Connection,
    control_tx: mpsc::UnboundedSender<ClientMessage>,
    data_tx: mpsc::UnboundedSender<NetworkInput>,
    server_rx: mpsc::Receiver<ServerMessage>,
    output_rx: mpsc::Receiver<NetworkOutput>,
    output_reader: JoinHandle<()>,
    control_writer: JoinHandle<()>,
    data_writer: JoinHandle<()>,
    control_reader: JoinHandle<()>,
}

impl LiveHandles {
    fn abort_all(&self) {
        self.output_reader.abort();
        self.control_writer.abort();
        self.data_writer.abort();
        self.control_reader.abort();
    }

    fn close(&self, reason: &'static [u8]) {
        self.abort_all();
        self.connection.close(VarInt::from_u32(0), reason);
    }
}

impl Drop for LiveHandles {
    fn drop(&mut self) {
        self.abort_all();
    }
}

fn spawn_live_session(
    session: AttachedSession,
    log: InputLog,
    connection_number: u64,
) -> LiveHandles {
    let AttachedSession {
        connection,
        control_send,
        control_recv,
        data_send,
        data_recv,
        ..
    } = session;

    let (output_tx, output_rx) = mpsc::channel::<NetworkOutput>(128);
    let output_log = log.clone();
    let output_reader = tokio::spawn(async move {
        let mut recv = data_recv;
        let mut buf = vec![0u8; 64 * 1024];
        let mut chunk = 0;
        loop {
            match recv.read(&mut buf).await {
                Ok(Some(n)) if n > 0 => {
                    let read_at = Instant::now();
                    chunk += 1;
                    output_log.event_at(
                        read_at,
                        format_args!(
                        "event=network_read connection={connection_number} chunk={chunk} bytes={n}"
                    ),
                    );
                    if output_tx
                        .send(NetworkOutput {
                            chunk,
                            read_at,
                            bytes: buf[..n].to_vec(),
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Ok(Some(0)) => continue,
                Ok(Some(_)) | Ok(None) | Err(_) => break,
            }
        }
    });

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

    let (data_tx, mut data_out_rx) = mpsc::unbounded_channel::<NetworkInput>();
    let data_writer = tokio::spawn(async move {
        let mut send = data_send;
        while let Some(NetworkInput {
            id,
            queued_at,
            bytes,
        }) = data_out_rx.recv().await
        {
            let start = Instant::now();
            if send.write_all(&bytes).await.is_err() || send.flush().await.is_err() {
                log.event(format_args!(
                    "event=send_failed connection={connection_number} id={id}"
                ));
                break;
            }
            log.event(format_args!(
                "event=network_write id={id} connection={connection_number} bytes={} queue_us={} write_us={}",
                bytes.len(),
                start.duration_since(queued_at).as_micros(),
                start.elapsed().as_micros()
            ));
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
        output_rx,
        output_reader,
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
    EofDetached,
    Exited(i32),
    Lost,
}

fn cache_preload_keys(request: &AttachRequest) -> Vec<String> {
    match request {
        AttachRequest::Default => vec!["default".to_string()],
        AttachRequest::New(_) => Vec::new(),
        AttachRequest::Target(target) => {
            vec![format!("target:{target}"), format!("session:{target}")]
        }
    }
}

fn cache_save_keys(request: &AttachRequest, session_id: &str) -> Vec<String> {
    let session_key = format!("session:{session_id}");
    match request {
        AttachRequest::Default => vec!["default".to_string(), session_key],
        AttachRequest::New(name) => vec![format!("target:{name}"), session_key],
        AttachRequest::Target(target) => vec![format!("target:{target}"), session_key],
    }
}

fn load_cached_screen(
    cache: &ScreenCache,
    target_fp: &str,
    keys: &[String],
    cols: u16,
    rows: u16,
) -> Option<CachedScreen> {
    for key in keys {
        if let Some(cached) = cache.load(target_fp, key, cols, rows) {
            return Some(cached);
        }
    }
    None
}

fn save_screen_cache(
    cache: &ScreenCache,
    target_fp: &str,
    keys: &[String],
    snapshot: &CachedScreen,
) {
    if keys.is_empty() {
        return;
    }
    if let Err(e) = cache.save_keys(target_fp, keys, snapshot) {
        tracing::debug!("failed to save screen cache: {e}");
    }
}

struct CacheContext<'a> {
    cache: &'a ScreenCache,
    target_fp: &'a str,
    request: &'a AttachRequest,
}

impl CacheContext<'_> {
    fn save<W: Write>(
        &self,
        session_id: &str,
        cols: u16,
        rows: u16,
        stream_offset: u64,
        writer: &ScreenWriter<W>,
    ) {
        let Some(screen_ansi) = writer.render_snapshot() else {
            return;
        };
        let snapshot = CachedScreen {
            session_id: session_id.to_string(),
            cols,
            rows,
            stream_offset,
            screen_ansi,
        };
        let keys = cache_save_keys(self.request, session_id);
        save_screen_cache(self.cache, self.target_fp, &keys, &snapshot);
    }
}

enum QueueOutcome {
    Continue,
    Detach,
    Eof,
}

/// Queue input while disconnected. Detach sequences return immediately; EOF
/// is reported separately so piped non-interactive input is still delivered.
fn queue_disconnected_input(
    maybe: Option<Vec<u8>>,
    machine: &mut DetachMachine,
    pending_data: &mut Vec<Vec<u8>>,
    pending_urgent: &mut Vec<SignalKind>,
) -> QueueOutcome {
    match maybe {
        None => QueueOutcome::Eof,
        Some(bytes) if bytes.is_empty() => {
            let mut data = Vec::new();
            machine.flush_pending(&mut data);
            if !data.is_empty() {
                pending_data.push(data);
            }
            QueueOutcome::Eof
        }
        Some(bytes) => {
            let mut data = Vec::new();
            let mut urgent = Vec::new();
            let detach = machine.process(&bytes, &mut data, &mut urgent);
            if !data.is_empty() {
                pending_data.push(data);
            }
            pending_urgent.extend(urgent);
            if detach {
                QueueOutcome::Detach
            } else {
                QueueOutcome::Continue
            }
        }
    }
}

fn sync_disconnected_size<W: Write>(
    writer: &mut ScreenWriter<W>,
    cols: &mut u16,
    rows: &mut u16,
    preloaded: &mut Option<CachedScreen>,
) -> Result<()> {
    let (c, r) = term::terminal_size();
    if (c, r) != (*cols, *rows) {
        *cols = c;
        *rows = r;
        writer.resize(c, r).context("resize terminal state")?;
        // A cached snapshot rendered at the old dimensions must not be
        // patched with a delta at the new size.
        *preloaded = None;
    }
    Ok(())
}

async fn wait_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => {
            tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
        }
        None => std::future::pending::<()>().await,
    }
}

fn is_fatal_attach_error(err: &anyhow::Error) -> bool {
    if err.downcast_ref::<ServerError>().is_some()
        || err.downcast_ref::<fash_proto::ProtoError>().is_some()
        || err.downcast_ref::<quinn::ConnectError>().is_some()
    {
        return true;
    }
    match err.downcast_ref::<quinn::ConnectionError>() {
        Some(quinn::ConnectionError::VersionMismatch) => true,
        Some(quinn::ConnectionError::TransportError(transport)) => {
            let code = u64::from(transport.code);
            (0x100..0x200).contains(&code)
        }
        Some(quinn::ConnectionError::ConnectionClosed(close)) => {
            let code = u64::from(close.error_code);
            (0x100..0x200).contains(&code)
        }
        _ => false,
    }
}

fn apply_reconnect_replay<W: Write>(
    writer: &mut ScreenWriter<W>,
    replay_bytes: &[u8],
    replay_end: u64,
    consumed_offset: &mut u64,
) -> Result<()> {
    let now = Instant::now();
    match plan_replay(*consumed_offset, replay_end, replay_bytes.len()) {
        ReplayPlan::Empty => {}
        ReplayPlan::Delta { start, end } => {
            writer
                .replay_delta(&replay_bytes[start..end], now)
                .context("render reconnect replay delta")?;
        }
        ReplayPlan::Full => {
            writer
                .resume_full_replay(replay_bytes, now)
                .context("render full replay after reconnect")?;
        }
    }
    writer
        .clear_prediction()
        .context("reset prediction after reconnect")?;
    *consumed_offset = replay_end;
    Ok(())
}

/// Attach interactively to a remote session (or create one), using the local
/// terminal in raw mode. Enters raw mode and starts capturing/queueing input
/// before the network handshake, displays a validated cached screen
/// immediately when available, handles SIGWINCH -> Resize, the detach
/// sequence, output flooding through a serialized writer, and silent
/// auto-reconnect with exact replay-offset deduplication and exponential
/// backoff (250 ms -> 4 s, jittered).
///
/// Returns the local exit code: 0 on detach or clean exit, or the remote
/// session's exit code when the child process exits.
pub async fn attach_interactive(transport: &Transport, request: AttachRequest) -> Result<i32> {
    attach_with_log(transport, request, None, false).await
}

pub(crate) async fn attach_with_log(
    transport: &Transport,
    request: AttachRequest,
    path: Option<&Path>,
    local_edit: bool,
) -> Result<i32> {
    let file = path
        .map(LogFile::create)
        .transpose()
        .context("create input log")?;
    let log = file
        .as_ref()
        .map_or_else(InputLog::default, |file| file.log());
    let result = run_session(transport, request, log, local_edit).await;
    if let Some(file) = file {
        file.finish().context("finish input log")?;
    }
    result
}

async fn run_session(
    transport: &Transport,
    request: AttachRequest,
    log: InputLog,
    local_edit: bool,
) -> Result<i32> {
    let detach_key = transport.target().detach_key;
    let raw_guard = RawModeGuard::enter()?;
    let interactive = raw_guard.is_active();
    let (mut cols, mut rows) = term::terminal_size();

    log.event(format_args!(
        "event=terminal interactive={interactive} local_edit={local_edit} cols={cols} rows={rows}"
    ));
    let (input_tx, mut input_rx) = mpsc::channel::<InputBatch>(64);
    let input_log = log.clone();
    let stdin_task = tokio::spawn(async move {
        let mut stdin = tokio::io::stdin();
        let mut buf = vec![0u8; 16 * 1024];
        let mut id = 0;
        let mut decoder = KeyDecoder::default();
        loop {
            match stdin.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = input_tx
                        .send(InputBatch {
                            id: 0,
                            read_at: Instant::now(),
                            keys: Vec::new(),
                            bytes: Vec::new(),
                        })
                        .await;
                    break;
                }
                Ok(n) => {
                    id += 1;
                    let read_at = Instant::now();
                    input_log.stdin(id, read_at, &buf[..n]);
                    if input_tx
                        .send(InputBatch {
                            id,
                            read_at,
                            keys: decoder.read(&input_log, id, read_at, &buf[..n]),
                            bytes: buf[..n].to_vec(),
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });
    let _stdin_guard = AbortOnDrop(stdin_task);

    let stdout = crate::writer::terminal_stdout().context("open terminal output")?;
    let mut writer = ScreenWriter::new(stdout, cols, rows, interactive);
    writer.set_input_log(log.clone());
    let target_fp = cache::target_fingerprint(transport.target());
    let screen_cache = ScreenCache::new(transport.target().screens_dir.clone());
    let cache_ctx = CacheContext {
        cache: &screen_cache,
        target_fp: &target_fp,
        request: &request,
    };
    let preload_keys = cache_preload_keys(&request);
    let mut preloaded = if interactive && !preload_keys.is_empty() {
        load_cached_screen(&screen_cache, &target_fp, &preload_keys, cols, rows)
    } else {
        None
    };
    log.event(format_args!(
        "event=cache_preload hit={}",
        preloaded.is_some()
    ));
    if let Some(cached) = &preloaded {
        if let Err(e) = writer.show_cached(&cached.screen_ansi) {
            tracing::debug!("failed to display cached screen: {e}");
            preloaded = None;
        }
    }

    let mut sigwinch = term::window_change_signal().ok();
    let mut machine = DetachMachine::new(detach_key);
    if interactive && local_edit {
        machine.enable_draft();
        writer.enable_local_editor();
    }
    let mut pending_data: Vec<Vec<u8>> = Vec::new();
    let mut pending_urgent: Vec<SignalKind> = Vec::new();
    let mut current_session_id: Option<String> = None;
    let mut consumed_offset: u64 = 0;
    let mut connection_number = 0;
    let mut input_eof = false;
    let mut eof_idle_deadline: Option<Instant> = None;
    let mut cache_dirty = false;
    let mut cache_deadline: Option<Instant> = None;
    let mut delay = Duration::from_millis(250);
    let mut initial_deadline = interactive.then(|| Instant::now() + INITIAL_ATTACH_TIMEOUT);
    let mut status_deadline = (interactive && preloaded.is_none()).then(|| Instant::now() + delay);

    'outer: loop {
        let (attached, resize_after_attach) = loop {
            let attempt_cols = cols;
            let attempt_rows = rows;
            let attempt_session_id = current_session_id.clone();
            let attempt_request = request.clone();
            let attempt = async move {
                match attempt_session_id.as_deref() {
                    Some(id) => {
                        transport
                            .open_attach(Some(id), None, attempt_cols, attempt_rows)
                            .await
                    }
                    None => match &attempt_request {
                        AttachRequest::Default => {
                            transport
                                .open_attach(None, None, attempt_cols, attempt_rows)
                                .await
                        }
                        AttachRequest::New(name) => {
                            transport
                                .open_attach(None, Some(name), attempt_cols, attempt_rows)
                                .await
                        }
                        AttachRequest::Target(target) => {
                            transport
                                .open_attach_target(target, attempt_cols, attempt_rows)
                                .await
                        }
                    },
                }
            };
            log.event(format_args!(
                "event=connecting reconnect={}",
                current_session_id.is_some()
            ));
            tokio::pin!(attempt);

            let attempt_result = loop {
                tokio::select! {
                    result = &mut attempt => break result,
                    _ = wait_deadline(status_deadline) => {
                        // A full initial replay clears this temporary line. Never
                        // draw over a cached screen or an established session.
                        eprint!("fash: connecting (Ctrl-C to cancel)\r\n");
                        status_deadline = None;
                    }
                    _ = wait_deadline(initial_deadline) => {
                        log.event(format_args!("event=attach_timeout"));
                        bail!("initial connection timed out after 10 seconds. Check the host profile and whether fashd is reachable");
                    }
                    maybe_input = input_rx.recv(), if !input_eof => {
                        let bytes = maybe_input.map(|InputBatch { id, bytes, keys, .. }| {
                            for key in keys {
                                key.record(&log, Instant::now(), "key_action", "connecting", 0);
                            }
                            log.event(format_args!("event=queued id={id} reason=connecting"));
                            bytes
                        });
                        match queue_disconnected_input(
                            bytes,
                            &mut machine,
                            &mut pending_data,
                            &mut pending_urgent,
                        ) {
                            QueueOutcome::Continue => {
                                if initial_deadline.is_some() && pending_urgent.contains(&SignalKind::Interrupt) {
                                    log.event(format_args!("event=attach_cancelled"));
                                    return Ok(130);
                                }
                            }
                            QueueOutcome::Detach => {
                                log.event(format_args!("event=detach"));
                                return Ok(0);
                            }
                            QueueOutcome::Eof => {
                                if interactive {
                                    return Ok(0);
                                }
                                // Piped input may be empty; still connect so
                                // configuration/TLS errors surface and the
                                // attach teardown path runs.
                                input_eof = true;
                            }
                        }
                    }
                    _ = wait_sigwinch(&mut sigwinch) => {
                        sync_disconnected_size(
                            &mut writer,
                            &mut cols,
                            &mut rows,
                            &mut preloaded,
                        )?;
                    }
                }
            };

            match attempt_result {
                Ok(session) => {
                    let needs_resize = (attempt_cols, attempt_rows) != (cols, rows);
                    break (session, needs_resize);
                }
                Err(e) if !interactive || is_fatal_attach_error(&e) => return Err(e),
                Err(e) => {
                    tracing::debug!("connection attempt failed: {e:#}");
                    let deadline = tokio::time::Instant::now() + jittered_delay(delay);
                    loop {
                        tokio::select! {
                            _ = tokio::time::sleep_until(deadline) => break,
                            _ = wait_deadline(initial_deadline) => {
                                log.event(format_args!("event=attach_timeout"));
                                bail!("initial connection timed out after 10 seconds. Check the host profile and whether fashd is reachable");
                            }
                            maybe_input = input_rx.recv(), if !input_eof => {
                                let bytes = maybe_input.map(|InputBatch { id, bytes, keys, .. }| {
                                    for key in keys {
                                        key.record(&log, Instant::now(), "key_action", "retry", 0);
                                    }
                                    log.event(format_args!("event=queued id={id} reason=retry"));
                                    bytes
                                });
                                match queue_disconnected_input(
                                    bytes,
                                    &mut machine,
                                    &mut pending_data,
                                    &mut pending_urgent,
                                ) {
                                    QueueOutcome::Continue => {
                                        if initial_deadline.is_some() && pending_urgent.contains(&SignalKind::Interrupt) {
                                            log.event(format_args!("event=attach_cancelled"));
                                            return Ok(130);
                                        }
                                    }
                                    QueueOutcome::Detach => {
                                        log.event(format_args!("event=detach"));
                                        return Ok(0);
                                    }
                                    QueueOutcome::Eof => {
                                        if interactive {
                                            return Ok(0);
                                        }
                                        input_eof = true;
                                    }
                                }
                            }
                            _ = wait_sigwinch(&mut sigwinch) => {
                                sync_disconnected_size(
                                    &mut writer,
                                    &mut cols,
                                    &mut rows,
                                    &mut preloaded,
                                )?;
                            }
                        }
                    }
                    delay = (delay * 2).min(Duration::from_secs(4));
                }
            }
        };
        delay = Duration::from_millis(250);
        initial_deadline = None;
        status_deadline = None;

        let session_id = attached.session_id.clone();
        let replay_len = attached.replay_bytes.len();
        let used_0rtt = attached.used_0rtt;
        let accepted_0rtt = attached.zero_rtt_accepted;

        if current_session_id.is_none() {
            current_session_id = Some(session_id.clone());
            let now = Instant::now();
            let cached = preloaded.take();
            let cached_matches = cached.as_ref().is_some_and(|c| {
                interactive
                    && c.session_id == attached.session_id
                    && c.cols == cols
                    && c.rows == rows
            });
            if let (true, Some(cached)) = (cached_matches, cached) {
                match plan_replay(
                    cached.stream_offset,
                    attached.replay_end,
                    attached.replay_bytes.len(),
                ) {
                    ReplayPlan::Empty => {}
                    ReplayPlan::Delta { start, end } => {
                        writer
                            .replay_delta(&attached.replay_bytes[start..end], now)
                            .context("render cached replay delta")?;
                    }
                    ReplayPlan::Full => {
                        // The cached snapshot came from this session, so keep
                        // its input/reporting modes across the reset; replay
                        // bytes may start after the original mode setup.
                        writer
                            .resume_full_replay(&attached.replay_bytes, now)
                            .context("render full replay from cache")?;
                    }
                }
            } else {
                writer
                    .start_full_replay(&attached.replay_bytes, now)
                    .context("render full replay")?;
            }
            writer
                .clear_prediction()
                .context("reset prediction after attach")?;
            consumed_offset = attached.replay_end;
        } else {
            apply_reconnect_replay(
                &mut writer,
                &attached.replay_bytes,
                attached.replay_end,
                &mut consumed_offset,
            )?;
        }
        tracing::debug!(
            session = %session_id,
            replay_len,
            used_0rtt,
            accepted_0rtt,
            "attached"
        );

        connection_number += 1;
        log.event(format_args!(
            "event=attached connection={connection_number} replay_bytes={replay_len} queued_batches={} rtt_us={}",
            pending_data.len(),
            attached.connection.rtt().as_micros()
        ));
        let mut live = spawn_live_session(attached, log.clone(), connection_number);
        let had_pending_input = !pending_data.is_empty();
        for data in pending_data.drain(..) {
            let _ = live.data_tx.send(NetworkInput::new(0, data));
        }
        for kind in pending_urgent.drain(..) {
            let _ = live.control_tx.send(ClientMessage::UrgentSignal(kind));
        }
        if had_pending_input {
            writer.sent(Instant::now());
        }
        if resize_after_attach {
            let _ = live.control_tx.send(ClientMessage::Resize { cols, rows });
        }
        if input_eof && eof_idle_deadline.is_none() {
            eof_idle_deadline = Some(Instant::now() + EOF_IDLE_GRACE);
        }
        if interactive && !cache_dirty && cache_deadline.is_none() {
            cache_dirty = true;
            cache_deadline = Some(Instant::now() + SCREEN_CACHE_INTERVAL);
        }

        let connection = live.connection.clone();
        writer.set_network_rtt(connection.rtt());
        let control_tx = live.control_tx.clone();
        let data_tx = live.data_tx.clone();
        let closed = connection.closed();
        tokio::pin!(closed);

        let mut output_open = true;
        let end = loop {
            tokio::select! {
                maybe_output = live.output_rx.recv(), if output_open => match maybe_output {
                    Some(chunk) => {
                        let now = Instant::now();
                        writer.set_network_rtt(connection.rtt());
                        if let Err(e) = chunk
                            .render(&mut writer, &log, connection_number)
                            .context("write terminal output")
                        {
                            live.close(b"write error");
                            return Err(e);
                        }
                        let outbound = writer.take_outbound();
                        if !outbound.is_empty() {
                            log.event(format_args!(
                                "event=editor_forward connection={connection_number} chunk={} bytes={}",
                                chunk.chunk, outbound.len()
                            ));
                            let _ = data_tx.send(NetworkInput::new(0, outbound));
                        }
                        consumed_offset =
                            consumed_offset.saturating_add(chunk.bytes.len() as u64);
                        if eof_idle_deadline.is_some() {
                            eof_idle_deadline = Some(now + EOF_IDLE_GRACE);
                        }
                        if interactive {
                            cache_dirty = true;
                            if cache_deadline.is_none() {
                                cache_deadline = Some(now + SCREEN_CACHE_INTERVAL);
                            }
                        }
                    }
                    None => output_open = false,
                },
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
                _ = &mut closed => break LiveEnd::Lost,
                maybe_input = input_rx.recv(), if !input_eof => match maybe_input {
                    Some(InputBatch { id, bytes, .. }) if bytes.is_empty() => {
                        let now = Instant::now();
                        writer.set_network_rtt(connection.rtt());
                        let mut data = Vec::new();
                        machine.flush_pending(&mut data);
                        if !data.is_empty() {
                            if let Err(e) = writer
                                .local_input(&data, now)
                                .context("update terminal prediction")
                            {
                                live.close(b"write error");
                                return Err(e);
                            }
                            let _ = data_tx.send(NetworkInput::new(id, data));
                            writer.sent(now);
                        } else if interactive {
                            if let Err(e) = writer
                                .interrupt_prediction()
                                .context("clear terminal prediction")
                            {
                                live.close(b"write error");
                                return Err(e);
                            }
                        }
                        if interactive {
                            let _ = control_tx.send(ClientMessage::Detach);
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            break LiveEnd::Detached;
                        }
                        input_eof = true;
                        eof_idle_deadline = Some(now + EOF_IDLE_GRACE);
                    }
                    Some(InputBatch { id, read_at, bytes, keys }) => {
                        let dispatched_at = Instant::now();
                        let mut data = Vec::new();
                        let mut urgent = Vec::new();
                        let detach = machine.process(&bytes, &mut data, &mut urgent);
                        if machine.take_draft_request() {
                            writer.begin_draft()?;
                        }
                        if writer.editing_locally() && urgent.contains(&SignalKind::Interrupt) {
                            writer.cancel_draft()?;
                            urgent.retain(|&kind| kind != SignalKind::Interrupt);
                        }
                        let now = Instant::now();
                        let rtt = connection.rtt();
                        if log.enabled() {
                            let path = connection.stats().path;
                            log.event_at(dispatched_at, format_args!("event=dispatch id={id} connection={connection_number} queue_us={} input_processing_us={} rtt_us={} lost_packets={} congestion_events={} bytes={} urgent={} detach={detach}", dispatched_at.duration_since(read_at).as_micros(), now.duration_since(dispatched_at).as_micros(), rtt.as_micros(), path.lost_packets, path.congestion_events, data.len(), urgent.len()));
                        }
                        writer.set_network_rtt(rtt);
                        if !urgent.is_empty() || detach {
                            if let Err(e) = writer
                                .interrupt_prediction()
                                .context("clear terminal prediction")
                            {
                                live.close(b"write error");
                                return Err(e);
                            }
                            for &kind in &urgent {
                                let _ = control_tx.send(ClientMessage::UrgentSignal(kind));
                            }
                        }
                        if !data.is_empty() {
                            let data = writer.edit_input(data, now, keys).context("update terminal input")?;
                            let elapsed_us = read_at.elapsed().as_micros();
                            let sent = !data.is_empty() && data_tx.send(NetworkInput::new(id, data)).is_ok();
                            log.event(format_args!("event=rendered id={id} elapsed_us={elapsed_us} queued={sent}"));
                            if sent {
                                writer.sent(now);
                            }
                        } else {
                            let action = if detach { "detach" } else if !urgent.is_empty() { "signal" } else { "prefix" };
                            for key in keys {
                                key.record(&log, Instant::now(), "key_action", action, 0);
                            }
                        }
                        if detach {
                            let _ = control_tx.send(ClientMessage::Detach);
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            break LiveEnd::Detached;
                        }
                    }
                    None => {
                        if interactive {
                            break LiveEnd::Detached;
                        }
                        input_eof = true;
                        eof_idle_deadline = Some(Instant::now() + EOF_IDLE_GRACE);
                    }
                },
                _ = wait_deadline(writer.next_prediction_deadline()) => {
                    if let Err(e) = writer
                        .expire_prediction(Instant::now())
                        .context("expire terminal prediction")
                    {
                        live.close(b"write error");
                        return Err(e);
                    }
                },
                _ = wait_deadline(eof_idle_deadline) => {
                    let _ = control_tx.send(ClientMessage::Detach);
                    break LiveEnd::EofDetached;
                },
                _ = wait_deadline(cache_deadline) => {
                    if interactive && cache_dirty {
                        let start = Instant::now();
                        cache_ctx.save(
                            &session_id,
                            cols,
                            rows,
                            consumed_offset,
                            &writer,
                        );
                        log.event(format_args!("event=cache_save elapsed_us={}", start.elapsed().as_micros()));
                    }
                    cache_dirty = false;
                    cache_deadline = None;
                },
                _ = wait_sigwinch(&mut sigwinch) => {
                    let (c, r) = term::terminal_size();
                    if (c, r) != (cols, rows) {
                        cols = c;
                        rows = r;
                        if let Err(e) = writer.resize(cols, rows).context("resize terminal state") {
                            live.close(b"write error");
                            return Err(e);
                        }
                        let _ = control_tx.send(ClientMessage::Resize { cols, rows });
                        if interactive {
                            cache_dirty = true;
                            if cache_deadline.is_none() {
                                cache_deadline =
                                    Some(Instant::now() + SCREEN_CACHE_INTERVAL);
                            }
                        }
                    }
                },
            }
        };

        match end {
            LiveEnd::Detached => {
                log.event(format_args!("event=detach"));
                live.close(b"detached");
                drop(live);
                writer.finish().context("finish terminal state")?;
                cache_ctx.save(&session_id, cols, rows, consumed_offset, &writer);
                return Ok(0);
            }
            LiveEnd::EofDetached => {
                let drain_deadline = tokio::time::Instant::now() + DETACH_DRAIN_GRACE;
                let mut output_open = true;
                let mut server_open = true;
                while output_open || server_open {
                    tokio::select! {
                        maybe_output = live.output_rx.recv(), if output_open => match maybe_output {
                            Some(chunk) => {
                                if let Err(e) = chunk
                                    .render(&mut writer, &log, connection_number)
                                    .context("write terminal output")
                                {
                                    live.close(b"write error");
                                    return Err(e);
                                }
                                consumed_offset =
                                    consumed_offset.saturating_add(chunk.bytes.len() as u64);
                            }
                            None => output_open = false,
                        },
                        maybe_msg = live.server_rx.recv(), if server_open => match maybe_msg {
                            Some(_) => {}
                            None => server_open = false,
                        },
                        _ = tokio::time::sleep_until(drain_deadline) => break,
                    }
                }
                live.close(b"detached");
                drop(live);
                writer.finish().context("finish terminal state")?;
                cache_ctx.save(&session_id, cols, rows, consumed_offset, &writer);
                return Ok(0);
            }
            LiveEnd::Exited(code) => {
                log.event(format_args!("event=exit"));
                let deadline = tokio::time::Instant::now() + Duration::from_millis(1000);
                while let Ok(Some(chunk)) =
                    tokio::time::timeout_at(deadline, live.output_rx.recv()).await
                {
                    if let Err(e) = chunk
                        .render(&mut writer, &log, connection_number)
                        .context("write final terminal output")
                    {
                        live.close(b"write error");
                        return Err(e);
                    }
                    consumed_offset = consumed_offset.saturating_add(chunk.bytes.len() as u64);
                }
                live.close(b"exited");
                drop(live);
                writer.finish().context("finish terminal state")?;
                return Ok(code);
            }
            LiveEnd::Lost => {
                log.event(format_args!("event=disconnect"));
                live.close(b"reconnect");
                drop(live);
                writer
                    .clear_prediction()
                    .context("clear terminal prediction")?;
                cache_ctx.save(&session_id, cols, rows, consumed_offset, &writer);
                continue 'outer;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emulator::ShadowTerminal;
    use fash_proto::ProtoError;

    fn rendered(writer: &ScreenWriter<Vec<u8>>) -> ShadowTerminal {
        let mut emulator = ShadowTerminal::new(20, 4);
        emulator.feed(writer.inner());
        emulator
    }

    #[test]
    fn reconnect_replay_applies_only_unseen_bytes_and_updates_offset() {
        let now = Instant::now();
        let mut writer = ScreenWriter::new(Vec::new(), 20, 4, true);
        writer.start_full_replay(b"$ ", now).unwrap();
        writer.write_authoritative(b"abc", now).unwrap();
        let mut consumed = 5;

        // The ring window starts exactly at the consumed offset.
        apply_reconnect_replay(&mut writer, b"def", 8, &mut consumed).unwrap();
        assert_eq!(consumed, 8);
        assert_eq!(rendered(&writer).live_char(0, 5), Some('d'));
        assert_eq!(rendered(&writer).live_char(0, 7), Some('f'));

        // Replaying the same tail again emits nothing.
        let after_delta = writer.inner().len();
        apply_reconnect_replay(&mut writer, b"def", 8, &mut consumed).unwrap();
        assert_eq!(consumed, 8);
        assert_eq!(writer.inner().len(), after_delta);

        // A wrapped ring that no longer covers `consumed` forces a full
        // replay with preserved modes and resets the offset.
        apply_reconnect_replay(&mut writer, b"xyz", 100, &mut consumed).unwrap();
        assert_eq!(consumed, 100);
        let shown = rendered(&writer);
        assert_eq!(shown.live_char(0, 0), Some('x'));
        assert_eq!(shown.live_char(0, 1), Some('y'));
        assert_eq!(shown.live_char(0, 2), Some('z'));
    }

    #[test]
    fn disconnected_eof_flushes_a_pending_detach_prefix() {
        let mut machine = DetachMachine::new(0x1d);
        let mut pending_data = Vec::new();
        let mut pending_urgent = Vec::new();
        let outcome = queue_disconnected_input(
            Some(vec![b'a', 0x1d]),
            &mut machine,
            &mut pending_data,
            &mut pending_urgent,
        );
        assert!(matches!(outcome, QueueOutcome::Continue));
        assert_eq!(pending_data, vec![b"a".to_vec()]);

        let outcome = queue_disconnected_input(
            Some(Vec::new()),
            &mut machine,
            &mut pending_data,
            &mut pending_urgent,
        );
        assert!(matches!(outcome, QueueOutcome::Eof));
        assert_eq!(pending_data, vec![b"a".to_vec(), vec![0x1d]]);
    }

    #[test]
    fn disconnected_input_detects_detach_and_queues_data() {
        let mut machine = DetachMachine::new(0x1d);
        let mut pending_data = Vec::new();
        let mut pending_urgent = Vec::new();
        let outcome = queue_disconnected_input(
            Some(
                b"ls
\x1dd"
                    .to_vec(),
            ),
            &mut machine,
            &mut pending_data,
            &mut pending_urgent,
        );
        assert!(matches!(outcome, QueueOutcome::Detach));
        assert_eq!(pending_data, vec![b"ls\n".to_vec()]);
    }

    #[test]
    fn fatal_errors_are_classified_for_fast_failure() {
        assert!(is_fatal_attach_error(&anyhow::Error::new(ServerError(
            "session not found".into()
        ))));
        assert!(is_fatal_attach_error(&anyhow::Error::new(
            ProtoError::TruncatedFrame
        )));
        assert!(is_fatal_attach_error(&anyhow::Error::new(
            quinn::ConnectionError::VersionMismatch
        )));
        assert!(!is_fatal_attach_error(&anyhow::anyhow!("transient")));
    }

    #[test]
    fn cache_keys_cover_default_new_and_target_requests() {
        assert_eq!(
            cache_preload_keys(&AttachRequest::Default),
            vec!["default".to_string()]
        );
        assert!(cache_preload_keys(&AttachRequest::New("work".into())).is_empty());
        assert_eq!(
            cache_preload_keys(&AttachRequest::Target("work".into())),
            vec!["target:work".to_string(), "session:work".to_string()]
        );
        assert_eq!(
            cache_save_keys(&AttachRequest::New("work".into()), "abc"),
            vec!["target:work".to_string(), "session:abc".to_string()]
        );
        assert_eq!(
            cache_save_keys(&AttachRequest::Target("work".into()), "abc"),
            vec!["target:work".to_string(), "session:abc".to_string()]
        );
    }
}
