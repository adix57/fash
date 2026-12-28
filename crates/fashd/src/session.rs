use std::io::{ErrorKind, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use fash_proto::{SessionInfo, SignalKind};
use portable_pty::{
    native_pty_system, Child, ChildKiller, CommandBuilder, MasterPty, PtyPair, PtySize,
};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::lock;
use crate::ring::RingBuffer;

const READ_CHUNK_SIZE: usize = 16 * 1024;
/// Chunks buffered between the blocking PTY reader and the async fan-out task.
const READER_QUEUE_CHUNKS: usize = 128;
/// Chunks buffered per attached client. Provides backpressure to the PTY.
pub const ATTACHMENT_QUEUE_CHUNKS: usize = 256;
/// Keyboard input chunks buffered toward the blocking writer task.
pub const INPUT_QUEUE_CHUNKS: usize = 64;

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("PTY error: {0}")]
    Pty(String),
    #[error("blocking task failed: {0}")]
    Join(String),
    #[error("session is closed")]
    Closed,
}

#[derive(Debug, Clone)]
pub struct SpawnOptions {
    pub shell: String,
    pub default_term: String,
    pub replay_buffer_bytes: usize,
    pub cols: u16,
    pub rows: u16,
}

struct RawPty {
    master: Box<dyn MasterPty + Send>,
    reader: Box<dyn Read + Send>,
    writer: Box<dyn Write + Send>,
    child: Box<dyn Child + Send + Sync>,
    killer: Box<dyn ChildKiller + Send + Sync>,
    pid: u32,
}

struct Attachment {
    id: u64,
    tx: mpsc::Sender<Bytes>,
    cancel: CancellationToken,
}

struct SessionState {
    ring: RingBuffer,
    /// Total bytes ever appended to the ring. Used by clients to deduplicate
    /// replay snapshots across reconnects.
    produced: u64,
    attachment: Option<Attachment>,
}

struct Meta {
    name: String,
    activated_at: SystemTime,
    activation_seq: u64,
}

/// A persistent PTY session. Cloning is done through `Arc<Session>`; all
/// interior mutability uses short, non-async critical sections.
pub struct Session {
    id: String,
    pid: u32,
    meta: Mutex<Meta>,
    master: Mutex<Box<dyn MasterPty + Send>>,
    state: Arc<Mutex<SessionState>>,
    input_tx: mpsc::Sender<Vec<u8>>,
    urgent_tx: mpsc::UnboundedSender<Vec<u8>>,
    killer: Mutex<Box<dyn ChildKiller + Send + Sync>>,
    exit_rx: watch::Receiver<Option<i32>>,
    cancel: CancellationToken,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl Session {
    /// Spawn a shell on a fresh PTY. All blocking syscalls run in
    /// `spawn_blocking`; a dedicated blocking reader feeds an async fan-out
    /// task which owns the ring buffer and current attachment.
    pub async fn spawn(opts: SpawnOptions) -> Result<Arc<Self>, SessionError> {
        let cols = opts.cols.max(1);
        let rows = opts.rows.max(1);
        let shell = opts.shell.clone();
        let term = opts.default_term.clone();
        let raw =
            tokio::task::spawn_blocking(move || spawn_pty_blocking(&shell, &term, cols, rows))
                .await
                .map_err(|e| SessionError::Join(e.to_string()))??;

        let RawPty {
            master,
            reader,
            writer,
            child,
            killer,
            pid,
        } = raw;

        let id = generate_session_id();
        let cancel = CancellationToken::new();
        let state = Arc::new(Mutex::new(SessionState {
            ring: RingBuffer::new(opts.replay_buffer_bytes),
            produced: 0,
            attachment: None,
        }));

        // Blocking reader thread -> bounded channel -> async fan-out.
        let (reader_tx, mut reader_rx) = mpsc::channel::<Bytes>(READER_QUEUE_CHUNKS);
        let reader_cancel = cancel.clone();
        let _reader_task = tokio::task::spawn_blocking(move || {
            let mut reader = reader;
            let mut buf = vec![0u8; READ_CHUNK_SIZE];
            loop {
                if reader_cancel.is_cancelled() {
                    break;
                }
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let chunk = Bytes::copy_from_slice(&buf[..n]);
                        if reader_tx.blocking_send(chunk).is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    // Linux PTY masters return EIO once the slave side closes.
                    Err(_) => break,
                }
            }
        });

        let fanout_state = state.clone();
        let fanout_cancel = cancel.clone();
        let _fanout_task = tokio::spawn(async move {
            loop {
                let chunk = tokio::select! {
                    _ = fanout_cancel.cancelled() => break,
                    c = reader_rx.recv() => match c {
                        Some(c) => c,
                        None => break,
                    },
                };
                let attachment_tx = {
                    let mut st = lock(&fanout_state);
                    st.ring.write(&chunk);
                    st.produced = st.produced.saturating_add(chunk.len() as u64);
                    st.attachment.as_ref().map(|a| a.tx.clone())
                };
                if let Some(tx) = attachment_tx {
                    let send_res = tokio::select! {
                        _ = fanout_cancel.cancelled() => break,
                        res = tx.send(chunk) => res,
                    };
                    if send_res.is_err() {
                        let mut st = lock(&fanout_state);
                        if st
                            .attachment
                            .as_ref()
                            .map(|a| a.tx.is_closed())
                            .unwrap_or(false)
                        {
                            st.attachment = None;
                        }
                    }
                }
            }
            // PTY output ended (or session torn down): close the attachment
            // sender so the data task drains queued bytes and sends FIN.
            let mut st = lock(&fanout_state);
            st.attachment = None;
        });

        // Bounded keyboard input + unbounded urgent channel -> writer task.
        let (input_tx, mut input_rx) = mpsc::channel::<Vec<u8>>(INPUT_QUEUE_CHUNKS);
        let (urgent_tx, mut urgent_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let writer_shared = Arc::new(Mutex::new(writer));
        let writer_cancel = cancel.clone();
        let _writer_task = tokio::spawn(async move {
            loop {
                let bytes = tokio::select! {
                    biased;
                    _ = writer_cancel.cancelled() => break,
                    Some(bytes) = urgent_rx.recv() => bytes,
                    Some(bytes) = input_rx.recv() => bytes,
                    else => break,
                };
                let w = writer_shared.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let mut guard = lock(&w);
                    guard.write_all(&bytes)?;
                    guard.flush()
                })
                .await;
                match res {
                    Ok(Ok(())) => {}
                    _ => break,
                }
            }
        });

        // Reaper: blocking wait() owns the child, guaranteeing no zombies.
        let (exit_tx, exit_rx) = watch::channel::<Option<i32>>(None);
        let _reaper_task = tokio::task::spawn_blocking(move || {
            let mut child = child;
            let code = match child.wait() {
                Ok(status) => status.exit_code() as i32,
                Err(_) => -1,
            };
            let _ = exit_tx.send(Some(code));
        });

        Ok(Arc::new(Self {
            id,
            pid,
            meta: Mutex::new(Meta {
                name: "warm".to_string(),
                activated_at: SystemTime::now(),
                activation_seq: 0,
            }),
            master: Mutex::new(master),
            state,
            input_tx,
            urgent_tx,
            killer: Mutex::new(killer),
            exit_rx,
            cancel,
        }))
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Assign this shell to a registered session.
    pub fn activate(&self, name: String, seq: u64) {
        let mut meta = lock(&self.meta);
        meta.name = name;
        meta.activated_at = SystemTime::now();
        meta.activation_seq = seq;
    }

    pub fn activation_seq(&self) -> u64 {
        lock(&self.meta).activation_seq
    }

    /// Mark this session as the most recently used without changing its name
    /// or uptime.
    pub fn mark_recent(&self, seq: u64) {
        lock(&self.meta).activation_seq = seq;
    }

    pub fn name(&self) -> String {
        lock(&self.meta).name.clone()
    }

    pub fn info(&self) -> SessionInfo {
        let (name, uptime_secs) = {
            let meta = lock(&self.meta);
            let uptime = SystemTime::now()
                .duration_since(meta.activated_at)
                .unwrap_or_default();
            (meta.name.clone(), uptime.as_secs())
        };
        let attached = lock(&self.state).attachment.is_some();
        SessionInfo {
            id: self.id.clone(),
            name,
            pid: self.pid,
            uptime_secs,
            attached,
        }
    }

    pub fn is_attached(&self) -> bool {
        lock(&self.state).attachment.is_some()
    }

    /// Atomically snapshot the replay buffer and register a new attachment.
    /// Any previous attachment is replaced and cancelled. The returned
    /// `replay_end` is the session output offset just past the snapshot.
    pub fn attach(
        &self,
        attachment_id: u64,
    ) -> (Vec<u8>, u64, mpsc::Receiver<Bytes>, CancellationToken) {
        let (tx, rx) = mpsc::channel::<Bytes>(ATTACHMENT_QUEUE_CHUNKS);
        let cancel = CancellationToken::new();
        let (replay, replay_end, old) = {
            let mut st = lock(&self.state);
            let replay = st.ring.snapshot();
            let replay_end = st.produced;
            let old = st.attachment.replace(Attachment {
                id: attachment_id,
                tx,
                cancel: cancel.clone(),
            });
            (replay, replay_end, old)
        };
        if let Some(old) = old {
            old.cancel.cancel();
        }
        (replay, replay_end, rx, cancel)
    }

    /// Remove the attachment only if its id matches (avoids an old connection
    /// clearing a newer client's attach).
    pub fn detach(&self, attachment_id: u64) {
        let old = {
            let mut st = lock(&self.state);
            if st.attachment.as_ref().map(|a| a.id) == Some(attachment_id) {
                st.attachment.take()
            } else {
                None
            }
        };
        if let Some(old) = old {
            old.cancel.cancel();
        }
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), SessionError> {
        let size = PtySize {
            rows: rows.max(1),
            cols: cols.max(1),
            pixel_width: 0,
            pixel_height: 0,
        };
        let master = lock(&self.master);
        master
            .resize(size)
            .map_err(|e| SessionError::Pty(e.to_string()))
    }

    pub async fn write_input(&self, data: Vec<u8>) -> Result<(), SessionError> {
        self.input_tx
            .send(data)
            .await
            .map_err(|_| SessionError::Closed)
    }

    /// Out-of-band signal injection: the byte goes through a dedicated
    /// unbounded channel that the writer task always drains before keyboard
    /// input, so it works even when Stream 1 is saturated.
    pub fn send_urgent(&self, kind: SignalKind) -> Result<(), SessionError> {
        self.urgent_tx
            .send(vec![kind.control_byte()])
            .map_err(|_| SessionError::Closed)
    }

    pub fn exit_receiver(&self) -> watch::Receiver<Option<i32>> {
        self.exit_rx.clone()
    }

    pub fn is_exited(&self) -> bool {
        self.exit_rx.borrow().is_some()
    }

    /// Terminate the session: SIGTERM/SIGHUP the process group, then SIGKILL
    /// if it does not exit promptly. Waits for the reaper so no zombie remains.
    pub async fn kill(&self) -> i32 {
        let mut rx = self.exit_rx.clone();
        if let Some(code) = *rx.borrow() {
            return code;
        }
        #[cfg(unix)]
        if self.pid != 0 {
            // SAFETY: kill(2) has no memory-safety preconditions; errors are
            // ignored for a process that may already be gone.
            unsafe {
                libc::kill(-(self.pid as i32), libc::SIGHUP);
            }
        }
        {
            let mut killer = lock(&self.killer);
            let _ = killer.kill();
        }
        if let Ok(Ok(v)) =
            tokio::time::timeout(Duration::from_millis(500), rx.wait_for(|c| c.is_some())).await
        {
            return (*v).unwrap_or(-1);
        }
        #[cfg(unix)]
        if self.pid != 0 {
            // SAFETY: same as above; SIGKILL guarantees prompt reaping.
            unsafe {
                libc::kill(-(self.pid as i32), libc::SIGKILL);
                libc::kill(self.pid as i32, libc::SIGKILL);
            }
        }
        let code = match tokio::time::timeout(Duration::from_secs(2), rx.wait_for(|c| c.is_some()))
            .await
        {
            Ok(Ok(v)) => (*v).unwrap_or(-1),
            _ => -1,
        };
        code
    }
}

fn spawn_pty_blocking(
    shell: &str,
    term: &str,
    cols: u16,
    rows: u16,
) -> Result<RawPty, SessionError> {
    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|e| SessionError::Pty(e.to_string()))?;
    let PtyPair { slave, master } = pair;

    let mut cmd = CommandBuilder::new(shell);
    cmd.env("TERM", term);
    cmd.env("COLORTERM", "truecolor");

    let child = slave
        .spawn_command(cmd)
        .map_err(|e| SessionError::Pty(e.to_string()))?;
    // Drop the slave side so the master reader observes EIO when the shell exits.
    drop(slave);

    let pid = child.process_id().unwrap_or(0);
    let killer = child.clone_killer();
    let reader = master
        .try_clone_reader()
        .map_err(|e| SessionError::Pty(e.to_string()))?;
    let writer = master
        .take_writer()
        .map_err(|e| SessionError::Pty(e.to_string()))?;

    Ok(RawPty {
        master,
        reader,
        writer,
        child,
        killer,
        pid,
    })
}

/// Generate a short, collision-resistant session id from time, pid, and a
/// process-wide atomic counter.
fn generate_session_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(1);

    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let pid = std::process::id() as u64;
    let mut x = nanos ^ (pid.rotate_left(17)) ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    // SplitMix64 finalizer.
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    format!("{:012x}", x & 0xffff_ffff_ffff)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_ids_are_unique_and_hex() {
        let a = generate_session_id();
        let b = generate_session_id();
        assert_ne!(a, b);
        assert_eq!(a.len(), 12);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
