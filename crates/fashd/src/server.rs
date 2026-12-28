use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use fash_proto::{
    read_frame, write_frame, ClientMessage, ProtoError, ServerMessage, PROTOCOL_VERSION,
};
use quinn::{Connection, Endpoint, RecvStream, SendStream, VarInt};
use rustls::pki_types::CertificateDer;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::manager::SessionManager;
use crate::session::Session;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const CONTROL_QUEUE: usize = 64;
const DATA_READ_CHUNK: usize = 16 * 1024;

#[derive(Clone)]
enum ManagerRouter {
    Single(Arc<SessionManager>),
    ByCertificate(Arc<HashMap<String, Arc<SessionManager>>>),
}

pub fn client_certificate_sha256(der: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, der)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

impl ManagerRouter {
    fn for_connection(&self, connection: &Connection) -> Option<Arc<SessionManager>> {
        match self {
            Self::Single(manager) => Some(manager.clone()),
            Self::ByCertificate(managers) => {
                let identity = connection.peer_identity()?;
                let chain = identity.downcast::<Vec<CertificateDer<'static>>>().ok()?;
                let leaf = chain.first()?;
                let fingerprint = client_certificate_sha256(leaf.as_ref());
                managers.get(&fingerprint).cloned()
            }
        }
    }
}

/// Accept QUIC connections on `endpoint` until `shutdown` is cancelled.
pub async fn serve(
    endpoint: Endpoint,
    manager: Arc<SessionManager>,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    serve_routed(endpoint, ManagerRouter::Single(manager), shutdown).await
}

/// Serve a root-owned multi-user daemon. Each mTLS leaf certificate is mapped
/// to a separate SessionManager, keeping all session operations account-scoped.
pub async fn serve_system(
    endpoint: Endpoint,
    managers: HashMap<String, Arc<SessionManager>>,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    serve_routed(
        endpoint,
        ManagerRouter::ByCertificate(Arc::new(managers)),
        shutdown,
    )
    .await
}

async fn serve_routed(
    endpoint: Endpoint,
    managers: ManagerRouter,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    loop {
        let incoming = tokio::select! {
            _ = shutdown.cancelled() => break,
            incoming = endpoint.accept() => match incoming {
                Some(incoming) => incoming,
                None => break,
            },
        };

        let managers = managers.clone();
        let conn_shutdown = shutdown.clone();
        tokio::spawn(async move {
            let connecting = match incoming.accept() {
                Ok(connecting) => connecting,
                Err(e) => {
                    tracing::debug!("incoming connection rejected: {e}");
                    return;
                }
            };
            let connection = tokio::select! {
                _ = conn_shutdown.cancelled() => return,
                result = connecting => match result {
                    Ok(connection) => connection,
                    Err(e) => {
                        // mTLS failures (wrong CA, missing client cert, etc.)
                        // are rejected by rustls during the handshake.
                        tracing::debug!("QUIC handshake failed: {e}");
                        return;
                    }
                },
            };
            if let Err(e) = handle_connection(connection, managers, conn_shutdown).await {
                tracing::debug!("connection ended with error: {e}");
            }
        });
    }

    endpoint.close(VarInt::from_u32(0), b"shutdown");
    let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.wait_idle()).await;
    Ok(())
}

async fn send_msg(send: &mut SendStream, msg: &ServerMessage) -> Result<(), ProtoError> {
    write_frame(send, msg).await?;
    send.flush().await?;
    Ok(())
}

async fn reject_hello(
    connection: &Connection,
    send: &mut SendStream,
    message: &str,
    shutdown: &CancellationToken,
) {
    let _ = send_msg(send, &ServerMessage::Error(message.to_string())).await;
    let _ = send.finish();
    // Give the peer a moment to read the error and close the connection.
    tokio::select! {
        _ = shutdown.cancelled() => {}
        _ = connection.closed() => {}
        _ = tokio::time::sleep(Duration::from_millis(750)) => {}
    }
}

async fn accept_control(
    connection: &Connection,
    shutdown: &CancellationToken,
) -> Option<(SendStream, RecvStream)> {
    let result = tokio::select! {
        _ = shutdown.cancelled() => return None,
        result = tokio::time::timeout(HANDSHAKE_TIMEOUT, connection.accept_bi()) => result,
    };
    match result {
        Ok(Ok(streams)) => Some(streams),
        Ok(Err(e)) => {
            tracing::debug!("failed to accept control stream: {e}");
            None
        }
        Err(_) => {
            tracing::debug!("timed out waiting for control stream");
            None
        }
    }
}

async fn read_hello(recv: &mut RecvStream, shutdown: &CancellationToken) -> Option<ClientMessage> {
    let result = tokio::select! {
        _ = shutdown.cancelled() => return None,
        result = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            read_frame::<_, ClientMessage>(recv),
        ) => result,
    };
    match result {
        Ok(Ok(Some(msg))) => Some(msg),
        Ok(Ok(None)) => None,
        Ok(Err(e)) => {
            tracing::debug!("failed to read Hello: {e}");
            None
        }
        Err(_) => {
            tracing::debug!("timed out waiting for Hello");
            None
        }
    }
}

fn spawn_control_reader(
    mut recv: RecvStream,
) -> (mpsc::Receiver<ClientMessage>, tokio::task::JoinHandle<()>) {
    let (tx, rx) = mpsc::channel(CONTROL_QUEUE);
    let handle = tokio::spawn(async move {
        loop {
            match read_frame::<_, ClientMessage>(&mut recv).await {
                Ok(Some(msg)) => {
                    if tx.send(msg).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    tracing::debug!("control stream read error: {e}");
                    break;
                }
            }
        }
    });
    (rx, handle)
}

async fn wait_for_peer_close(
    ctrl_rx: &mut mpsc::Receiver<ClientMessage>,
    shutdown: &CancellationToken,
    limit: Duration,
) {
    let drain = async { while ctrl_rx.recv().await.is_some() {} };
    tokio::select! {
        _ = shutdown.cancelled() => {}
        _ = tokio::time::timeout(limit, drain) => {}
    }
}

async fn handle_connection(
    connection: Connection,
    managers: ManagerRouter,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    let remote = connection.remote_address();
    tracing::debug!(%remote, "QUIC connection established");

    let Some((mut ctrl_send, mut ctrl_recv)) = accept_control(&connection, &shutdown).await else {
        return Ok(());
    };
    let Some(manager) = managers.for_connection(&connection) else {
        reject_hello(
            &connection,
            &mut ctrl_send,
            "client certificate is not mapped to a Unix account",
            &shutdown,
        )
        .await;
        return Ok(());
    };

    let hello = match read_hello(&mut ctrl_recv, &shutdown).await {
        Some(msg) => msg,
        None => return Ok(()),
    };
    match &hello {
        ClientMessage::Hello { version, client } if *version == PROTOCOL_VERSION => {
            tracing::debug!(%remote, %client, "client hello accepted");
        }
        ClientMessage::Hello { version, .. } => {
            let msg = format!(
                "unsupported protocol version {version} (server supports {PROTOCOL_VERSION})"
            );
            reject_hello(&connection, &mut ctrl_send, &msg, &shutdown).await;
            return Ok(());
        }
        _ => {
            reject_hello(
                &connection,
                &mut ctrl_send,
                "expected Hello as the first control frame",
                &shutdown,
            )
            .await;
            return Ok(());
        }
    }

    let (mut ctrl_rx, reader_task) = spawn_control_reader(ctrl_recv);
    let closed = connection.closed();
    tokio::pin!(closed);

    loop {
        let msg = tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = &mut closed => break,
            msg = ctrl_rx.recv() => match msg {
                Some(msg) => msg,
                None => break,
            },
        };

        let attach_result = match msg {
            ClientMessage::Hello { .. } => {
                if let Err(e) = send_msg(
                    &mut ctrl_send,
                    &ServerMessage::Error("duplicate Hello".to_string()),
                )
                .await
                {
                    tracing::debug!("failed to send duplicate Hello error: {e}");
                    break;
                }
                None
            }
            ClientMessage::Ping(nonce) => {
                if let Err(e) = send_msg(&mut ctrl_send, &ServerMessage::Pong(nonce)).await {
                    tracing::debug!("failed to send Pong: {e}");
                    break;
                }
                None
            }
            ClientMessage::ListSessions => {
                let sessions = manager.list().await;
                if let Err(e) =
                    send_msg(&mut ctrl_send, &ServerMessage::SessionList(sessions)).await
                {
                    tracing::debug!("failed to send SessionList: {e}");
                    break;
                }
                None
            }
            ClientMessage::KillSession(target) => {
                if let Err(e) = manager.kill_session(&target).await {
                    if let Err(send_err) =
                        send_msg(&mut ctrl_send, &ServerMessage::Error(e.to_string())).await
                    {
                        tracing::debug!("failed to send KillSession error: {send_err}");
                        break;
                    }
                }
                None
            }
            ClientMessage::AttachOrCreate {
                session_id,
                name,
                cols,
                rows,
            } => Some(manager.attach_or_create(session_id, name, cols, rows).await),
            ClientMessage::AttachTarget { target, cols, rows } => {
                Some(manager.attach_target(&target, cols, rows).await)
            }
            ClientMessage::Resize { .. }
            | ClientMessage::UrgentSignal(_)
            | ClientMessage::Detach => {
                if let Err(e) = send_msg(
                    &mut ctrl_send,
                    &ServerMessage::Error("no session attached".to_string()),
                )
                .await
                {
                    tracing::debug!("failed to send not-attached error: {e}");
                    break;
                }
                None
            }
        };

        let Some(attach_result) = attach_result else {
            continue;
        };
        let session = match attach_result {
            Ok(session) => session,
            Err(e) => {
                if let Err(send_err) =
                    send_msg(&mut ctrl_send, &ServerMessage::Error(e.to_string())).await
                {
                    tracing::debug!("failed to send attach error: {send_err}");
                    break;
                }
                continue;
            }
        };

        let attachment_id = manager.next_attachment_id();
        let (replay_bytes, replay_end, attach_rx, attach_cancel) = session.attach(attachment_id);

        if let Err(e) = send_msg(
            &mut ctrl_send,
            &ServerMessage::Attached {
                session_id: session.id().to_string(),
                replay_bytes,
                replay_end,
            },
        )
        .await
        {
            tracing::debug!("failed to send Attached: {e}");
            session.detach(attachment_id);
            attach_cancel.cancel();
            break;
        }

        run_attached(AttachedContext {
            connection: connection.clone(),
            ctrl_send,
            ctrl_rx,
            manager: manager.clone(),
            session,
            attachment_id,
            attach_rx,
            attach_cancel,
            shutdown: &shutdown,
        })
        .await;
        reader_task.abort();
        return Ok(());
    }

    reader_task.abort();
    Ok(())
}

struct AttachedContext<'a> {
    connection: Connection,
    ctrl_send: SendStream,
    ctrl_rx: mpsc::Receiver<ClientMessage>,
    manager: Arc<SessionManager>,
    session: Arc<Session>,
    attachment_id: u64,
    attach_rx: mpsc::Receiver<Bytes>,
    attach_cancel: CancellationToken,
    shutdown: &'a CancellationToken,
}

async fn run_attached(ctx: AttachedContext<'_>) {
    let AttachedContext {
        connection,
        mut ctrl_send,
        mut ctrl_rx,
        manager,
        session,
        attachment_id,
        attach_rx,
        attach_cancel,
        shutdown,
    } = ctx;

    // Accept the client-initiated data stream (Stream 1) asynchronously so
    // control messages remain responsive even before the client has any input
    // to send. The accepted stream's two halves are handed to the pumps.
    let (stream_tx, mut stream_rx) = mpsc::channel::<(SendStream, RecvStream)>(1);
    let accept_conn = connection.clone();
    let accept_task = tokio::spawn(async move {
        match accept_conn.accept_bi().await {
            Ok((send, recv)) => {
                let _ = stream_tx.send((send, recv)).await;
            }
            Err(e) => {
                tracing::debug!("failed to accept data stream: {e}");
            }
        }
    });

    let mut out_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut in_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut attach_rx_opt = Some(attach_rx);
    let (input_done_tx, mut input_done_rx) = mpsc::channel::<()>(1);
    let mut accept_pending = true;

    let mut exit_rx = session.exit_receiver();
    let exit_watch = async move {
        let code = match exit_rx.wait_for(|c| c.is_some()).await {
            Ok(guard) => *guard,
            Err(_) => None,
        };
        code
    };
    tokio::pin!(exit_watch);

    let closed = connection.closed();
    tokio::pin!(closed);

    let mut exit_code: Option<i32> = None;

    loop {
        let mut should_break = false;
        tokio::select! {
            _ = shutdown.cancelled() => {
                should_break = true;
            }
            _ = &mut closed => {
                should_break = true;
            }
            _ = attach_cancel.cancelled() => {
                // A newer attachment replaced us, or the attachment was removed.
                should_break = true;
            }
            _ = input_done_rx.recv() => {
                // Client closed Stream 1 or the input pump stopped.
                should_break = true;
            }
            maybe_stream = stream_rx.recv(), if accept_pending => {
                accept_pending = false;
                if let Some((data_send, data_recv)) = maybe_stream {
                    // Output pump: attachment channel -> raw Stream 1 bytes.
                    if let Some(mut attach_rx) = attach_rx_opt.take() {
                        let out_cancel = attach_cancel.clone();
                        let mut data_send = data_send;
                        out_task = Some(tokio::spawn(async move {
                            loop {
                                tokio::select! {
                                    _ = out_cancel.cancelled() => {
                                        let _ = data_send.finish();
                                        break;
                                    }
                                    chunk = attach_rx.recv() => match chunk {
                                        Some(chunk) => {
                                            if data_send.write_all(&chunk).await.is_err() {
                                                break;
                                            }
                                        }
                                        None => {
                                            let _ = data_send.finish();
                                            break;
                                        }
                                    }
                                }
                            }
                        }));
                    }

                    // Input pump: raw Stream 1 bytes -> bounded PTY input channel.
                    let in_cancel = attach_cancel.clone();
                    let input_session = session.clone();
                    let input_done = input_done_tx.clone();
                    let mut data_recv = data_recv;
                    in_task = Some(tokio::spawn(async move {
                        let mut buf = vec![0u8; DATA_READ_CHUNK];
                        loop {
                            let read = tokio::select! {
                                _ = in_cancel.cancelled() => break,
                                read = data_recv.read(&mut buf) => read,
                            };
                            match read {
                                Ok(Some(n)) if n > 0 => {
                                    let data = buf[..n].to_vec();
                                    let sent = tokio::select! {
                                        _ = in_cancel.cancelled() => break,
                                        result = input_session.write_input(data) => result,
                                    };
                                    if sent.is_err() {
                                        break;
                                    }
                                }
                                Ok(Some(0)) => continue,
                                Ok(Some(_)) | Ok(None) => break,
                                Err(e) => {
                                    tracing::debug!("data stream read error: {e}");
                                    break;
                                }
                            }
                        }
                        let _ = input_done.send(()).await;
                    }));
                } else {
                    // The peer connection failed while accepting the stream.
                    should_break = true;
                }
            }
            code = &mut exit_watch => {
                exit_code = Some(code.unwrap_or(-1));
                should_break = true;
            }
            msg = ctrl_rx.recv() => match msg {
                None => {
                    should_break = true;
                }
                Some(msg) => {
                    match msg {
                        ClientMessage::Resize { cols, rows } => {
                            if let Err(e) = session.resize(cols, rows) {
                                let _ = send_msg(
                                    &mut ctrl_send,
                                    &ServerMessage::Error(e.to_string()),
                                ).await;
                            }
                        }
                        ClientMessage::UrgentSignal(kind) => {
                            if let Err(e) = manager.send_urgent(&session, kind) {
                                let _ = send_msg(
                                    &mut ctrl_send,
                                    &ServerMessage::Error(e.to_string()),
                                ).await;
                            }
                        }
                        ClientMessage::Detach => {
                            should_break = true;
                        }
                        ClientMessage::Ping(nonce) => {
                            if send_msg(&mut ctrl_send, &ServerMessage::Pong(nonce)).await.is_err() {
                                should_break = true;
                            }
                        }
                        ClientMessage::ListSessions => {
                            let sessions = manager.list().await;
                            if send_msg(
                                &mut ctrl_send,
                                &ServerMessage::SessionList(sessions),
                            ).await.is_err() {
                                should_break = true;
                            }
                        }
                        ClientMessage::KillSession(target) => {
                            if let Err(e) = manager.kill_session(&target).await {
                                if send_msg(
                                    &mut ctrl_send,
                                    &ServerMessage::Error(e.to_string()),
                                ).await.is_err() {
                                    should_break = true;
                                }
                            }
                        }
                        ClientMessage::AttachOrCreate { .. }
                        | ClientMessage::AttachTarget { .. } => {
                            if send_msg(
                                &mut ctrl_send,
                                &ServerMessage::Error("already attached".to_string()),
                            ).await.is_err() {
                                should_break = true;
                            }
                        }
                        ClientMessage::Hello { .. } => {
                            if send_msg(
                                &mut ctrl_send,
                                &ServerMessage::Error("duplicate Hello".to_string()),
                            ).await.is_err() {
                                should_break = true;
                            }
                        }
                    }
                }
            }
        }
        if should_break {
            break;
        }
    }

    if exit_code.is_some() {
        // On a natural child exit, give the fan-out and output pump a bounded
        // chance to drain the final PTY output and send stream FIN before we
        // tear the attachment down and announce SessionExited.
        if let Some(mut out) = out_task.take() {
            if tokio::time::timeout(Duration::from_millis(1000), &mut out)
                .await
                .is_err()
            {
                out.abort();
            }
        }
        session.detach(attachment_id);
    } else {
        // Release the attachment before teardown so a later reconnect can
        // attach immediately without waiting for this task to finish.
        session.detach(attachment_id);
        attach_cancel.cancel();
        if let Some(mut out) = out_task.take() {
            if tokio::time::timeout(Duration::from_millis(500), &mut out)
                .await
                .is_err()
            {
                out.abort();
            }
        }
    }
    attach_cancel.cancel();
    if let Some(task) = in_task {
        task.abort();
    }
    accept_task.abort();

    if let Some(code) = exit_code {
        let _ = send_msg(&mut ctrl_send, &ServerMessage::SessionExited(code)).await;
        let _ = ctrl_send.finish();
        // Keep the connection alive briefly so the SessionExited frame and any
        // final data are delivered before teardown.
        wait_for_peer_close(&mut ctrl_rx, shutdown, Duration::from_millis(750)).await;
    }
}

#[cfg(test)]
mod system_tests {
    use super::client_certificate_sha256;

    #[test]
    fn client_fingerprint_is_lowercase_sha256_hex() {
        assert_eq!(
            client_certificate_sha256(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
