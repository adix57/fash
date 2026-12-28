mod support;

use std::time::Duration;

use anyhow::{Context, Result};
use fash::client::{ServerError, Transport};
use fash_proto::{ClientMessage, SignalKind};
use support::{
    contains, detach_and_close, read_until, send_and_expect, wait_for, wait_process_reaped,
    TestServer,
};

const T: Duration = Duration::from_secs(10);

#[tokio::test]
async fn mtls_attach_echo_and_rpc() -> Result<()> {
    let mut server = TestServer::start(0, 8).await?;
    let transport = Transport::new(server.target("tickets")).await?;

    transport.ping(42).await?;
    assert!(transport.list_sessions().await?.is_empty());

    let mut session = transport.open_attach(None, Some("main"), 80, 24).await?;
    assert_eq!(session.replay_bytes, Vec::<u8>::new());
    let id = session.session_id.clone();

    let out = send_and_expect(
        &mut session,
        "printf 'HELLO_%s\\n' \"$((20+22))\"",
        "HELLO_42",
        T,
    )
    .await?;
    assert!(contains(&out, b"HELLO_42"));

    let out = send_and_expect(
        &mut session,
        "printf 'TERM=%s;COLOR=%s\\n' \"$TERM\" \"$COLORTERM\"",
        "TERM=xterm-256color;COLOR=truecolor",
        T,
    )
    .await?;
    assert!(contains(&out, b"TERM=xterm-256color;COLOR=truecolor"));

    let sessions = transport.list_sessions().await?;
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].id, id);
    assert_eq!(sessions[0].name, "main");
    assert!(sessions[0].attached);

    detach_and_close(&mut session).await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn system_server_routes_mapped_client_certificate() -> Result<()> {
    let mut server = TestServer::start_system(0, 8).await?;
    let transport = Transport::new(server.target("system-tickets")).await?;
    let mut session = transport
        .open_attach(None, Some("system-user"), 80, 24)
        .await?;
    let out = send_and_expect(&mut session, "printf 'MAPPED\\n'", "MAPPED", T).await?;
    assert!(contains(&out, b"MAPPED"));
    assert_eq!(transport.list_sessions().await?.len(), 1);
    detach_and_close(&mut session).await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn rejects_wrong_ca_and_untrusted_client() -> Result<()> {
    let mut server = TestServer::start(0, 4).await?;
    let other = tempfile::tempdir()?;
    let other_certs = other.path().join("certs");
    let script = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("scripts")
        .join("gen-certs.sh");
    let output = std::process::Command::new("bash")
        .arg(&script)
        .arg(&other_certs)
        .arg("IP:127.0.0.1")
        .output()?;
    assert!(output.status.success());

    // Client trusts the wrong CA and presents a cert the server does not trust.
    let transport = Transport::new(server.target_with_certs(&other_certs, "tickets-wrong")).await?;
    let result = tokio::time::timeout(Duration::from_secs(5), transport.list_sessions())
        .await
        .context("handshake with wrong CA should not hang")?;
    let err = result.expect_err("wrong CA must be rejected");
    assert!(err.downcast_ref::<ServerError>().is_none());

    // Client trusts the right server CA but its client cert is signed by the
    // wrong CA, so the server's WebPkiClientVerifier must reject it.
    let mut mixed_target = server.target("tickets-mixed");
    mixed_target.client_cert = other_certs.join("client.crt");
    mixed_target.client_key = other_certs.join("client.key");
    let mixed = Transport::new(mixed_target).await?;
    let result = tokio::time::timeout(Duration::from_secs(5), mixed.list_sessions())
        .await
        .context("handshake with wrong client cert should not hang")?;
    assert!(result.is_err());

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn persisted_tickets_do_not_bypass_trust_configuration() -> Result<()> {
    let mut server = TestServer::start(0, 4).await?;
    let other = tempfile::tempdir()?;
    let other_certs = other.path().join("certs");
    let script = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("scripts")
        .join("gen-certs.sh");
    let output = std::process::Command::new("bash")
        .arg(&script)
        .arg(&other_certs)
        .arg("IP:127.0.0.1")
        .output()?;
    assert!(output.status.success());

    // Obtain and persist a valid ticket under the shared ticket directory.
    let good_target = server.target("shared-tickets");
    let good = Transport::new(good_target).await?;
    let mut attached = good.open_attach(None, Some("trust"), 80, 24).await?;
    let store = good.ticket_store().clone();
    assert!(
        wait_for(Duration::from_secs(5), || async {
            store.has_ticket("127.0.0.1")
        })
        .await,
        "client did not persist a ticket"
    );

    // A config with a different CA must not see or resume the ticket.
    let wrong_ca = Transport::new(server.target_with_certs(&other_certs, "shared-tickets")).await?;
    assert!(!wrong_ca.ticket_store().has_ticket("127.0.0.1"));
    let result = tokio::time::timeout(Duration::from_secs(5), wrong_ca.list_sessions())
        .await
        .context("wrong CA handshake should not hang")?;
    assert!(result.is_err(), "wrong CA must be rejected");

    // Same server CA but a different client identity must also miss the ticket
    // and fail the server's WebPkiClientVerifier.
    let mut mixed_target = server.target("shared-tickets");
    mixed_target.client_cert = other_certs.join("client.crt");
    mixed_target.client_key = other_certs.join("client.key");
    let mixed = Transport::new(mixed_target).await?;
    assert!(!mixed.ticket_store().has_ticket("127.0.0.1"));
    let result = tokio::time::timeout(Duration::from_secs(5), mixed.list_sessions())
        .await
        .context("wrong client cert handshake should not hang")?;
    assert!(result.is_err(), "wrong client certificate must be rejected");

    detach_and_close(&mut attached).await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn live_resize_updates_stty_size() -> Result<()> {
    let mut server = TestServer::start(0, 4).await?;
    let transport = Transport::new(server.target("tickets")).await?;
    let mut session = transport.open_attach(None, Some("resize"), 80, 24).await?;

    send_and_expect(
        &mut session,
        "printf 'SIZE:%s\\n' \"$(stty size)\"",
        "SIZE:24 80",
        T,
    )
    .await?;

    session
        .send_control(&ClientMessage::Resize {
            cols: 100,
            rows: 30,
        })
        .await?;

    let deadline = tokio::time::Instant::now() + T;
    loop {
        session
            .send_input(b"printf 'NEWSIZE:%s\\n' \"$(stty size)\"\n")
            .await?;
        let out = read_until(&mut session, b"NEWSIZE:30 100", Duration::from_millis(500)).await;
        match out {
            Ok(_) => break,
            Err(_) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => return Err(e),
        }
    }

    detach_and_close(&mut session).await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn detach_reattach_preserves_env_and_replays_output() -> Result<()> {
    let mut server = TestServer::start(0, 4).await?;
    let target = server.target("tickets");
    let transport = Transport::new(target.clone()).await?;
    let mut session = transport.open_attach(None, Some("persist"), 80, 24).await?;
    let id = session.session_id.clone();

    send_and_expect(
        &mut session,
        "export FASH_PERSIST=xyz123",
        "export FASH_PERSIST=xyz123",
        T,
    )
    .await?;
    send_and_expect(
        &mut session,
        "printf 'MARK_%s\\n' \"$((111+222))\"",
        "MARK_333",
        T,
    )
    .await?;
    send_and_expect(
        &mut session,
        "printf 'ENV=%s\\n' \"$FASH_PERSIST\"",
        "ENV=xyz123",
        T,
    )
    .await?;

    detach_and_close(&mut session).await;

    // Fresh transport (simulating a new client process) reconnects to the
    // exact session id and receives the replay buffer plus live state.
    let transport2 = Transport::new(target).await?;
    let mut session2 = transport2.open_attach(Some(&id), None, 80, 24).await?;
    assert_eq!(session2.session_id, id);
    assert!(
        contains(&session2.replay_bytes, b"MARK_333"),
        "replay missing MARK_333: {:?}",
        String::from_utf8_lossy(&session2.replay_bytes)
    );
    assert!(contains(&session2.replay_bytes, b"ENV=xyz123"));

    send_and_expect(
        &mut session2,
        "printf 'AFTER=%s\\n' \"$FASH_PERSIST\"",
        "AFTER=xyz123",
        T,
    )
    .await?;

    // Reconnecting to a missing session is an application error.
    let err = transport2
        .open_attach(Some("does-not-exist"), None, 80, 24)
        .await
        .err()
        .expect("missing session must error");
    assert!(err.downcast_ref::<ServerError>().is_some());

    detach_and_close(&mut session2).await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn attach_target_resolves_without_listing_and_replay_offsets_wrap() -> Result<()> {
    let mut server = TestServer::start_with(0, 4, 1024).await?;
    let transport = Transport::new(server.target("tickets")).await?;

    let mut first = transport.open_attach(None, Some("alpha"), 80, 24).await?;
    let id = first.session_id.clone();
    assert!(first.replay_end >= first.replay_bytes.len() as u64);
    let initial_end = first.replay_end;
    send_and_expect(
        &mut first,
        "printf 'ALPHA_%s\\n' \"$((3*3))\"",
        "ALPHA_9",
        T,
    )
    .await?;
    // Produce more than the tiny 1 KiB replay ring.
    send_and_expect(
        &mut first,
        "yes 0123456789 | head -n 250; echo ENDMARK",
        "ENDMARK",
        T,
    )
    .await?;
    detach_and_close(&mut first).await;

    // Attach by name is resolved server-side in a single connection; it never
    // creates a session and points at the same exact session.
    let mut by_name = transport.open_attach_target("alpha", 80, 24).await?;
    assert_eq!(by_name.session_id, id);
    assert_eq!(by_name.replay_bytes.len(), 1024);
    assert!(by_name.replay_end > initial_end);
    assert!(by_name.replay_end as usize >= by_name.replay_bytes.len());
    assert!(contains(&by_name.replay_bytes, b"ENDMARK"));
    detach_and_close(&mut by_name).await;

    // Attach by exact id also works through AttachTarget.
    let mut by_id = transport.open_attach_target(&id, 80, 24).await?;
    assert_eq!(by_id.session_id, id);
    assert!(by_id.replay_end >= by_name.replay_end);
    detach_and_close(&mut by_id).await;

    // Unknown targets are application errors and never create sessions.
    let err = transport
        .open_attach_target("missing-name", 80, 24)
        .await
        .err()
        .context("missing target must error")?;
    assert!(err.downcast_ref::<ServerError>().is_some());
    assert_eq!(transport.list_sessions().await?.len(), 1);

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn reconnect_replay_plan_dedups_consumed_output() -> Result<()> {
    use fash::writer::{plan_replay, ReplayPlan};

    let mut server = TestServer::start(0, 4).await?;
    let transport = Transport::new(server.target("tickets")).await?;
    let mut first = transport.open_attach(None, Some("dedup"), 80, 24).await?;
    let id = first.session_id.clone();
    let mut consumed = first.replay_end;

    let out = send_and_expect(
        &mut first,
        "printf 'DEDUP_%s\\n' \"$((6*7))\"",
        "DEDUP_42",
        T,
    )
    .await?;
    consumed = consumed.saturating_add(out.len() as u64);
    detach_and_close(&mut first).await;

    let mut second = transport.open_attach(Some(&id), None, 80, 24).await?;
    assert!(second.replay_end >= consumed);
    assert!(second.replay_bytes.len() as u64 <= second.replay_end);
    match plan_replay(consumed, second.replay_end, second.replay_bytes.len()) {
        ReplayPlan::Empty => assert_eq!(second.replay_end, consumed),
        ReplayPlan::Delta { start, end } => {
            let start_offset = second.replay_end - second.replay_bytes.len() as u64;
            assert!(consumed >= start_offset);
            assert_eq!(
                start,
                usize::try_from(consumed - start_offset).context("delta start offset")?
            );
            assert_eq!(end, second.replay_bytes.len());
        }
        ReplayPlan::Full => anyhow::bail!(
            "small replay ring unexpectedly forced a full replay (consumed={consumed}, end={}, len={})",
            second.replay_end,
            second.replay_bytes.len()
        ),
    }

    send_and_expect(
        &mut second,
        "printf 'AFTER_%s\\n' \"$((1+2))\"",
        "AFTER_3",
        T,
    )
    .await?;
    detach_and_close(&mut second).await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn prewarm_replenish_and_kill_no_zombies() -> Result<()> {
    let mut server = TestServer::start(1, 2).await?;
    assert!(
        wait_for(Duration::from_secs(5), || async {
            server.manager.warm_count() == 1 && server.manager.live_count() == 1
        })
        .await,
        "initial prewarm did not complete"
    );

    let transport = Transport::new(server.target("tickets")).await?;
    let mut first = transport.open_attach(None, Some("one"), 80, 24).await?;
    let first_id = first.session_id.clone();
    send_and_expect(
        &mut first,
        "printf 'READY_%s\\n' \"$((1+1))\"",
        "READY_2",
        T,
    )
    .await?;

    // Consuming the warm session must trigger replenishment while respecting
    // max_sessions (2 total: one attached + one warm).
    assert!(
        wait_for(Duration::from_secs(5), || async {
            server.manager.warm_count() == 1 && server.manager.live_count() == 2
        })
        .await,
        "warm pool was not replenished (warm={}, live={})",
        server.manager.warm_count(),
        server.manager.live_count()
    );

    let sessions = transport.list_sessions().await?;
    let first_pid = sessions
        .iter()
        .find(|s| s.id == first_id)
        .context("first session missing from list")?
        .pid;
    assert!(first_pid > 0);

    // Taking the last free slot (the warmed session) leaves no room for a
    // third session and must be refused with a server error.
    let mut second = transport.open_attach(None, Some("two"), 80, 24).await?;
    assert_ne!(second.session_id, first_id);
    send_and_expect(&mut second, "printf 'TWO_%s\\n' \"$((2+2))\"", "TWO_4", T).await?;

    let third = transport.open_attach(None, Some("three"), 80, 24).await;
    let err = match third {
        Ok(_) => anyhow::bail!("max_sessions limit was not enforced"),
        Err(e) => e,
    };
    assert!(
        err.downcast_ref::<ServerError>().is_some(),
        "unexpected error: {err:#}"
    );
    assert!(err.to_string().contains("maximum sessions"));

    // Kill the first session; the child must be reaped (no zombie left behind)
    // and the freed slot replenished with a fresh warm shell.
    transport.kill_session(&first_id).await?;
    assert!(
        wait_process_reaped(first_pid, Duration::from_secs(5)).await,
        "session process {first_pid} was not reaped"
    );
    assert!(
        wait_for(Duration::from_secs(5), || async {
            server.manager.warm_count() == 1 && server.manager.live_count() == 2
        })
        .await,
        "pool was not replenished after kill (warm={}, live={})",
        server.manager.warm_count(),
        server.manager.live_count()
    );
    let listed = transport.list_sessions().await?;
    assert!(listed.iter().all(|s| s.id != first_id));
    assert!(listed.iter().any(|s| s.id == second.session_id));

    detach_and_close(&mut second).await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn output_flood_and_urgent_interrupt_recovery() -> Result<()> {
    let mut server = TestServer::start(0, 4).await?;
    let transport = Transport::new(server.target("tickets")).await?;
    let mut session = transport.open_attach(None, Some("flood"), 80, 24).await?;

    session.send_input(b"seq 1 500000\n").await?;
    // Confirm the flood started before interrupting it.
    let first = read_until(&mut session, b"100\r\n", T).await?;
    assert!(contains(&first, b"100\r\n"));

    // Deliver SIGINT out-of-band on the control stream while Stream 1 is full
    // of pending output.
    session
        .send_control(&ClientMessage::UrgentSignal(SignalKind::Interrupt))
        .await?;

    // Drain some output and ensure the shell is responsive again.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        session
            .send_input(b"printf 'RECOVERED_%s\\n' \"$((6*7))\"\n")
            .await?;
        match read_until(&mut session, b"RECOVERED_42", Duration::from_millis(1500)).await {
            Ok(out) => {
                assert!(contains(&out, b"RECOVERED_42"));
                break;
            }
            Err(e) => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(e);
                }
            }
        }
    }

    detach_and_close(&mut session).await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn persistent_tickets_enable_zero_rtt_reconnect() -> Result<()> {
    let mut server = TestServer::start(0, 4).await?;
    let target = server.target("tickets");
    let transport1 = Transport::new(target.clone()).await?;
    let mut session1 = transport1
        .open_attach(None, Some("zerortt"), 80, 24)
        .await?;
    assert!(!session1.used_0rtt);
    let session_id = session1.session_id.clone();

    // Keep the first connection alive long enough for the server's post-
    // handshake NewSessionTicket messages to be processed and persisted.
    let store1 = transport1.ticket_store().clone();
    assert!(
        wait_for(Duration::from_secs(5), || async {
            store1.has_ticket("127.0.0.1")
        })
        .await,
        "client did not persist a TLS 1.3 ticket"
    );
    let ticket_dir = target.tickets_dir.clone();
    let ticket_file = std::fs::read_dir(&ticket_dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("ticket"))
        .context("no ticket file on disk")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&ticket_dir)?.permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&ticket_file)?.permissions().mode() & 0o777,
            0o600
        );
    }
    let original_ticket = std::fs::read(&ticket_file)?;

    // Simulate a fresh client process: a new Transport/store reads the ticket
    // from disk and reconnects with 0-RTT early data.
    let transport2 = Transport::new(target.clone()).await?;
    assert!(transport2.ticket_store().has_ticket("127.0.0.1"));
    let session2 = transport2
        .open_attach(Some(&session_id), None, 80, 24)
        .await?;
    assert_eq!(session2.session_id, session_id);
    assert!(
        session2.used_0rtt,
        "second connection did not attempt 0-RTT"
    );
    assert!(
        session2.zero_rtt_accepted,
        "server did not accept 0-RTT early data"
    );
    // The consumed ticket is replaced by fresh post-handshake tickets.
    assert!(
        wait_for(Duration::from_secs(5), || async {
            transport2.ticket_store().has_ticket("127.0.0.1")
        })
        .await,
        "server did not issue a replacement ticket"
    );
    let replacement_file = std::fs::read_dir(&ticket_dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("ticket"))
        .context("no replacement ticket file on disk")?;
    assert_ne!(std::fs::read(&replacement_file)?, original_ticket);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&replacement_file)?.permissions().mode() & 0o777,
            0o600
        );
    }

    let mut session2 = session2;
    send_and_expect(
        &mut session2,
        "printf 'ZRTT_%s\\n' \"$((5+5))\"",
        "ZRTT_10",
        T,
    )
    .await?;

    detach_and_close(&mut session1).await;
    detach_and_close(&mut session2).await;
    transport1
        .endpoint()
        .close(quinn::VarInt::from_u32(0), b"done");
    transport2
        .endpoint()
        .close(quinn::VarInt::from_u32(0), b"done");
    drop(session2);
    drop(session1);
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn natural_exit_delivers_final_output_and_exit_code() -> Result<()> {
    let mut server = TestServer::start(0, 4).await?;
    let transport = Transport::new(server.target("tickets")).await?;
    let mut session = transport.open_attach(None, Some("exit"), 80, 24).await?;
    let id = session.session_id.clone();

    session
        .send_input(b"printf 'FINAL_%s\\n' \"$((8+8))\"; exit 7\n")
        .await?;

    let code = tokio::time::timeout(T, async {
        loop {
            match session.read_control().await? {
                Some(fash_proto::ServerMessage::SessionExited(code)) => {
                    return Ok::<i32, anyhow::Error>(code);
                }
                Some(_) => continue,
                None => anyhow::bail!("control stream closed before SessionExited"),
            }
        }
    })
    .await
    .context("timed out waiting for SessionExited")??;
    assert_eq!(code, 7);

    let mut output = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut buf = [0u8; 8192];
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            anyhow::bail!("timed out draining final output");
        }
        match tokio::time::timeout(deadline - now, session.read_output(&mut buf)).await {
            Ok(Ok(Some(n))) if n > 0 => output.extend_from_slice(&buf[..n]),
            Ok(Ok(Some(_))) => continue,
            Ok(Ok(None)) => break,
            Ok(Err(e)) => anyhow::bail!("data stream error: {e}"),
            Err(_) => anyhow::bail!("timed out draining final output"),
        }
    }
    assert!(
        contains(&output, b"FINAL_16"),
        "missing final output in {:?}",
        String::from_utf8_lossy(&output)
    );

    // The exited session is removed from the registry.
    assert!(
        wait_for(Duration::from_secs(5), || async {
            match transport.list_sessions().await {
                Ok(list) => list.iter().all(|s| s.id != id),
                Err(_) => false,
            }
        })
        .await,
        "exited session was not removed from list"
    );
    session.close();
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn arbitrary_payload_roundtrip_and_detach_takeover() -> Result<()> {
    let mut server = TestServer::start(0, 4).await?;
    let transport = Transport::new(server.target("tickets")).await?;
    let mut first = transport
        .open_attach(None, Some("takeover"), 80, 24)
        .await?;
    let id = first.session_id.clone();
    send_and_expect(&mut first, "printf 'ONE_%s\\n' \"$((1+1))\"", "ONE_2", T).await?;

    // A second attachment to the same session replaces the first.
    let mut second = transport.open_attach(Some(&id), None, 90, 25).await?;
    let out = send_and_expect(&mut second, "printf 'TWO_%s\\n' \"$((2+2))\"", "TWO_4", T).await?;
    assert!(contains(&out, b"TWO_4"));

    // First connection should observe its attachment being cancelled (data
    // stream closes) rather than continuing to serve input.
    let mut buf = [0u8; 1024];
    let closed = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match first.read_output(&mut buf).await {
                Ok(Some(_)) => continue,
                Ok(None) => return true,
                Err(_) => return true,
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(closed, "old attachment was not cancelled on takeover");

    detach_and_close(&mut second).await;
    server.shutdown().await;
    Ok(())
}
