# fash Architecture

`fash` ("Fast Shell") is a remote shell for machines connected over a private
VPN (WireGuard / Tailscale). It replaces the SSH transport with QUIC + mTLS 1.3,
keeps PTYs alive inside a user daemon (`fashd`), and pre-warms shells so that a
new terminal appears without a cold shell startup or a multi-round-trip
handshake.

```
+------------------------------+            QUIC / UDP / mTLS 1.3            +------------------------------+
| fash (client)                |  =======================================>  | fashd (user daemon)          |
|                              |                                            |                              |
|  RawModeGuard / panic hook   |  Stream 0: control frames (postcard)       |  QUIC endpoint (quinn)       |
|  SIGWINCH -> Resize          |  --------------------------------------->  |  WebPkiClientVerifier(ca)    |
|  detach state machine        |  <---------------------------------------  |  control loop per connection |
|  ticket store (0-RTT)        |                                            |                              |
|  auto-reconnect w/ backoff   |  Stream 1: raw PTY bytes (no framing)      |  SessionManager              |
|                              |  stdin  -------------------------------->  |    registry: HashMap<id,Arc> |
|                              |  stdout <--------------------------------  |    warm shell pool           |
+------------------------------+                                            |  Session (per PTY)           |
                                                                            |    ring buffer / attachment  |
                                                                            |    blocking I/O bridge       |
                                                                            +------------------------------+
```

## 1. Workspace Layout

### `crates/fash-proto`
Shared, transport-agnostic building blocks.

| Module | Responsibility |
| --- | --- |
| `protocol.rs` | `ClientMessage`, `ServerMessage`, `SignalKind`, `SessionInfo`, `PROTOCOL_VERSION`, `MAX_FRAME_LEN` |
| `frame.rs` | 4-byte big-endian length prefix + `postcard` payload. Sync `encode_frame` / `decode_frame` and async `read_frame` / `write_frame` helpers. |
| `tls.rs` | OpenSSL PEM loading (`ca.crt`, cert chains, PKCS#8/PKCS#1/SEC1 keys), `rustls` mTLS builders (`WebPkiClientVerifier` on the server, client-cert auth on the client), QUIC `TransportConfig` tuning, explicit `ring` `CryptoProvider` installation. |
| `perms.rs` | Unix fail-closed checks: every private key and config file must have `mode & 0o077 == 0`; directory helpers for `0700`. |
| `error.rs` | `ProtoError` (`thiserror`). |

### `crates/fashd`
Persistent single-user daemon.

| Module | Responsibility |
| --- | --- |
| `cli.rs` / `main.rs` | `clap` CLI (`--config`, `--allow-insecure-bind`), tracing setup, crypto provider install, `SIGTERM`/`SIGINT` handling. |
| `config.rs` | Strict `#[serde(deny_unknown_fields)]` `fashd.toml` schema, config/key permission checks, bind-IP / interface resolution, refusal of `0.0.0.0` / `::` unless `--allow-insecure-bind`. |
| `ring.rs` | Fixed-capacity byte ring buffer (`replay_buffer_bytes`, default 64 KiB) with wrap-around. |
| `session.rs` | Owns one PTY: `portable-pty` master/slave, child + reaper, blocking reader thread and writer bridge (`spawn_blocking` + bounded `mpsc`), ring buffer + attachment fan-out, resize, urgent signal injection, exit watch. |
| `manager.rs` | `Arc<RwLock<HashMap<SessionId, Arc<Session>>>>`, pre-warmed shell pool with background replenishment, `max_sessions` enforcement, attach/detach/list/kill, graceful shutdown. |
| `server.rs` | QUIC listener, mTLS handshake, per-connection control stream loop and data stream bridge. |

### `crates/fash`
Thin native client.

| Module | Responsibility |
| --- | --- |
| `cli.rs` / `main.rs` | Subcommands: `fash [profile]`, `new [name]`, `ls`, `attach <id_or_name>`, `kill <id_or_name>`, `config check`. |
| `config.rs` | Strict `config.toml` schema (`[defaults]`, `[hosts.<name>]`), `~`/relative path resolution, permission checks. |
| `tickets.rs` | Persistent TLS 1.3 ticket store under `~/.local/state/fash/tickets/` (dir `0700`, files `0600`), implementing `rustls::client::ClientSessionStore`. Enables `into_0rtt()` across process restarts. |
| `client.rs` | Endpoint setup, 0-RTT connect, control RPCs, attach/session handle, data stream bridge with backpressure, reconnect loop with exponential backoff. |
| `term.rs` | `RawModeGuard` RAII (`enable_raw_mode` + `Drop`), panic hook, `SIGWINCH` watcher, `Ctrl+] d` detach / `Ctrl+] Ctrl+]` literal `0x1d` state machine, alternate-screen-free raw output passthrough. |

## 2. Wire Protocol

All control frames on Stream 0 are: `u32` big-endian length (max 16 MiB) followed
by a `postcard`-serialized enum value. Stream 1 carries raw PTY bytes only.

```rust
enum ClientMessage {
    Hello { version: u16, client: String },
    ListSessions,
    AttachOrCreate { session_id: Option<String>, name: Option<String>, cols: u16, rows: u16 },
    Resize { cols: u16, rows: u16 },
    UrgentSignal(SignalKind),   // Interrupt | Terminate | Suspend | Quit
    Detach,
    KillSession(String),
    Ping(u64),
}

enum ServerMessage {
    Pong(u64),
    SessionList(Vec<SessionInfo>),
    Attached { session_id: String, replay_bytes: Vec<u8> },
    SessionExited(i32),
    Error(String),
}
```

`SessionInfo { id, name, pid, uptime_secs, attached }`.

### Connection sequence

1. Client opens the QUIC connection. With a cached ticket it uses
   `Connecting::into_0rtt()`, opens Stream 0 and Stream 1, and writes
   `Hello` + `AttachOrCreate` / RPC frame as 0-RTT data. Otherwise a normal
   1-RTT handshake is used.
2. Server accepts the connection only after the mTLS 1.3 handshake succeeds
   (`WebPkiClientVerifier` checks the client certificate against `ca.crt`).
3. First frame on Stream 0 must be `Hello` with `version == PROTOCOL_VERSION`.
   RPC connections (`ls`, `kill`) use Stream 0 only. Attach connections also
   open Stream 1 before waiting for `Attached`.
4. On `AttachOrCreate`, the server resolves/creates the session, registers the
   attachment atomically with a ring-buffer snapshot, sends
   `Attached { session_id, replay_bytes }`, then bridges Stream 1:
   - Server -> client: attachment channel -> raw bytes on Stream 1.
   - Client -> server: raw Stream 1 bytes -> bounded PTY input channel.
5. Server exits the control loop on `Detach`, client disconnect, stream error,
   child exit (`SessionExited(code)`), or daemon shutdown.

### Semantics of `AttachOrCreate`

- `session_id = Some(id)`: attach to exactly that session (reconnect path). If it
  no longer exists, reply `Error("session not found: ...")`.
- `session_id = None, name = Some(name)`: create a new session named `name`
  (`fash new`).
- `session_id = None, name = None`: attach to the most recently activated live
  session, or create a new one by popping the warm pool (`fash` with no target).

## 3. Session Lifecycle State Machine

```
                 prewarm
        +--------------------------+
        v                          |
   [Warm] --pop/assign--> [Active/Detached] <--detach/EOF-- [Active/Attached]
        |                        |   ^                          ^  |
        | pool full/cancel       |   | new attach (takeover)    |  | resize / input / urgent
        v                        |   +--------------------------+  |
     [Closed]                    |                                 |
                                 | child exit / kill               | client disconnect (session kept)
                                 v                                 v
                             [Exiting] --> [Exited / reaped] --> removed from registry, PTY fds dropped
```

- **Warm**: PTY spawned in a background task, reader/fan-out already draining
  output into its ring buffer and the initial prompt captured. Not in registry.
- **Active/Detached**: in registry, no attachment. Output continues to be read
  into the ring buffer so the shell never blocks on a full PTY buffer.
- **Active/Attached**: one current attachment (bounded channel + data task). A
  new attach replaces the previous attachment (handles reconnect races).
- **Exiting/Exited**: child exit is detected by a blocking `wait()` task.
  The session is removed from the registry, the exit code is published to the
  attachment's control loop (`SessionExited`), child is reaped (no zombies),
  writer/reader tasks terminate, PTY master drops. `KillSession` sends SIGHUP
  then SIGKILL to the process group and waits for the reaper.
- **Shutdown**: cancellation token stops accept loop, kills/reaps every pooled
  and registered session, closes QUIC endpoint and waits for idle.

## 4. Non-blocking PTY Bridge

`portable-pty` performs blocking syscalls. Nothing blocking runs directly on
Tokio worker threads:

- **Read path**: `spawn_blocking` loop owns the PTY reader; `Read` chunks are
  sent over a bounded `mpsc` channel (`blocking_send`) to an async fan-out task.
  The fan-out task appends to the ring buffer under a short lock, then awaits
  `attachment_tx.send(chunk)` (bounded). A slow client therefore backpressures
  the remote process instead of growing memory or stalling Tokio.
- **Write path**: async writer task selects (biased) between an unbounded urgent
  channel and the bounded keyboard channel, performing each `write_all` in
  `spawn_blocking` via `Arc<Mutex<Box<dyn Write + Send>>>`.
- **Resize**: `MasterPty::resize` (`TIOCSWINSZ`) invoked under the master mutex.
- **Reaper**: `spawn_blocking` owns `Child::wait()`, publishes the exit code
  through `tokio::sync::watch`.
- **Replay / attach atomicity**: ring append and attachment registration share
  one `std::sync::Mutex`; replay snapshot and live stream can neither drop nor
  duplicate a chunk.

## 5. Transport Tuning

`quinn::TransportConfig` for both client and server:

- `keep_alive_interval = 5s` (configurable)
- `max_idle_timeout = 30s` (configurable)
- `max_concurrent_bidi_streams = 16`, uni = 16
- Large stream/connection receive windows (8 MiB stream, 16 MiB connection) so
  bulk PTY output fills the data stream window without starving Stream 0; QUIC
  streams are independent, and the control stream has its own flow-control
  budget.
- Client UDP socket bound to `0.0.0.0:0` / `[::]:0`, server to the configured
  VPN bind address.

## 6. Security Model

- **No plaintext, no "none" auth.** QUIC always runs TLS 1.3 with mTLS.
- **Server**: `WebPkiClientVerifier::builder_with_provider(ca_root, ring)` is
  mandatory; handshake fails for missing, expired, or wrong-CA client certs
  before any application frame is processed.
- **Client**: verifies the server certificate against the pinned `ca.crt` and
  the configured `server_name` (IP SAN or DNS SAN); client cert/key are always
  presented.
- **Bind restriction**: `fashd` requires `bind_ip` or `interface`; wildcard
  binds are refused unless `--allow-insecure-bind` is given explicitly.
- **Fail-closed file permissions**: config files and private keys with any
  group/world bits (`mode & 0o077 != 0`) are refused. Ticket directory is
  `0700`, ticket files are `0600` (re-tightened on load/write).
- **Unprivileged**: runs as a `systemd --user` service with hardening
  (`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, etc.).
- **Urgent signals** travel out-of-band on Stream 0 so `Ctrl-C`-equivalent
  cancellation works even when Stream 1 is saturated by output.

## 7. Client Terminal Behavior

- `RawModeGuard` enables raw mode and restores the terminal on `Drop`; a panic
  hook restores the terminal before printing the panic message.
- `SIGWINCH` triggers `crossterm::terminal::size()` and `Resize` control frame.
- Detach state machine:
  - `Ctrl+]` then `d` -> send `Detach`, restore terminal, exit locally while the
    remote session keeps running.
  - `Ctrl+]` then `Ctrl+]` -> forward a literal `0x1d` byte to the PTY.
  - `Ctrl+]` then anything else -> forward `0x1d` and that byte.
  - A lone `Ctrl+]` followed by EOF/timeout flushes `0x1d` / detaches as
    appropriate.
- Output from the data stream is written directly to local stdout without
  screen-diff processing, preserving scrollback, truecolor, mouse reporting,
  OSC 52, and GPU-accelerated terminals.
- Transient connection drops during an attached session trigger silent
  reconnection with exponential backoff (250 ms -> 4 s, jittered), 0-RTT attach
  to the original `session_id`; `Attached.replay_bytes` restores recent output.
  A clean `SessionExited` or user detach ends the loop.

## 8. Configuration Schemas (strict, unknown fields rejected)

Server `~/.config/fash/fashd.toml`:

```toml
[network]
bind_ip = "10.8.0.2"          # or interface = "wg0"
port = 7420
keepalive_interval_secs = 5
max_idle_timeout_secs = 30

[tls]
ca_cert = "~/.config/fash/ca.crt"
server_cert = "~/.config/fash/server.crt"
server_key = "~/.config/fash/server.key"

[pty]
shell = "/bin/bash"
prewarm_count = 1
max_sessions = 32
replay_buffer_bytes = 65536
default_term = "xterm-256color"
```

Client `~/.config/fash/config.toml`:

```toml
[defaults]
ca_cert = "~/.config/fash/ca.crt"
client_cert = "~/.config/fash/client.crt"
client_key = "~/.config/fash/client.key"
detach_key = "]"              # or "\u001d" for Ctrl+]

[hosts.dev]
address = "10.8.0.2"
port = 7420
server_name = "10.8.0.2"      # TLS SNI / SAN identity, defaults to address
```
