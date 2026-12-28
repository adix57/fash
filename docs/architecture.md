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
|  scoped ticket store (0-RTT) |                                            |                              |
|  auto-reconnect w/ backoff   |  Stream 1: raw PTY bytes (no framing)      |  SessionManager              |
|  cached screen + input queue |  stdin  -------------------------------->  |    registry: HashMap<id,Arc> |
|  shadow emulator / writer    |  stdout <--------------------------------  |    warm shell pool           |
+------------------------------+                                            |  Session (per PTY)           |
                                                                            |    ring + produced offset    |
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
| `tickets.rs` | Persistent TLS 1.3 ticket store under `~/.local/state/fash/tickets/` (dir `0700`, files `0600`), implementing `rustls::client::ClientSessionStore`. Ticket keys are scoped by a SHA-256 fingerprint of the trust configuration (CA cert, client cert/key, server name). Enables `into_0rtt()` across process restarts without allowing a cached ticket to bypass changed trust material. |
| `client.rs` | Endpoint setup, 0-RTT connect, control RPCs (`AttachTarget` v2), attach/session handle, data stream bridge with backpressure, cached-screen preload, early stdin capture and reconnect key queue, replay-offset deduplication, EOF/fatal-error policy, reconnect loop with exponential backoff. |
| `emulator.rs` | Shadow client-side terminal (`alacritty_terminal` + `vte` parser) that mirrors authoritative output for prediction underlay and renders self-contained ANSI snapshots; restores cursor, SGR, and input/reporting modes after reset. |
| `predict.rs` | Conservative local echo predictor: QUIC-RTT-gated trust, echo confirmation, Enter-held pending tail, generous expiry, immediate mismatch withdrawal, and guards for control keys, paste-sized input, alternate screen, and insert mode. |
| `cache.rs` | Private postcard-encoded instant-screen snapshots under `~/.local/state/fash/screens/` (`0700` dir, `0600` files), validated by target fingerprint, attach key, dimensions, age, magic/version, and returned `session_id`/offset. |
| `writer.rs` | Sole interactive stdout owner: authoritative bytes pass through unchanged, temporary predicted cells are painted and restored exactly (glyph, SGR, cursor), cached/full/resume replay emits resets and preserved modes, and `plan_replay` implements consumed-offset deduplication. |
| `term.rs` | `RawModeGuard` RAII (`enable_raw_mode` + `Drop`), panic hook, `SIGWINCH` watcher, `Ctrl+] d` detach / `Ctrl+] Ctrl+]` literal `0x1d` state machine. |

## 2. Wire Protocol

Protocol version 2 (`PROTOCOL_VERSION = 2`, ALPN `fash/2`). All control frames
on Stream 0 are: `u32` big-endian length (max 16 MiB) followed by a
`postcard`-serialized enum value. Stream 1 carries raw PTY bytes only.

```rust
enum ClientMessage {
    Hello { version: u16, client: String },
    ListSessions,
    AttachOrCreate { session_id: Option<String>, name: Option<String>, cols: u16, rows: u16 },
    AttachTarget { target: String, cols: u16, rows: u16 },
    Resize { cols: u16, rows: u16 },
    UrgentSignal(SignalKind),   // Interrupt | Terminate | Suspend | Quit
    Detach,
    KillSession(String),
    Ping(u64),
}

enum ServerMessage {
    Pong(u64),
    SessionList(Vec<SessionInfo>),
    Attached { session_id: String, replay_bytes: Vec<u8>, replay_end: u64 },
    SessionExited(i32),
    Error(String),
}
```

`SessionInfo { id, name, pid, uptime_secs, attached }`. `replay_bytes` covers
`[replay_end - replay_bytes.len(), replay_end)` in the session's produced output
stream, so clients can detect whether their consumed offset is still inside the
ring and apply only the unseen tail.

### Connection sequence

1. Client opens the QUIC connection. With a cached ticket it uses
   `Connecting::into_0rtt()`, opens Stream 0 and Stream 1, and writes
   `Hello` + attach/RPC frame as 0-RTT data. Otherwise a normal 1-RTT handshake
   is used.
2. Server accepts the connection only after the mTLS 1.3 handshake succeeds
   (`WebPkiClientVerifier` checks the client certificate against `ca.crt`).
3. First frame on Stream 0 must be `Hello` with `version == PROTOCOL_VERSION`.
   RPC connections (`ls`, `kill`) use Stream 0 only. Attach connections also
   open Stream 1 before waiting for `Attached`.
4. On `AttachOrCreate` / `AttachTarget`, the server resolves/creates the
   session and atomically snapshots both the ring buffer and its produced
   byte offset, registers the attachment, sends
   `Attached { session_id, replay_bytes, replay_end }`, then bridges Stream 1:
   - Server -> client: attachment channel -> raw bytes on Stream 1.
   - Client -> server: raw Stream 1 bytes -> bounded PTY input channel.
5. Server exits the control loop on `Detach`, client disconnect, stream error,
   child exit (`SessionExited(code)`), or daemon shutdown.

### Semantics of `AttachOrCreate` / `AttachTarget`

- `AttachOrCreate { session_id = Some(id) }`: attach to exactly that session
  (reconnect path). If it no longer exists, reply
  `Error("session not found: ...")`.
- `AttachOrCreate { session_id = None, name = Some(name) }`: create a new
  session named `name` (`fash new`).
- `AttachOrCreate { session_id = None, name = None }`: attach to the most
  recently activated live session, or create a new one by popping the warm pool
  (`fash` with no target).
- `AttachTarget { target }`: resolve an existing session by exact id or latest
  matching name and attach, never creating a session. Used by
  `fash attach <id_or_name>` so target resolution costs no extra RPC connection.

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
- **Replay / attach atomicity**: ring append, produced-byte accounting, and
  attachment registration share one `std::sync::Mutex`; the replay snapshot,
  `replay_end`, and live stream can neither drop nor duplicate a chunk.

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
  group/world bits (`mode & 0o077 != 0`) are refused. Ticket and screen-cache
  directories are `0700`; their files are `0600` (re-tightened on load/write).
- **Scoped 0-RTT tickets**: persisted TLS 1.3 tickets are keyed by a SHA-256
  fingerprint of CA certificate, client certificate/key, and server name.
  Switching identity cannot reuse a ticket from a shared ticket directory to
  skip certificate verification; old unscoped ticket files are ignored.
- **Unprivileged**: runs as a `systemd --user` service with hardening
  (`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, etc.).
- **Urgent signals** travel out-of-band on Stream 0 so `Ctrl-C`-equivalent
  cancellation works even when Stream 1 is saturated by output.

## 7. Client Terminal Behavior

- `RawModeGuard` enables raw mode and restores the terminal on `Drop`; a panic
  hook restores the terminal before printing the panic message. For an
  interactive attach, raw mode and the stdin reader start before networking.
- **Single output owner**: `ScreenWriter` is the only writer to stdout during
  an attached session and writes through an unbuffered cloned stdout handle.
  Each operation composes withdraw + authoritative bytes + repaint into a
  single write, so partial echoes never expose an intermediate frame.
  Authoritative PTY bytes pass through unchanged. When a prediction is painted,
  only the temporary cells are added using relative horizontal moves and SGR;
  the glyph, SGR, and cursor are restored from the shadow terminal model before
  any authoritative byte, prediction expiry, resize, detach, or exit. Non-TTY
  sessions bypass all rendering and prediction and receive verbatim bytes.
- **Shadow terminal**: `ShadowTerminal` uses `alacritty_terminal` with a `vte`
  parser purely to mirror the visible screen for safe underlay restoration and
  instant-screen snapshots. It never drives screen diffing of authoritative
  output. Snapshot rendering starts with `SCREEN_RESET` and restores cursor
  visibility, wrap/origin/insert modes, SGR (including underline styles/color
  and truecolor/indexed/named colors), keyboard modes, bracketed paste, focus
  reporting, mouse tracking/encoding, alternate scroll, and line-feed mode.
  Snapshots are disabled in the alternate screen, while scrolled into history,
  when the output stream ends mid-escape/control string/UTF-8 sequence, or
  while a synchronized update (DEC mode 2026) is pending; expired synchronized
  updates are flushed on the next feed.
- **Instant screen cache**: snapshots are written atomically to
  `~/.local/state/fash/screens/` (or `$XDG_STATE_HOME/fash/screens`), throttled
  to every ~2 s while attached and saved on detach/loss. On startup the client
  validates cache file permissions, target fingerprint, attach key, terminal
  size, age, magic/version, then paints the snapshot immediately. When the
  server's `Attached` response arrives, it checks the returned `session_id` and
  stream offset before applying any replay delta. Invalid, stale, mismatched,
  or non-private cache entries are ignored.
- **Prompt editing**: Optional Bash and Zsh startup scripts mark a fresh
  command line with a private OSC sequence. The stream parser tracks split
  markers and ignores cached and replayed signals. The client tracks local
  line and cursor states and confirms them against the shadow screen as the
  shell echoes or redraws. Each key still travels on the raw PTY stream.
  Only a simple single-line ASCII command is eligible. Enter, unsupported
  edits, mismatches and disconnects stop local editing until a new prompt.
- **Prediction safety**: Without integration, `Predictor` only paints after a
  non-space echo has proved the remote echoes ordinary input for the current run, only when the
  QUIC connection's own smoothed RTT is above ~12 ms (so fast typing cadences
  cannot distort the measurement), only on the normal bottom screen with a
  visible cursor, and only for short printable-ASCII chunks. The expiry
  deadline scales with transport RTT plus generous slack (capped to bound
  stale overlays). Enter holds already-painted predictions until their echo
  arrives instead of withdrawing them while submitting, and new input is not
  predicted on a held line. Wide/zero-width/hyperlink underlay cells, alternate
  screen, insert mode, control input, paste chunks (`> 64` bytes), mismatched
  echo (detected as soon as the cursor overtakes a prediction), prompt changes,
  expiry, and external state resets all withdraw the overlay and clear trust.
  Prediction is also blocked whenever the authoritative byte stream is
  mid-escape/control string/UTF-8 or inside a synchronized update, so predicted
  bytes are never injected into an incomplete control sequence. Enter holds only
  previously painted cells, keeping hidden input hidden.
- `SIGWINCH` triggers `crossterm::terminal::size()`, resizes both the shadow
  terminal and remote PTY via `Resize`, and withdraws predictions.
- Detach state machine:
  - `Ctrl+]` then `d` -> send `Detach`, restore terminal, save cache, exit
    locally while the remote session keeps running.
  - `Ctrl+]` then `Ctrl+]` -> forward a literal `0x1d` byte to the PTY.
  - `Ctrl+]` then anything else -> forward `0x1d` and that byte.
  - A lone `Ctrl+]` followed by EOF/timeout flushes `0x1d` / detaches as
    appropriate.
- **Reconnect and replay deduplication**: transient connection drops during an
  attached session trigger silent reconnection with exponential backoff
  (250 ms -> 4 s, jittered), 0-RTT attach to the original `session_id`, and
  queued input/urgent signals captured while disconnected. The client tracks
  its consumed output offset; `plan_replay(consumed, replay_end, len)` yields
  `Empty`, a `Delta` of unseen bytes, or `Full` when the ring wrapped. Full
  replays preserve active terminal modes. Fatal initial attach errors (server
  error, protocol mismatch, QUIC connect error, TLS alert) stop retrying;
  `SessionExited` or user detach ends the loop.
- **Non-TTY EOF semantics**: with piped stdin, EOF flushes any pending detach
  prefix and queues the bytes for the PTY. The client waits for 500 ms of output
  quiet after EOF, sends `Detach`, drains output for 150 ms, and exits. Natural
  remote exit still returns the remote exit code after draining final output.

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
