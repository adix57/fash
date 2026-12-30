# fash User Guide

`fash` is a persistent remote shell for machines on a private network (WireGuard,
Tailscale, LAN, or loopback). It keeps PTYs alive inside a per-user daemon
(`fashd`) and connects to them from a thin native client (`fash`) over **QUIC
with mutual TLS 1.3**.

- **No cold shell, no handshake wait:** the daemon keeps a pool of pre-warmed
  shells, and the client reconnects with 0-RTT TLS early data using tickets
  persisted on disk.
- **Instant-feeling attach:** a validated cached screen is painted before the
  network handshake finishes, typed input is captured and queued immediately,
  and once attached only the unseen output tail is applied.
- **Safe client-side echo:** on high-latency links the client can paint
  conservative local predictions for ordinary printable input after learning
  that the shell echoes it. Predictions are withdrawn on mismatch or timeout
  and are disabled for alt-screen, insert mode, control keys, pasted chunks,
  and password prompts.
- **Sessions survive disconnects:** detach and reattach to the same PTY; recent
  output is replayed from a ring buffer with offset-based deduplication.
- **Out-of-band control:** raw PTY bytes travel on one QUIC stream while control
  frames (`Resize`, `UrgentSignal`, `Detach`, `KillSession`, …) travel on a
  separate stream so `Ctrl-C` works even during an output flood.
- **mTLS everywhere:** the server requires a client certificate
  (`WebPkiClientVerifier`) and the client pins a private CA; TLS 1.3 only.
- **Boring, auditable security:** fail-closed permissions on configs and keys,
  explicit bind addresses (wildcards refused unless explicitly allowed), and an
  unprivileged `systemd --user` service.

See [architecture](architecture.md) for the full design contract, wire
protocol, state machine, and security model.

## Workspace Layout

```
crates/fash-proto   Shared protocol types, framing, TLS builders, permission checks
crates/fashd        Persistent QUIC/mTLS daemon (PTY engine, warm pool, registry)
crates/fash         Native client (raw terminal, cached screen, gated echo prediction, 0-RTT)
scripts/gen-certs.sh   Generate a private mTLS CA + server/client certificates
scripts/bench.sh       Self-contained loopback benchmark
deploy/fashd.service   Hardened systemd --user unit
vendor/rustls       Minimal patch exposing TLS 1.3 ticket serialization for 0-RTT
```

## Requirements

- Linux (tested on x86_64; the daemon uses Unix PTYs and `libc` interface lookup)
- Rust 1.85+ and Cargo (workspace pins `rust-version = "1.85"`)
- OpenSSL CLI (1.1.1+, 3.x, or 4.x) for `scripts/gen-certs.sh` / tests
- `bash` for the helper scripts
- `systemd` user manager for `deploy/fashd.service` (optional)

The vendored `rustls` patch in `vendor/rustls` is wired in via
`[patch.crates-io]` in the root `Cargo.toml`; no extra setup is required.
The first build may need network access to fetch crates.

## Build

```bash
cargo build --release
# binaries: target/release/fashd, target/release/fash
```

Install `fash` and `fashd` for your user into `~/.local/bin`, with private
starter configs under `~/.config/fash` if they do not exist:

```bash
make install
```

Run `make install` as root to install the binaries and system service
system-wide under `/usr/local/bin` with `/etc/fash/config.toml`.

## Quick Start (single machine / loopback)

1. **Generate a private CA and certificates** (defaults to `~/.config/fash`,
   keys `0600`, directory `0700`):

   ```bash
   scripts/gen-certs.sh
   # or: scripts/gen-certs.sh ~/.config/fash 'IP:127.0.0.1,DNS:localhost'
   ```

   This writes `ca.crt`, `ca.key`, `server.crt`, `server.key`, `client.crt`,
   `client.key`. For a real remote host, run the script once and distribute
   only what each side needs:
   - **server:** `ca.crt`, `server.crt`, `server.key`
   - **client:** `ca.crt`, `client.crt`, `client.key`

   The server certificate's SAN must match the client's `server_name` (an IP
   SAN for an address, or a DNS SAN for a hostname). Keep private keys `0600`.

2. **Write the daemon config** `~/.config/fash/fashd.toml` (mode `0600`):

   ```toml
   [network]
   bind_ip = "10.8.0.2"          # or: interface = "wg0"
   port = 7420
   keepalive_interval_secs = 5
   max_idle_timeout_secs = 30

   [tls]
   ca_cert = "ca.crt"            # relative paths resolve next to this file
   server_cert = "server.crt"
   server_key = "server.key"

   [pty]
   shell = "/bin/bash"           # optional; defaults to $SHELL
   prewarm_count = 1
   max_sessions = 32
   replay_buffer_bytes = 65536
   default_term = "xterm-256color"
   ```

   `chmod 600 ~/.config/fash/fashd.toml ~/.config/fash/*.key`

3. **Run the daemon:**

   ```bash
   fashd --config ~/.config/fash/fashd.toml
   # or install the user service, see "Running as a systemd user service"
   ```

4. **Write the client config** `~/.config/fash/config.toml` (mode `0600`):

   ```toml
   [defaults]
   ca_cert = "ca.crt"
   client_cert = "client.crt"
   client_key = "client.key"
   detach_key = "]"              # Ctrl-] ; or "\u001d" for a literal byte

   [hosts.dev]
   address = "10.8.0.2"
   port = 7420
   server_name = "10.8.0.2"      # TLS SNI / certificate identity
   ```

   Validate it with:

   ```bash
   fash config check
   ```

5. **Use it:**

   ```bash
   fash dev               # attach to the most recent session, or create one
   fash ls                # list live sessions
   fash new work          # create a named session
   fash attach work       # attach by name or id
   fash kill work         # terminate a session (SIGHUP, then SIGKILL)
   fash -H dev ls         # pick a host profile with a subcommand
   fash 10.8.0.2:7420     # ad-hoc host[:port] using [defaults] certificates
   ```

   If exactly one host profile exists (or one is named `default`), the host
   argument can be omitted for `fash`, `fash new`, `fash ls`, etc.

### Detaching and reconnecting

Inside an attached session:

- **`Ctrl-]` then `d`** — detach locally; the remote PTY and shell keep running.
- **`Ctrl-]` then `Ctrl-]`** — send a literal `0x1d` byte to the remote shell.
- **`Ctrl-]` then anything else** — send `0x1d` followed by that byte.
- **`Ctrl-C` / `Ctrl-\` / `Ctrl-Z`** are delivered as out-of-band `UrgentSignal`
  control frames, so they interrupt the remote foreground job even while the
  data stream is saturated with output.

If the connection drops unexpectedly while attached, the client reconnects
silently to the same session ID with exponential backoff (250 ms → 4 s,
jittered), using 0-RTT when a cached TLS ticket is available. Keystrokes typed
while disconnected are queued in order (and Ctrl-C / Ctrl-\ / Ctrl-Z remain
out-of-band `UrgentSignal` frames). `Attached` reports `replay_end`, the total
PTY output offset covered by `replay_bytes`. The client tracks the bytes it has
already consumed and applies only the unseen tail; if the replay ring wrapped
past that offset it performs a full replay while preserving active terminal
modes.

The client keeps a private instant-screen cache under
`$XDG_STATE_HOME/fash/screens` (default `~/.local/state/fash/screens`),
directory `0700`, files `0600`. Snapshots are saved while attached (throttled
to every ~2 s) and on detach/loss, then validated by target fingerprint, attach
key, screen size, age, magic/version, and the `session_id` returned by the
server. A matching snapshot is displayed before the handshake finishes, and
once attached only the missing replay delta is applied. Snapshots are never
taken on the alternate screen, while scrolled into history, mid-escape
sequence, or during a synchronized update. Non-TTY output never uses snapshots
or prediction and is passed through verbatim.

### Local command editor

Local editing is enabled by default for interactive shell sessions. After
installing the current Bash or Zsh script below, the client edits printable
ASCII locally at live prompts and sends the line on Enter. It opens the next
draft on the following row immediately.
Text entered before output starts is carried into the next prompt. Once
remote output starts, input goes directly to the PTY so password prompts and
interactive programs continue to receive keystrokes normally. Backspace,
arrows, Alt-B, Alt-F, Ctrl-A, Ctrl-E, Ctrl-U, Ctrl-W and Ctrl-K work locally.
Long commands can wrap. Ctrl-C clears the draft. Shell completion and history
still require a round trip. Use `--no-local-edit` to disable local editing.
With the current Zsh hook, Fash previews supported word deletions immediately
using Zsh's word characters and then reconciles with Zsh's reply. Zsh still
performs the deletion, so its kill ring can supply the deleted text on yank.
This applies only to shortcuts bound to the matching built-in Zsh widgets.
The integration reserves the `ESC [ 99 ~` binding to return the line and
cursor after these actions. The callback accepts printable ASCII up to
4096 bytes. Other input can fall back to the shell.

Press Ctrl-] then `e` to open a visible draft before the next prompt.
The draft stays local until a live prompt arrives and you press Enter.
Ordinary input at an unmarked password prompt or running program goes
directly to the PTY. A disconnect preserves an unsent draft in memory.
A new live prompt and another Enter are required to submit it.

### Instant command editing

To enable first-key editing, source the matching script on the **host running
`fashd`**, as the account the daemon logs into. `make install` puts both shell
hooks in `~/.local/share/fash` for a per-user install, or in
`/usr/local/share/fash` for a system-wide install. If you built from source
without installing, you can copy the matching script from `scripts/` instead.

Add the corresponding line at the end of your shell startup file, after your
prompt and plugins. For Zsh this file is `${ZDOTDIR:-$HOME}/.zshrc`.

```bash
# ~/.bashrc, per-user install
source "$HOME/.local/share/fash/fash.bash"

# .zshrc, per-user install
source "$HOME/.local/share/fash/fash.zsh"
```

For a system-wide install, use `/usr/local/share/fash/` in the source line.
Replace the previous source line if it points at an older copy of the script.

Start a new shell with the integration loaded. Existing sessions and prewarmed
shells retain their startup configuration. If the initial prompt came from
replay, press Enter at an empty prompt to get a fresh one. With the default
local editor, printable ASCII and supported edits appear immediately and the
line is sent on Enter. With `--no-local-edit`, the client predicts supported
single-line edits while still sending each key to the remote shell.

The scripts emit short prompt markers. In local editing mode, the shell
returns the editable command and cursor after a completion or history request.
If Zsh leaves a literal tab or other unsupported text in the line, Zsh keeps
editing that line and local editing resumes at the next live prompt. Bash uses
the primary prompt and Zsh uses line-editor hooks. If a prompt theme
replaces Bash's `PS1` after startup, it must preserve the marker. Completion,
history, bracketed paste, Unicode, line wrapping, custom bindings and
full-screen applications rely on the remote shell. Unexpected redraws, resize
and disconnect cancel the overlay.

Without integration, local echo prediction is strictly client-side. It paints a
predicted cell only on the normal screen with a visible cursor, only for short chunks of
printable ASCII, and only after the remote side has echoed a non-space character for the
current input run; it is enabled using the QUIC connection's own RTT once it
exceeds ~12 ms. Using transport RTT instead of timing application echoes keeps
prediction stable at fast typing cadences, and the echo deadline is generous
enough that RTT jitter does not withdraw a still-pending tail. Pressing Enter
keeps already-painted predictions visible until the authoritative echo arrives
instead of shrinking the line and regrowing it, and each screen update
(withdraw, authoritative bytes, repaint) is emitted as one write to an
unbuffered terminal handle so partial echoes never flash an intermediate
screen. Control bytes, escape sequences, paste-sized chunks, alternate screen,
insert mode, mismatched echo, and authoritative state resets withdraw
predictions and clear trust. The first character waits for its echo. Enter
keeps hidden input hidden.
Predicted bytes are only injected at a complete escape-sequence boundary
and no synchronized update is pending. Every painted cell is restored from the
shadow terminal model (glyph, SGR, cursor) before any authoritative output,
expiry, resize, or exit, so the remote stream remains the single source of
truth.

`fash attach <id_or_name>` resolves the target server-side in the same attach
connection (protocol v2 `AttachTarget`), avoiding a separate `ListSessions`
round trip.

TLS 1.3 session tickets are stored under
`$XDG_STATE_HOME/fash/tickets` (default `~/.local/state/fash/tickets`),
directory `0700`, files `0600`. Tickets are keyed by a SHA-256 fingerprint of
the trust configuration (CA certificate, client certificate/key, and server
name), so a ticket obtained under one identity can never be resumed after the
configuration changes. They are consumed on use and replaced by fresh
post-handshake tickets; changing trust material simply starts with a cold
handshake.

When stdin is not a TTY, `fash` flushes any pending detach prefix, sends all
input, and waits for quiet output: after 500 ms with no PTY activity it sends
`Detach`, drains for 150 ms, and exits. If the remote shell exits naturally its
exit code is propagated immediately after draining final output. Fatal initial
attach errors (server error, protocol mismatch, QUIC connect error, or TLS
alert) fail immediately instead of retrying.

### Creating configs that are accepted

Both config parsers use `#[serde(deny_unknown_fields)]`; unknown fields are a
hard error. Config files and private keys must have **no group/other permission
bits** (`mode & 0o077 == 0`, e.g. `0600`); otherwise loading fails closed. The
daemon refuses `0.0.0.0` / `::` bind addresses unless started with
`--allow-insecure-bind`.

## Running as a system-wide multi-user service

`fashd --system` runs one root-owned daemon and creates each shell as its
mapped Unix account. Client certificates are mapped by SHA-256 fingerprint,
and each account gets a separate session manager: users can list, attach to,
and kill only their own sessions. The daemon requires root in this mode and
refuses mappings to the root account. Existing per-user daemon mode remains
available.

Create `/etc/fash/config.toml` as root. The system mode uses this one file;
TLS paths may be absolute or relative to `/etc/fash`.

```toml
[network]
interface = "tailscale0"
port = 7420

[tls]
ca_cert = "ca.crt"
server_cert = "server.crt"
server_key = "server.key"

[pty]
prewarm_count = 1
max_sessions = 32

[[auth.users]]
unix_user = "adix57"
client_cert_sha256 = "replace-with-64-lowercase-hex-digits"
```

Get a client certificate fingerprint on the machine holding that user's client
certificate with `openssl x509 -in client.crt -outform DER | sha256sum`. Add one
`[[auth.users]]` entry per Unix account and use a distinct client certificate
for each account. The client continues using its ordinary per-user
`~/.config/fash/config.toml` with that certificate.

Keep `/etc/fash/config.toml` and `server.key` root-owned with mode `0600`; the
certificates can be root-owned and readable. Install the binaries and system
unit system-wide by running `make install` as root.

The first install creates `/etc/fash/config.toml` with system daemon defaults
and commented options. It also creates `~/.config/fash/config.toml` for the
client and `~/.config/fash/fashd.toml` for per-user daemon mode, with the
invoking user's ownership and private permissions. Existing config files are
left intact. Edit `/etc/fash/config.toml`, install its TLS files, and replace
the example certificate mapping before starting the system service:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now fashd
sudo systemctl status fashd
```

The system unit is installed under `/usr/local/lib/systemd/system/fashd.service`
and starts `fashd --system --config /etc/fash/config.toml`. Stop any per-user
`fashd` already listening on the same address and port before enabling it.

## Running as a systemd user service

```bash
mkdir -p ~/.config/systemd/user
cp deploy/fashd.service ~/.config/systemd/user/fashd.service
# Edit ExecStart if fashd is not at ~/.local/bin/fashd
systemctl --user daemon-reload
systemctl --user enable --now fashd
systemctl --user status fashd
journalctl --user -u fashd -f
```

To keep the service (and its PTYs) running after logout without lingering SSH
sessions, enable lingering once: `loginctl enable-linger "$USER"`.

The unit runs as the unprivileged user with `NoNewPrivileges=true`,
`PrivateTmp=true`, `ProtectSystem=strict`, etc. It deliberately does not set
`ProtectHome`, because shells spawned inside sessions must be able to read and
write the user's home directory. The daemon handles `SIGTERM`/`SIGINT` by
closing the QUIC endpoint and killing/reaping every session.

## Configuration Reference

### Server (`~/.config/fash/fashd.toml` or `/etc/fash/config.toml`, strict)

| Section | Field | Default | Notes |
| --- | --- | --- | --- |
| `[network]` | `bind_ip` | — | Explicit IP to bind; mutually exclusive with `interface` |
| `[network]` | `interface` | — | Use the first address of this interface |
| `[network]` | `port` | `7420` | UDP port |
| `[network]` | `keepalive_interval_secs` | `5` | QUIC keepalive |
| `[network]` | `max_idle_timeout_secs` | `30` | QUIC idle timeout |
| `[tls]` | `ca_cert` | required | CA used to verify client certificates |
| `[tls]` | `server_cert` | required | Server certificate chain (PEM) |
| `[tls]` | `server_key` | required | Server private key (PEM, `0600`) |
| `[pty]` | `shell` | `$SHELL` / `/bin/sh` | Shell executable |
| `[pty]` | `prewarm_count` | `1` | Warm shells kept ready |
| `[pty]` | `max_sessions` | `32` | Hard cap on live sessions (warm + active) |
| `[pty]` | `replay_buffer_bytes` | `65536` | Ring buffer persisted per session for reconnect replay |
| `[pty]` | `default_term` | `xterm-256color` | `TERM` inside sessions (`COLORTERM=truecolor`) |
| `[[auth.users]]` | `unix_user` | — | System mode: local Unix account for this client certificate |
| `[[auth.users]]` | `client_cert_sha256` | — | System mode: SHA-256 fingerprint of the client's leaf certificate |

Relative TLS paths are resolved against the directory containing `fashd.toml`;
`~` expands to `$HOME`.

### Client (`~/.config/fash/config.toml`, strict)

| Section | Field | Default | Notes |
| --- | --- | --- | --- |
| `[defaults]` | `ca_cert`, `client_cert`, `client_key` | — | Used by raw host targets; per-host values override |
| `[defaults]` | `detach_key` | `]` (Ctrl-]) | Single character or literal control byte |
| `[hosts.<name>]` | `address` | required | IP or hostname; may include `:port` |
| `[hosts.<name>]` | `port` | `7420` | UDP port |
| `[hosts.<name>]` | `server_name` | `address` | TLS SNI / certificate SAN match |
| `[hosts.<name>]` | `ca_cert`, `client_cert`, `client_key` | from defaults | Relative to config file |
| `[hosts.<name>]` | `detach_key` | from defaults | Per-host override |

## Testing & Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The test suite includes:

- **Unit tests** in `fash-proto` (frame encode/decode roundtrips, incremental
  stream decoding, strict TOML/schema parsing, permission checks, TLS provider
  install), `fashd` (ring buffer wrap-around, session ID generation, daemon
  config validation/bind rules/permissions), and `fash` (client config parsing,
  scoped ticket store atomic persistence and permissions, detach state machine,
  CLI parsing, shadow terminal snapshots and mode restoration, prediction
  safety/gating, writer overlay/restore and replay plans, private screen-cache
  validation, reconnect/EOF helpers).
- **Loopback integration tests** (`crates/fashd/tests/integration.rs`) using
  real OpenSSL-generated certificates and the real `quinn`/`rustls` stack:
  mTLS attach/echo and RPCs, wrong-CA and untrusted-client rejection, live
  resize verified with `stty size`, detach/reattach preserving environment and
  replaying output, warm-pool replenishment and `KillSession` reaping with no
  zombies, `seq 1 500000` flood interrupted via out-of-band `UrgentSignal`,
  natural-exit final output and `SessionExited` delivery, takeover of an
  existing session, cross-`Transport` 0-RTT ticket persistence/acceptance,
  protocol v2 `AttachTarget` resolution with wrapped replay offsets, replay
  delta deduplication, and ticket scoping that prevents a shared ticket
  directory from bypassing CA or client-identity verification.

## Benchmark

For interactive input latency, build the release binaries and run
`python3 scripts/bench-input.py` on Linux. This requires Python 3.11+, Bash,
Zsh, OpenSSH client and server, util-linux `script`, and OpenSSL. It uses
temporary keys and loopback-only servers to compare local shells, SSH and
`fash` with simulated 40, 100 and 200 ms round trips and jitter. It reports
the 95th percentile from key input to the first terminal output bytes for
each edit at a live prompt. Local editing is enabled by default; use
`--no-local-edit` for the baseline and `--rounds 10` to shorten the run.

```bash
scripts/bench.sh
# tune with env vars:
FASH_BENCH_ITERS=50 FASH_BENCH_LINES=500000 scripts/bench.sh
FASH_BENCH_SKIP_BUILD=1 scripts/bench.sh
```

`bench.sh` builds release binaries, starts a temporary loopback `fashd` with
fresh certificates in a temp directory (isolating TLS tickets via
`XDG_STATE_HOME`), and reports:

- cold `fash ls` latency (no cached ticket),
- average/min/max `fash ls` over N process invocations
  (startup + QUIC connect + RPC),
- average/min/max attach + `exit` latency over M runs (warm-pool attach),
- output throughput for `seq 1 N` over a single attached session PTY.

## Troubleshooting

### Trace input lag

Run the client with a new log path on the **local machine**. With one
configured host, `fash` selects it automatically. For multiple hosts,
use `-H` with a profile from `fash config check`.

```bash
fash --input-log "$HOME/fash-input-$(date +%s).log"
```

If the first connection is still pending, Ctrl-C cancels it. The client
reports a timeout after 10 seconds. Once attached, reproduce the pause by
typing a long command, holding Backspace, then typing
again. Detach with Ctrl-] followed by d to finish the log. The client creates
a private file (mode `0600`) and refuses to overwrite an existing file.
The log contains timings, counts and editor decisions. It excludes typed
characters, command contents, screen output and session identifiers.

- `t_us` is monotonic elapsed time in microseconds. `key_read` marks when
  the client received a key from stdin. Use `id` and `offset` together to
  identify it. Keys in one read share a timestamp. Printable input is
  labeled `text`. Common navigation and control keys have names.
- `key_display` gives stdin-to-terminal-write latency in `elapsed_us` and
  `elapsed_ms`. `local_edit` is a local update; `local_batch` means multiple
  keys shared one update. `predicted` and `predicted_deferred` identify
  speculative updates; `predicted_word_edit` is a Zsh word deletion shown
  while waiting for the shell. `stream_match` is a best-effort match of plain remote
  echo; ambiguous output, including some shell redraws, is left unpaired.
  These events measure completed terminal writes, not hardware keypresses
  or monitor refreshes.
- `key_action` reports the key's effect and `elapsed_us` since the read.
  `local_write` and `delayed_write` identify the completed terminal write.
  `waiting_prompt`, `waiting_echo` and `remote_only` indicate that the key
  has no confirmed local display update. The `frame` number links the event
  to the terminal update. Several keys can share one write.
- `key_echo` records a matching remote editor state or a plain-echo match.
  One redraw can confirm several edits. `key_effect` reports a shell reply
  to an editing shortcut or the next prompt after Enter. A prompt return
  includes time spent running the command.
- `dispatch` separates the client input queue from input processing and
  includes QUIC RTT and cumulative packet loss and congestion counts.
  `frame` separates render preparation, terminal write and flush time.
  A zero-byte input frame means the client made no visible change.
- `mode=waiting_live_prompt` means the local editor has not recognized a live
  prompt marker yet. If it persists after a fresh prompt, check the shell
  startup file on the daemon host. A recognized marker logs `local_prompt`.
- `editing_stopped` gives the reason for falling back to remote echo.
  `rendered` measures time from the stdin read through the terminal write.
  `editor_transition` and `editor_reply` show when input is waiting for the
  next prompt or for the shell to handle a shortcut.
- `network_write` shows how long input waited for the QUIC sender and how
  long QUIC took to accept the bytes locally. Join `network_read` and
  `output_rendered` by `connection` and `chunk` to see how long received
  output waited for rendering and which terminal frame displayed it.
  These records bracket network transit and server processing together;
  they don't measure those two stages independently.
- `cache_save`, `resize` and `disconnect` help correlate pauses with other
  client work. The final `dropped` count shows whether the background log
  queue overflowed.

- **`insecure permissions 0644 on ...`** — `chmod 600` the config file and every
  private key (`chmod 700` the containing directory).
- **`refusing to bind wildcard address`** — set an explicit `bind_ip` or
  `interface` in `[network]`. Only use `--allow-insecure-bind` for deliberate
  testing, never on an untrusted network.
- **TLS handshake failures** — check that `server.crt` has a SAN matching the
  client's `server_name` (`IP:...` for IP addresses, `DNS:...` for hostnames),
  that the client trusts the server's CA (`ca.crt`), and that the server's
  `[tls].ca_cert` is the CA that signed `client.crt`.
- **Handshake times out even though the server is running** — verify the
  server firewall allows UDP 7420 on the VPN interface and that `fashd`
  listens on the expected IP. QUIC needs a path MTU of at least 1228 bytes for
  its padded Initial packet; `fash` allows IP fragmentation on its client
  socket so paths with a smaller MTU (some Tailscale/VPN/container setups)
  still work, at the cost of fragmented packets.
- **`unknown field ...` when starting** — both configs reject unknown keys;
  remove typos or unsupported options.
- **0-RTT not attempted** — the ticket directory may be missing/empty, the
  trust configuration (CA/client cert/key or server name) may have changed
  since the ticket was stored, or the previous connection may not have lived
  long enough to receive a `NewSessionTicket`. Normal 1-RTT reconnects still
  work; a fresh ticket is issued on the next successful handshake.
