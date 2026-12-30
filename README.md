# fash — Fast Shell

`fash` is a persistent remote shell for private networks. Its native client
connects to `fashd` over QUIC with mutual TLS, with the goal of making remote
interactive shells feel responsive while preserving sessions across disconnects.

## Features

- Persistent PTY sessions with detach, reattach, replay, and reconnect.
- Warm shell pool and TLS 1.3 0-RTT resumption.
- Local prompt editing and conservative client-side input prediction.
- Per-user daemon mode and system-wide multi-user service mode.
- Mutual TLS, strict config permissions, and scoped client session tickets.

## Build

Requires Linux, Rust 1.85+, Cargo, and OpenSSL for certificate generation and
tests.

```bash
cargo build --release
```

Install for your user into `~/.local/bin`, with private starter configs under
`~/.config/fash` if they do not exist:

```bash
make install
```

Run `sudo make install` to install system-wide under `/usr/local/bin` with the
system service and system configs. See the [user guide](docs/user-guide.md) for
setup and configuration.

## Documentation

- [User guide](docs/user-guide.md): quick start, shell integration, config, and service setup
- [Architecture](docs/architecture.md): workspace design, protocol, and security model
- [Benchmarks](docs/benchmarks.md): measured performance results

## Workspace

- `crates/fash-proto`: shared protocol, TLS, framing, and permission checks
- `crates/fashd`: persistent daemon and PTY session management
- `crates/fash`: native client and interactive terminal handling
- `scripts/`: certificate and benchmark helpers
- `deploy/`: systemd units and config templates
