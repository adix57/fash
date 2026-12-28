# Benchmarks: fash vs OpenSSH

The transport and interactive baselines in sections 1–4 were measured on
**2026-12-28** against commit `d56d7cf`, over a real Tailscale path. Section 5
covers the protocol-v2 client UX changes (cached instant screen, replay
deduplication, and client-side rendering) measured on the final tree.

- Client: workspace container (`100.101.31.30`)
- Server: `oxastra` (`100.119.117.48`)
- `fash`: release build installed at `~/.local/bin/fash`
- `ssh`: OpenSSH with `Compression=no`
- Server `fashd`: idle, unprivileged user service, configured shell `/bin/bash`
- SSH default login shell: `zsh`

The network path was noisy during the run. Ping RTT averaged ~207–215 ms,
with a minimum of 23 ms and a maximum of 386 ms (0% packet loss). Raw path
throughput was also low: a non-PTY 1 MiB SSH download measured ~0.055 MB/s
and upload ~0.15 MB/s.

All benchmark samples completed with zero errors, and no sessions were left
behind on the server.

## 1. Connection + one-shot RPC

Command: `ssh -i ~/.ssh/oxastra -o Compression=no adix57@100.119.117.48 true`
versus `fash ls`. Cold fash runs used a fresh `XDG_STATE_HOME`, so no cached
TLS ticket was available.

30 samples each:

| Test | Median | Mean | p95 | Min | Max |
|---|---:|---:|---:|---:|---:|
| `ssh host true` | 2063.5 ms | 2130.2 ms | 2872.5 ms | 1123.2 ms | 3316.2 ms |
| `fash ls` (warm ticket) | **404.5 ms** | **395.9 ms** | **630.2 ms** | 104.6 ms | 1447.5 ms |
| `fash ls` (cold, no ticket) | 415.5 ms | 663.9 ms | 1636.7 ms | 105.5 ms | 1739.1 ms |

**Result:** fash was ~5.1× faster at median for warm connections and ~5.0×
faster for cold connections. Warm tickets noticeably improved the tail
(p95 630.2 ms vs 1636.7 ms cold).

## 2. Fresh PTY session startup

Measured from spawning the local PTY client until a marker command executed
on the remote shell (`printf` output observed). Fash sessions were created
with `fash new`; SSH used `ssh -tt`.

8 samples each:

| Test | Median | Mean | p95 | Min | Max |
|---|---:|---:|---:|---:|---:|
| `fash new` (bash) | **616.3 ms** | **799.1 ms** | 1819.9 ms | 209.0 ms | 1819.9 ms |
| `ssh -tt` default login shell (zsh) | 4557.5 ms | 4541.5 ms | 5120.0 ms | 3907.2 ms | 5120.0 ms |
| `ssh -tt host /bin/bash` (matched shell) | 2578.7 ms | 2651.1 ms | 3481.6 ms | 2354.3 ms | 3481.6 ms |

**Result:** fash was ~7.4× faster than default SSH, or ~4.2× faster when
SSH was forced to use the same `/bin/bash` shell as fashd.

## 3. Interactive command RTT

Measured on persistent PTY sessions, both running remote `/bin/bash`, from
writing a `printf` command to observing its marker output. Rounds were
alternated between fash and SSH.

40 rounds each:

| Tool | Median | Mean | p95 | Min | Max |
|---|---:|---:|---:|---:|---:|
| `fash` | **40.0 ms** | **76.7 ms** | 205.2 ms | 19.9 ms | 255.0 ms |
| `ssh` | 60.2 ms | 105.9 ms | 205.4 ms | 21.7 ms | 388.0 ms |

**Result:** fash had a ~33% lower median RTT (40.0 ms vs 60.2 ms). The p95
was effectively identical because both are dominated by Tailscale jitter.

## 4. Bulk output: `seq 1 500000`

Measured over persistent PTYs with `stty -echo -onlcr`. Each run produced
~3.39 MB:

| Tool | Run times (s) | Mean time | Mean throughput | Median throughput |
|---|---|---:|---:|---:|
| `fash` | 44.36, 45.47, 40.60, 53.96 | **46.10 s** | **0.074 MB/s** | **0.0755 MB/s** |
| `ssh` | 65.33, 52.22, 47.78, 51.82 | 54.29 s | 0.063 MB/s | 0.0652 MB/s |

**Result:** fash averaged ~17% higher throughput.

This test is heavily network-bound rather than protocol-limited: the raw
non-PTY SSH download over the same path measured only ~0.055 MB/s. The
absolute numbers reflect the Tailscale path; the relative comparison is
what matters here.

## 5. Protocol-v2 client UX

### Loopback (local `scripts/bench.sh`)

Measured with the release binaries after the v2/UX changes:

| Benchmark | Result |
|---|---:|
| Cold `fash ls` (no cached ticket) | 6.04 ms |
| Warm `fash ls` (20 runs) | 6.57 ms avg (min 5.05, max 7.51) |
| Attach + exit (5 runs) | 49.35 ms avg (min 9.16, max 166.60) |
| `seq 1 100000` output | 0.058 s (~1.73M lines/s, ~9.72 MiB/s) |

### Real Tailscale path: cached instant attach

Measured against the upgraded protocol-v2 `fashd` on `oxastra` from ten fresh
client processes. Each run spawned `fash attach <name>` in a new PTY and timed
the first appearance of a marker that exists only in the validated cached
screen snapshot, before the QUIC handshake completed:

| Metric (10 samples) | Median | Range |
|---|---:|---:|
| Time to paint cached screen | **1.78 ms** | 1.36–2.30 ms |

The background handshake using the persisted scoped TLS ticket still connected
with 0-RTT accepted on the same path. For comparison, the warm `fash ls`
median on a ten-sample noisier run was 410.8 ms, matching the 30-sample
pre-v2 baseline (404.5 ms); absolute network timings remain dominated by
Tailscale jitter.

End-to-end validation on the same remote host also covered detach/reattach,
private screen-cache files (`0700` dir / `0600` files), replay offset
deduplication, queued input across a simulated link outage, 0-RTT reconnect,
piped exit-code propagation and EOF idle detach, and fast-fail rejection for
wrong CA, wrong client certificate, and wrong server name while sharing the
ticket directory.

## 6. Interactive input at a live prompt

Measured with the release build using `python3 scripts/bench-input.py --rounds 6`.
The benchmark used real PTYs, identical prompts and opt-in shell integration.
It sent an empty line after attachment to get a live prompt, then waited for
each edit to settle before sending the next key. SSH used a remote PTY allocated
by util-linux `script`. Loopback proxies delayed QUIC and TCP traffic by
40–60% of the requested RTT in each direction. Local shells ran without delay.

Each value is the 95th percentile in milliseconds from writing the key to
receiving the first terminal output bytes. The test measured six samples per
edit and twelve for typing. These small samples describe this run. They
measure terminal response before display rendering or remote confirmation.

| Shell | RTT (ms) | Client | First key | Typing | Left | Insert | Backspace | Right |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| Bash | 40 | fash | 1.16 | 1.78 | 0.56 | 0.40 | 0.40 | 0.44 |
| Bash | 100 | fash | 0.64 | 0.52 | 0.50 | 0.52 | 0.61 | 0.66 |
| Bash | 200 | fash | 0.41 | 0.42 | 0.40 | 0.60 | 0.58 | 0.42 |
| Zsh | 40 | fash | 0.42 | 0.58 | 0.32 | 0.44 | 0.38 | 0.32 |
| Zsh | 100 | fash | 0.41 | 0.65 | 0.72 | 0.53 | 0.35 | 0.56 |
| Zsh | 200 | fash | 0.63 | 0.45 | 0.60 | 0.82 | 0.55 | 0.40 |
| Bash | 200 | SSH | 216.45 | 229.81 | 219.68 | 219.70 | 230.68 | 229.17 |
| Zsh | 200 | SSH | 232.24 | 216.62 | 218.22 | 223.61 | 216.97 | 226.28 |
| Bash | — | Local | 0.27 | 0.27 | 0.27 | 0.25 | 0.14 | 0.26 |
| Zsh | — | Local | 0.45 | 0.33 | 0.30 | 0.40 | 0.42 | 0.48 |

## Summary

| Benchmark | Result |
|---|---|
| Connection / one-shot RPC | fash ~5× faster at median |
| Fresh interactive session | fash ~4.2–7.4× faster depending on SSH shell |
| Interactive RTT | fash 33% lower median (40.0 ms vs 60.2 ms) |
| Bulk output (`seq 1 500000`) | fash ~17% higher mean throughput, both path-limited |
| Cached-screen attach (v2, real path) | 1.78 ms median to first painted screen |
| Loopback throughput (v2) | ~1.73M lines/s (`seq 1 100000`, 0.058 s) |
| Live prompt input (simulated RTT) | fash p95 below 2 ms for all tested edits in both shells |
