#!/usr/bin/env bash
# Loopback benchmark for fash/fashd.
#
# Spins up a temporary fashd on 127.0.0.1 with freshly generated test
# certificates, then measures:
#   - one cold `fash ls` (no cached TLS ticket)
#   - repeated `fash ls` invocations (process startup + QUIC connect + RPC)
#   - repeated attach + `exit` sessions (warm-pool attach latency)
#   - PTY output throughput via `seq 1 N`
#
# Environment:
#   FASH_BENCH_ITERS=20        number of `fash ls` runs
#   FASH_BENCH_ATTACH_ITERS=5  number of attach/exit runs
#   FASH_BENCH_LINES=100000    line count for the output-throughput run
#   FASH_BENCH_SKIP_BUILD=1    reuse existing target/release binaries
#   FASH_BENCH_SHELL=/bin/bash shell executed inside the PTYs
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ITERS="${FASH_BENCH_ITERS:-20}"
ATTACH_ITERS="${FASH_BENCH_ATTACH_ITERS:-5}"
LINES="${FASH_BENCH_LINES:-100000}"
SHELL_BIN="${FASH_BENCH_SHELL:-/bin/bash}"
if [[ ! -x "$SHELL_BIN" ]]; then
  SHELL_BIN="/bin/sh"
fi

if [[ "${FASH_BENCH_SKIP_BUILD:-0}" != "1" ]]; then
  echo "Building release binaries..." >&2
  (cd "$ROOT" && cargo build --release --bins)
fi

FASHD="$ROOT/target/release/fashd"
FASH="$ROOT/target/release/fash"
if [[ ! -x "$FASHD" || ! -x "$FASH" ]]; then
  echo "error: release binaries not found; run without FASH_BENCH_SKIP_BUILD=1" >&2
  exit 1
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/fash-bench.XXXXXX")"
FASHD_PID=""
cleanup() {
  if [[ -n "$FASHD_PID" ]]; then
    kill "$FASHD_PID" 2>/dev/null || true
    wait "$FASHD_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

pick_port() {
  if command -v python3 >/dev/null 2>&1; then
    python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
  else
    echo $((20000 + RANDOM % 20000))
  fi
}

PORT="$(pick_port)"
CERTS="$TMP/certs"
"$ROOT/scripts/gen-certs.sh" "$CERTS" "IP:127.0.0.1,DNS:localhost" >/dev/null 2>&1

cat >"$TMP/fashd.toml" <<EOF
[network]
bind_ip = "127.0.0.1"
port = $PORT
keepalive_interval_secs = 5
max_idle_timeout_secs = 30

[tls]
ca_cert = "$CERTS/ca.crt"
server_cert = "$CERTS/server.crt"
server_key = "$CERTS/server.key"

[pty]
shell = "$SHELL_BIN"
prewarm_count = 4
max_sessions = 16
replay_buffer_bytes = 65536
default_term = "xterm-256color"
EOF
chmod 600 "$TMP/fashd.toml"

cat >"$TMP/config.toml" <<EOF
[defaults]
ca_cert = "$CERTS/ca.crt"
client_cert = "$CERTS/client.crt"
client_key = "$CERTS/client.key"
detach_key = "]"

[hosts.bench]
address = "127.0.0.1"
port = $PORT
server_name = "127.0.0.1"
EOF
chmod 600 "$TMP/config.toml"

# Keep TLS tickets out of the user's real ~/.local/state/fash/tickets.
export XDG_STATE_HOME="$TMP/state"

RUST_LOG=warn "$FASHD" --config "$TMP/fashd.toml" >"$TMP/fashd.log" 2>&1 &
FASHD_PID=$!

ready=0
for _ in $(seq 1 100); do
  if ! kill -0 "$FASHD_PID" 2>/dev/null; then
    echo "error: fashd exited during startup:" >&2
    cat "$TMP/fashd.log" >&2
    exit 1
  fi
  if "$FASH" --config "$TMP/config.toml" ls >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.05
done
if [[ "$ready" != "1" ]]; then
  echo "error: fashd did not become ready:" >&2
  cat "$TMP/fashd.log" >&2
  exit 1
fi

now_ns() {
  date +%s%N
}

# Start from a clean ticket state so the first RPC pays a full handshake.
rm -rf "$TMP/state"

cold_start="$(now_ns)"
"$FASH" --config "$TMP/config.toml" ls >/dev/null
cold_end="$(now_ns)"
cold_ms="$(awk -v d="$((cold_end - cold_start))" 'BEGIN { printf "%.2f", d / 1000000 }')"

total_ns=0
min_ns=""
max_ns=0
for _ in $(seq 1 "$ITERS"); do
  t0="$(now_ns)"
  "$FASH" --config "$TMP/config.toml" ls >/dev/null
  t1="$(now_ns)"
  d=$((t1 - t0))
  total_ns=$((total_ns + d))
  if [[ -z "$min_ns" || "$d" -lt "$min_ns" ]]; then
    min_ns="$d"
  fi
  if [[ "$d" -gt "$max_ns" ]]; then
    max_ns="$d"
  fi
done
read -r ls_avg_ms ls_min_ms ls_max_ms < <(
  awk -v total="$total_ns" -v min="$min_ns" -v max="$max_ns" -v n="$ITERS" \
    'BEGIN { printf "%.2f %.2f %.2f\n", total / n / 1000000, min / 1000000, max / 1000000 }'
)

attach_total_ns=0
attach_min_ns=""
attach_max_ns=0
for _ in $(seq 1 "$ATTACH_ITERS"); do
  t0="$(now_ns)"
  printf 'exit\n' | timeout 15 "$FASH" --config "$TMP/config.toml" bench >/dev/null
  t1="$(now_ns)"
  d=$((t1 - t0))
  attach_total_ns=$((attach_total_ns + d))
  if [[ -z "$attach_min_ns" || "$d" -lt "$attach_min_ns" ]]; then
    attach_min_ns="$d"
  fi
  if [[ "$d" -gt "$attach_max_ns" ]]; then
    attach_max_ns="$d"
  fi
done
read -r attach_avg_ms attach_min_ms attach_max_ms < <(
  awk -v total="$attach_total_ns" -v min="$attach_min_ns" -v max="$attach_max_ns" -v n="$ATTACH_ITERS" \
    'BEGIN { printf "%.2f %.2f %.2f\n", total / n / 1000000, min / 1000000, max / 1000000 }'
)

raw_bytes="$(seq 1 "$LINES" | wc -c)"
flood_start="$(now_ns)"
printf 'seq 1 %s\nexit\n' "$LINES" | timeout 60 "$FASH" --config "$TMP/config.toml" bench >/dev/null
flood_end="$(now_ns)"
flood_ns=$((flood_end - flood_start))
read -r flood_secs flood_lines_per_sec flood_mib_per_sec < <(
  awk -v ns="$flood_ns" -v lines="$LINES" -v bytes="$raw_bytes" \
    'BEGIN {
      secs = ns / 1000000000;
      if (secs <= 0) secs = 0.000001;
      printf "%.3f %.0f %.2f\n", secs, lines / secs, bytes / secs / 1048576
    }'
)

echo "fash benchmark (loopback 127.0.0.1:${PORT}, shell=${SHELL_BIN})"
echo "  cold fash ls (no cached ticket): ${cold_ms} ms"
echo "  fash ls x ${ITERS}: avg ${ls_avg_ms} ms (min ${ls_min_ms}, max ${ls_max_ms})"
echo "  attach + exit x ${ATTACH_ITERS}: avg ${attach_avg_ms} ms (min ${attach_min_ms}, max ${attach_max_ms})"
echo "  seq 1 ${LINES} output: ${flood_secs} s (${flood_lines_per_sec} lines/s, ~${flood_mib_per_sec} MiB/s)"
