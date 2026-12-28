#!/usr/bin/env python3
"""Measure key-to-PTY latency on a private loopback test setup.

Run after cargo build --release --workspace --bins. Requires Linux, Bash, Zsh,
OpenSSL, OpenSSH client and server, util-linux script, and Python 3.11+.
Uses temporary keys and rc files. The SSH server binds only to loopback for the duration of the run.
"""
import argparse
import asyncio
import os
import pty
import random
import select
import shlex
import shutil
import socket
import statistics
import subprocess
import tempfile
import termios
import threading
import time
import tty
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MARKER = b"\x1b]777;fash;local\x07"


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextmanager
def process(argv, env):
    proc = subprocess.Popen(argv, env=env, stdout=subprocess.DEVNULL)
    try:
        time.sleep(0.1)
        if proc.poll() is not None:
            raise RuntimeError(f"{argv[0]} exited during startup")
        yield
    finally:
        proc.terminate()
        proc.wait(timeout=5)


class Proxy:
    """Apply a one-way delay with jitter, preserving packet order per direction."""

    def __init__(self, loop, rtt):
        self.loop = loop
        self.rtt = rtt
        self.last = {}
        self.random = random.Random(42)

    def send(self, direction, send, data):
        delay = self.rtt * self.random.uniform(0.4, 0.6) / 1000
        at = max(self.loop.time() + delay, self.last.get(direction, 0) + 0.000001)
        self.last[direction] = at
        self.loop.call_at(at, send, data)

    async def start(self, udp, tcp):
        proxy = self

        class Relay(asyncio.DatagramProtocol):
            client = None

            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                if addr[1] == udp:
                    target = self.client
                else:
                    self.client = addr
                    target = ("127.0.0.1", udp)
                proxy.send(addr, lambda packet: self.transport.sendto(packet, target), data)

        self.udp, _ = await self.loop.create_datagram_endpoint(
            Relay, local_addr=("127.0.0.1", 0)
        )
        self.tcp = await asyncio.start_server(
            lambda r, w: self.stream(r, w, tcp), "127.0.0.1", 0
        )
        return self.udp.get_extra_info("sockname")[1], self.tcp.sockets[0].getsockname()[1]

    async def stream(self, reader, writer, port):
        remote, server = await asyncio.open_connection("127.0.0.1", port)

        async def copy(src, dst):
            def forward(data):
                if dst.is_closing():
                    return
                if data:
                    dst.write(data)
                else:
                    dst.write_eof()

            while data := await src.read(65536):
                self.send(dst, forward, data)
            self.send(dst, forward, b"")

        try:
            await asyncio.gather(copy(reader, server), copy(remote, writer))
        except ConnectionResetError:
            pass
        finally:
            writer.close()
            server.close()


@contextmanager
def terminal(argv, env):
    pid, fd = pty.fork()
    if not pid:
        termios.tcsetwinsize(0, (24, 80))
        if argv[0] == "ssh":
            tty.setraw(0)
        os.execvpe(argv[0], argv, env)
    try:
        yield fd
    finally:
        os.close(fd)
        os.waitpid(pid, 0)


def receive(fd, marker=None):
    data = b""
    deadline = time.monotonic() + 10
    while marker is None or marker not in data:
        if not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
            raise TimeoutError(f"Waiting for {marker!r}, got {data[-200:]!r}")
        data += os.read(fd, 65536)
        if marker is None:
            break
    return data


def measure(argv, env, rtt, rounds, local):
    samples = {name: [] for name in ("first", "type", "left", "insert", "backspace", "right")}
    with terminal(argv, env) as fd:
        receive(fd, MARKER)
        # The initial prompt can come from the daemon's replay buffer.
        time.sleep(rtt * 1.3 / 1000 + 0.05)
        while select.select([fd], [], [], 0)[0]:
            os.read(fd, 65536)
        os.write(fd, b"\r")
        receive(fd, MARKER)
        settle = 0.02 if local else rtt * 1.3 / 1000 + 0.02
        for _ in range(rounds):
            for name, key in (
                ("first", b":"), ("type", b" "), ("type", b"b"),
                ("left", b"\x1b[D"), ("insert", b"x"), ("backspace", b"\x7f"),
                ("right", b"\x1b[C"),
            ):
                # Wait for confirmation between keys so each observation starts
                # with a clean terminal, including edits to confirmed text.
                time.sleep(settle)
                while select.select([fd], [], [], 0)[0]:
                    os.read(fd, 65536)
                start = time.perf_counter_ns()
                os.write(fd, key)
                try:
                    receive(fd)
                except TimeoutError as exc:
                    raise TimeoutError(f"no terminal response to {name}") from exc
                samples[name].append((time.perf_counter_ns() - start) / 1e6)
            time.sleep(settle)
            os.write(fd, b"\r")
            receive(fd, MARKER)
        os.write(fd, b"exit\r")
    return [
        statistics.quantiles(values, n=100, method="inclusive")[94]
        for values in samples.values()
    ]


def run(args, tmp):
    env = dict(os.environ, HOME=str(tmp), ZDOTDIR=str(tmp), TERM="xterm-256color",
               XDG_STATE_HOME=str(tmp / "state"), RUST_LOG="warn")
    os.umask(0o077)
    subprocess.run([ROOT / "scripts/gen-certs.sh", tmp], check=True, capture_output=True)
    for key in ("host", "client"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-f", tmp / key, "-N", ""], check=True)
    udp, tcp = port(), port()
    (tmp / "sshd.conf").write_text(f"""ListenAddress 127.0.0.1
Port {tcp}
HostKey {tmp}/host
PidFile {tmp}/pid
AuthorizedKeysFile {tmp}/client.pub
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
""")
    loop = asyncio.new_event_loop()
    worker = threading.Thread(target=loop.run_forever, daemon=True)
    worker.start()
    proxy = Proxy(loop, 40)
    udp_port, ssh_port = asyncio.run_coroutine_threadsafe(proxy.start(udp, tcp), loop).result()
    host_key = (tmp / "host.pub").read_text()
    (tmp / "known_hosts").write_text(f"[127.0.0.1]:{ssh_port} {host_key}")
    (tmp / "config.toml").write_text(f"""[defaults]
ca_cert = "ca.crt"
client_cert = "client.crt"
client_key = "client.key"
[hosts.test]
address = "127.0.0.1"
port = {udp_port}
""")
    binaries = ROOT / "target" / args.profile
    print("p95 ms        first     type     left   insert     back    right", flush=True)
    try:
        with process([shutil.which("sshd"), "-D", "-e", "-f", tmp / "sshd.conf"], env):
            for shell in ("bash", "zsh"):
                rc = tmp / f".{shell}rc"
                rc.write_text(f"PS1='$ '\nsource {shlex.quote(str(ROOT / 'scripts' / ('fash.' + shell)))}\n")
                (tmp / "fashd.toml").write_text(f"""[network]
bind_ip = "127.0.0.1"
port = {udp}
[tls]
ca_cert = "ca.crt"
server_cert = "server.crt"
server_key = "server.key"
[pty]
shell = "{shutil.which(shell)}"
prewarm_count = 1
""")
                with process([binaries / "fashd", "--config", tmp / "fashd.toml"], env):
                    local = [shell, "-i"]
                    # An unprivileged sshd cannot write system login records.
                    # Allocate the remote PTY with script instead.
                    remote = (
                        f"TERM=xterm-256color HOME={tmp} ZDOTDIR={tmp} "
                        f"script -qec 'stty rows 24 cols 80; exec {shell} -i' /dev/null"
                    )
                    ssh = ["ssh", "-F", "/dev/null", "-T", "-o", "IdentitiesOnly=yes",
                           "-o", f"UserKnownHostsFile={tmp}/known_hosts", "-o", "StrictHostKeyChecking=yes",
                           "-i", str(tmp / "client"), "-p", str(ssh_port), "127.0.0.1", remote]
                    fash = [str(binaries / "fash"), "--config", str(tmp / "config.toml"), "new", "bench"]
                    if args.no_local_edit:
                        fash.append("--no-local-edit")
                    for rtt in args.rtt:
                        proxy.rtt = rtt
                        for name, cmd in (("local", local), ("ssh", ssh), ("fash", fash)):
                            values = measure(cmd, env, rtt, args.rounds, name == "local")
                            print(f"{shell:4} {rtt:3} {name:5}" + "".join(f"{v:9.2f}" for v in values), flush=True)
    finally:
        async def stop():
            proxy.udp.close()
            proxy.tcp.close()
            tasks = asyncio.all_tasks() - {asyncio.current_task()}
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

        asyncio.run_coroutine_threadsafe(stop(), loop).result()
        loop.call_soon_threadsafe(loop.stop)
        worker.join()
        loop.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=["debug", "release"], default="release")
    parser.add_argument("--no-local-edit", action="store_true", help="benchmark without the default local editor")
    parser.add_argument("--rounds", type=int, default=20)
    parser.add_argument("--rtt", type=int, nargs="+", default=[40, 100, 200])
    args = parser.parse_args()
    if args.rounds < 2:
        parser.error("Use at least two rounds")
    with tempfile.TemporaryDirectory(prefix="fash-input-") as tmp:
        run(args, Path(tmp))
