//! Tokio-backed QUIC UDP socket that permits IP fragmentation.
//!
//! `quinn-udp` requests `IP_PMTUDISC_PROBE` / `IPV6_DONTFRAG`, which sets the
//! Don't Fragment bit. QUIC's smallest allowed Initial datagram is a 1200-byte
//! UDP payload (1228 bytes on IPv4), so a path with an MTU below that (some
//! Tailscale, VPN, or container network setups) would otherwise drop the
//! handshake forever. Allowing the kernel to fragment oversized datagrams
//! keeps the client usable on those paths; QUIC still handles loss and
//! retransmission normally.

use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncTimer, AsyncUdpSocket, Runtime, TokioRuntime, UdpPoller};

/// A [`Runtime`] that wraps Tokio sockets and allows IP fragmentation.
#[derive(Debug)]
pub struct FragmentingRuntime;

impl Runtime for FragmentingRuntime {
    fn new_timer(&self, i: std::time::Instant) -> Pin<Box<dyn AsyncTimer>> {
        TokioRuntime.new_timer(i)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        TokioRuntime.spawn(future);
    }

    fn wrap_udp_socket(&self, sock: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        let state = UdpSocketState::new((&sock).into())?;
        allow_fragmentation(&sock)?;
        let io = tokio::net::UdpSocket::from_std(sock)?;
        Ok(Arc::new(FragmentingUdpSocket { io, state }))
    }

    fn now(&self) -> std::time::Instant {
        TokioRuntime.now()
    }
}

#[derive(Debug)]
struct FragmentingUdpSocket {
    io: tokio::net::UdpSocket,
    state: UdpSocketState,
}

impl AsyncUdpSocket for FragmentingUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(SocketPoller { socket: self })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.io.try_io(tokio::io::Interest::WRITABLE, || {
            self.state.send((&self.io).into(), transmit)
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            if let Ok(res) = self.io.try_io(tokio::io::Interest::READABLE, || {
                self.state.recv((&self.io).into(), bufs, meta)
            }) {
                return Poll::Ready(Ok(res));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        true
    }

    fn max_transmit_segments(&self) -> usize {
        self.state.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.state.gro_segments()
    }
}

#[derive(Debug)]
struct SocketPoller {
    socket: Arc<FragmentingUdpSocket>,
}

impl UdpPoller for SocketPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.socket.io.poll_send_ready(cx)
    }
}

#[cfg(target_os = "linux")]
fn allow_fragmentation(sock: &std::net::UdpSocket) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let fd = sock.as_raw_fd();
    if sock.local_addr()?.is_ipv4() {
        set_socket_int(
            fd,
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_DONT,
        )
    } else {
        set_socket_int(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            libc::IPV6_PMTUDISC_DONT,
        )?;
        set_socket_int(fd, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 0)
    }
}

#[cfg(not(target_os = "linux"))]
fn allow_fragmentation(_sock: &std::net::UdpSocket) -> io::Result<()> {
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_socket_int(
    fd: std::os::fd::RawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    let len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `fd` is a live socket descriptor and `value`/`len` are valid for
    // the duration of the call.
    let rc = unsafe { libc::setsockopt(fd, level, name, std::ptr::addr_of!(value).cast(), len) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn wraps_loopback_socket_and_reports_fragmentation() {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        let wrapped = FragmentingRuntime.wrap_udp_socket(sock).unwrap();
        assert!(wrapped.may_fragment());
        assert_eq!(wrapped.local_addr().unwrap(), addr);
    }
}
