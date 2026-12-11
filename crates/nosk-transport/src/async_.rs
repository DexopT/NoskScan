//! Operating-system socket transport for connect and UDP scans.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nosk_common::{Error, PortState, Protocol, Result, ScanTechnique};
use tokio::net::{TcpStream, UdpSocket};

use crate::traits::{OutboundPacket, Transport, TransportCaps};

/// The observable outcome of a connection-oriented or datagram probe.
#[derive(Clone, Debug)]
pub struct ProbeOutcome {
    /// Final port state.
    pub state: PortState,
    /// Round-trip time, or the time to the local error.
    pub rtt: Duration,
    /// Stable detail string for provenance and evidence.
    pub detail: String,
    /// Bytes returned by the peer, if any.
    pub banner: Vec<u8>,
}

impl ProbeOutcome {
    fn new(state: PortState, rtt: Duration, detail: impl Into<String>) -> Self {
        Self {
            state,
            rtt,
            detail: detail.into(),
            banner: Vec::new(),
        }
    }
}

/// Perform a full TCP connect probe with a timeout.
///
/// A successful connect is immediately reset with `SO_LINGER=0`, so the peer
/// sees an aborted handshake rather than a graceful close.
pub async fn tcp_probe(addr: SocketAddr, timeout: Duration) -> ProbeOutcome {
    let started = Instant::now();
    match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => {
            #[allow(deprecated)]
            let _ = stream.set_linger(Some(Duration::ZERO));
            drop(stream);
            ProbeOutcome::new(PortState::Open, started.elapsed(), "tcp_connect.accepted")
        }
        Ok(Err(err)) => {
            let state = classify_tcp_error(&err);
            ProbeOutcome::new(
                state,
                started.elapsed(),
                format!("tcp_connect.{}", error_tag(&err)),
            )
        }
        Err(_) => ProbeOutcome::new(
            PortState::Filtered,
            started.elapsed(),
            "tcp_connect.timeout",
        ),
    }
}

/// Read a banner from an already-established TCP connection.
pub async fn read_banner(stream: &mut TcpStream, max: usize, timeout: Duration) -> Vec<u8> {
    let mut buffer = vec![0u8; max];
    match tokio::time::timeout(timeout, tokio::io::AsyncReadExt::read(stream, &mut buffer)).await {
        Ok(Ok(n)) if n > 0 => {
            buffer.truncate(n);
            buffer
        }
        _ => Vec::new(),
    }
}

/// Perform a UDP probe and correlate an ICMP error delivered by the kernel.
pub async fn udp_probe(addr: SocketAddr, payload: &[u8], timeout: Duration) -> ProbeOutcome {
    let started = Instant::now();
    let bind: SocketAddr = if addr.is_ipv4() {
        SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let socket = match UdpSocket::bind(bind).await {
        Ok(socket) => socket,
        Err(err) => {
            return ProbeOutcome::new(
                PortState::Filtered,
                started.elapsed(),
                format!("udp_bind.{}", error_tag(&err)),
            )
        }
    };
    if let Err(err) = socket.connect(addr).await {
        return ProbeOutcome::new(
            PortState::Filtered,
            started.elapsed(),
            format!("udp_connect.{}", error_tag(&err)),
        );
    }
    if let Err(err) = socket.send(payload).await {
        return ProbeOutcome::new(
            PortState::Filtered,
            started.elapsed(),
            format!("udp_send.{}", error_tag(&err)),
        );
    }
    let mut buffer = vec![0u8; 4096];
    match tokio::time::timeout(timeout, socket.recv(&mut buffer)).await {
        Ok(Ok(n)) => {
            buffer.truncate(n);
            let mut outcome = ProbeOutcome::new(
                PortState::Open,
                started.elapsed(),
                "udp_application_response",
            );
            outcome.banner = buffer;
            outcome
        }
        Ok(Err(err)) if err.kind() == io::ErrorKind::ConnectionRefused => ProbeOutcome::new(
            PortState::Closed,
            started.elapsed(),
            "udp_icmp_port_unreachable",
        ),
        Ok(Err(err)) => ProbeOutcome::new(
            PortState::Filtered,
            started.elapsed(),
            format!("udp_recv.{}", error_tag(&err)),
        ),
        Err(_) => ProbeOutcome::new(PortState::Filtered, started.elapsed(), "udp_no_response"),
    }
}

fn classify_tcp_error(err: &io::Error) -> PortState {
    // Winsock error codes are not always mapped to a concrete `ErrorKind` by
    // the standard library, so classify them explicitly on Windows.
    #[cfg(windows)]
    {
        match err.raw_os_error() {
            Some(10061) => return PortState::Closed, // WSAECONNREFUSED
            Some(10060) | Some(10051) | Some(10065) => return PortState::Filtered, // timeout/unreachable
            Some(10054) => return PortState::Closed,                               // WSAECONNRESET
            _ => {}
        }
    }
    match err.kind() {
        io::ErrorKind::ConnectionRefused => PortState::Closed,
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::AddrNotAvailable => {
            PortState::Filtered
        }
        _ => PortState::Filtered,
    }
}

fn error_tag(err: &io::Error) -> &'static str {
    match err.kind() {
        io::ErrorKind::ConnectionRefused => "refused",
        io::ErrorKind::TimedOut => "timeout",
        io::ErrorKind::PermissionDenied => "permission_denied",
        io::ErrorKind::AddrNotAvailable => "address_unavailable",
        _ => "io_error",
    }
}

/// A transport-shaped wrapper around the operating-system socket probes.
///
/// The engine normally calls [`tcp_probe`] and [`udp_probe`] directly from its
/// async worker tasks. This wrapper exists so backend selection can treat the
/// async path like any other [`Transport`] and report its capabilities.
pub struct AsyncTransport {
    runtime: tokio::runtime::Runtime,
    pending: Mutex<VecDeque<Vec<u8>>>,
}

impl AsyncTransport {
    /// Build an async transport with a dedicated current-thread runtime.
    pub fn new() -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(Error::Io)?;
        Ok(Self {
            runtime,
            pending: Mutex::new(VecDeque::new()),
        })
    }
}

impl Transport for AsyncTransport {
    fn caps(&self) -> TransportCaps {
        TransportCaps {
            zero_copy: false,
            raw: false,
            spoofing: false,
            l2: false,
            passive: false,
            max_batch: 1024,
        }
    }

    fn send_batch(&self, pkts: &[OutboundPacket]) -> Result<usize> {
        let mut completed = 0usize;
        for pkt in pkts {
            if pkt.technique != ScanTechnique::Connect || pkt.proto != Protocol::Tcp {
                return Err(Error::TransportUnavailable(
                    "async transport only supports TCP connect probes".into(),
                ));
            }
            let outcome = self
                .runtime
                .block_on(tcp_probe(pkt.dst, Duration::from_millis(750)));
            let line = format!("{}:{}", outcome.detail, outcome.state.as_str());
            if let Ok(mut pending) = self.pending.lock() {
                pending.push_back(line.into_bytes());
                completed += 1;
            }
        }
        Ok(completed)
    }

    fn recv_batch<'a>(&'a self, buf: &'a mut [u8], timeout: Duration) -> Result<Vec<&'a [u8]>> {
        let packet = self
            .pending
            .lock()
            .map_err(|_| Error::Other("async transport queue poisoned".into()))?
            .pop_front();
        if let Some(packet) = packet {
            let len = packet.len().min(buf.len());
            buf[..len].copy_from_slice(&packet[..len]);
            return Ok(vec![&buf[..len]]);
        }
        std::thread::sleep(timeout);
        Ok(Vec::new())
    }

    fn name(&self) -> &'static str {
        "async"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn connect_to_closed_loopback_is_closed() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        let outcome = tcp_probe(addr, Duration::from_millis(500)).await;
        assert!(
            matches!(outcome.state, PortState::Closed | PortState::Filtered),
            "unexpected state: {outcome:?}"
        );
    }

    #[tokio::test]
    async fn connect_to_listening_loopback_is_open() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accept = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let outcome = tcp_probe(addr, Duration::from_secs(1)).await;
        assert_eq!(outcome.state, PortState::Open);
        accept.abort();
    }
}
