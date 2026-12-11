//! Raw IPv4 packet transport.
//!
//! The backend builds complete IPv4, TCP, UDP, and ICMP headers in user space
//! and writes them through a raw `IPPROTO_RAW` socket. It does not require a
//! layer-2 interface and therefore reports `l2 = false`; ARP discovery is not
//! available through this backend.
//!
//! SCTP and raw IP-protocol probes carry their transport bytes verbatim in
//! [`OutboundPacket::payload`]; the backend only writes the IPv4 header around
//! them. Receiving needs one `SOCK_RAW` socket per IP protocol of interest, so
//! [`RawTransport::open_for`] lets the engine request SCTP (132) and the
//! IP-protocol set in addition to the always-open ICMP/TCP/UDP receivers.

use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use nosk_common::{Error, Interface, Protocol, Result, ScanTechnique};

use crate::interfaces::is_privileged;
use crate::sys::bind_to_interface;
use crate::traits::{OutboundPacket, TcpFlags, Transport, TransportCaps};

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
const IP_HDRINCL_VALUE: libc::c_int = 2;
#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd")))]
const IP_HDRINCL_VALUE: libc::c_int = 3;

/// A raw IPv4 transport backed by `SOCK_RAW` sockets.
pub struct RawTransport {
    send_fd: libc::c_int,
    recv_fds: Vec<(libc::c_int, u8)>,
    source: Ipv4Addr,
    next_id: AtomicU16,
}

impl RawTransport {
    /// Open the raw sockets required for packet scanning.
    ///
    /// The receive set covers ICMP (including the errors that correlate UDP,
    /// SCTP, and IP-protocol probes), TCP, and UDP. Use
    /// [`RawTransport::open_for`] to add the SCTP and IP-protocol receivers.
    pub fn open(interface: &Interface) -> Result<Self> {
        Self::open_for(interface, &[])
    }

    /// Open the raw sockets required to scan `extra_protocols`.
    ///
    /// `extra_protocols` lists raw IP protocol numbers that need a receive
    /// socket in addition to ICMP, TCP, and UDP. Duplicates, including protocol
    /// numbers 1, 6, and 17, are ignored. Failing to open one of the requested
    /// receivers is an explicit [`Error::TransportUnavailable`]: the probe would
    /// otherwise silently degrade to `filtered`.
    pub fn open_for(interface: &Interface, extra_protocols: &[u8]) -> Result<Self> {
        if !is_privileged() {
            return Err(Error::Privilege(
                "raw transport",
                "raw sockets require root on this platform".into(),
            ));
        }
        let source = interface
            .first_ipv4()
            .ok_or_else(|| Error::TransportUnavailable("interface has no IPv4 address".into()))?;
        let send_fd = open_socket(libc::IPPROTO_RAW)?;
        set_int(send_fd, libc::IPPROTO_IP, IP_HDRINCL_VALUE, 1)?;
        let _ = set_int(send_fd, libc::SOL_SOCKET, libc::SO_RCVBUF, 4 * 1024 * 1024);
        if let Err(err) = bind_to_interface(send_fd, interface) {
            // Interface binding is a best-effort hardening step: without it
            // the sockets still work, they just see every interface.
            tracing::warn!(
                interface = %interface.name,
                error = %err,
                "failed to bind raw socket to interface"
            );
        }
        let protocols = receiver_protocols(extra_protocols);
        let mut recv_fds = Vec::with_capacity(protocols.len());
        for number in protocols {
            let fd = open_socket(libc::c_int::from(number)).map_err(|err| {
                Error::TransportUnavailable(format!(
                    "raw receiver for IP protocol {number} is unavailable: {err}"
                ))
            })?;
            let _ = set_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, 4 * 1024 * 1024);
            if let Err(err) = bind_to_interface(fd, interface) {
                tracing::warn!(
                    interface = %interface.name,
                    protocol = number,
                    error = %err,
                    "failed to bind raw socket to interface"
                );
            }
            recv_fds.push((fd, number));
        }
        Ok(Self {
            send_fd,
            recv_fds,
            source,
            next_id: AtomicU16::new(1),
        })
    }
}

/// The IP protocol numbers a raw transport listens on.
///
/// ICMP is always included because destination-unreachable messages correlate
/// UDP, SCTP, and IP-protocol probes; TCP and UDP keep the legacy TCP sweep
/// working. `extra` adds SCTP (132) and the `-s ip-proto` set, deduplicated.
fn receiver_protocols(extra: &[u8]) -> Vec<u8> {
    let mut protocols = vec![
        libc::IPPROTO_ICMP as u8,
        libc::IPPROTO_TCP as u8,
        libc::IPPROTO_UDP as u8,
    ];
    for number in extra {
        if !protocols.contains(number) {
            protocols.push(*number);
        }
    }
    protocols
}

impl Drop for RawTransport {
    fn drop(&mut self) {
        for fd in std::iter::once(self.send_fd).chain(self.recv_fds.iter().map(|(fd, _)| *fd)) {
            if fd >= 0 {
                // SAFETY: the descriptor is owned by this struct and is closed once.
                unsafe { libc::close(fd) };
            }
        }
    }
}

impl Transport for RawTransport {
    fn caps(&self) -> TransportCaps {
        TransportCaps {
            zero_copy: false,
            raw: true,
            spoofing: true,
            l2: false,
            passive: false,
            max_batch: 64,
        }
    }

    fn send_batch(&self, pkts: &[OutboundPacket]) -> Result<usize> {
        let mut sent = 0usize;
        for pkt in pkts {
            let dst = match pkt.dst.ip() {
                IpAddr::V4(addr) => addr,
                IpAddr::V6(_) => {
                    return Err(Error::TransportUnavailable(
                        "raw IPv6 transmission is not supported by this backend".into(),
                    ))
                }
            };
            let src = match pkt.spoof_src {
                Some(IpAddr::V4(addr)) => addr,
                Some(IpAddr::V6(_)) => {
                    return Err(Error::Config(
                        "cannot use an IPv6 spoofed source for an IPv4 target".into(),
                    ))
                }
                None => self.source,
            };
            let id = pkt
                .ip_id
                .unwrap_or_else(|| self.next_id.fetch_add(1, Ordering::Relaxed));
            let fragments = build_ipv4(pkt, src, dst, id)?;
            for fragment in fragments {
                send_raw(self.send_fd, dst, &fragment)?;
            }
            sent += 1;
        }
        Ok(sent)
    }

    fn recv_batch<'a>(&'a self, buf: &'a mut [u8], timeout: Duration) -> Result<Vec<&'a [u8]>> {
        recv_raw(&self.recv_fds, buf, timeout, self.source)
    }

    fn name(&self) -> &'static str {
        "raw"
    }
}

fn open_socket(protocol: libc::c_int) -> Result<libc::c_int> {
    // SAFETY: socket(2) is called with constant, valid arguments.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, protocol) };
    if fd < 0 {
        return Err(Error::Io(std::io::Error::last_os_error()));
    }
    Ok(fd)
}

fn set_int(
    fd: libc::c_int,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> Result<()> {
    // SAFETY: the pointer and length describe an initialised c_int.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            &value as *const libc::c_int as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(Error::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

fn send_raw(fd: libc::c_int, dst: Ipv4Addr, packet: &[u8]) -> Result<()> {
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    addr.sin_family = libc::AF_INET as libc::sa_family_t;
    addr.sin_addr.s_addr = u32::from_ne_bytes(dst.octets());
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    {
        addr.sin_len = size_of::<libc::sockaddr_in>() as u8;
    }
    // SAFETY: `addr` is fully initialised and `packet` is a valid slice.
    let rc = unsafe {
        libc::sendto(
            fd,
            packet.as_ptr() as *const libc::c_void,
            packet.len(),
            0,
            &addr as *const libc::sockaddr_in as *const libc::sockaddr,
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(Error::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

fn recv_raw<'a>(
    fds: &[(libc::c_int, u8)],
    buf: &'a mut [u8],
    timeout: Duration,
    local: Ipv4Addr,
) -> Result<Vec<&'a [u8]>> {
    let mut pollfds: Vec<libc::pollfd> = fds
        .iter()
        .map(|(fd, _)| libc::pollfd {
            fd: *fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as i32;
    // SAFETY: pollfds is a valid array of pollfd for its length.
    let rc = unsafe {
        libc::poll(
            pollfds.as_mut_ptr(),
            pollfds.len() as libc::nfds_t,
            timeout_ms,
        )
    };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            return Ok(Vec::new());
        }
        return Err(Error::Io(err));
    }
    if rc == 0 {
        return Ok(Vec::new());
    }
    let mut scratch = vec![0u8; 65_536];
    let mut packets: Vec<Vec<u8>> = Vec::new();
    for (index, pollfd) in pollfds.iter().enumerate() {
        if pollfd.revents & libc::POLLIN == 0 {
            continue;
        }
        let protocol = fds.get(index).map(|(_, proto)| *proto).unwrap_or(0);
        loop {
            let mut peer: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut peer_len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            // SAFETY: scratch and peer are valid writable buffers of the stated sizes.
            let n = unsafe {
                libc::recvfrom(
                    pollfd.fd,
                    scratch.as_mut_ptr() as *mut libc::c_void,
                    scratch.len(),
                    libc::MSG_DONTWAIT,
                    &mut peer as *mut libc::sockaddr_storage as *mut libc::sockaddr,
                    &mut peer_len,
                )
            };
            if n <= 0 {
                break;
            }
            let frame = &scratch[..n as usize];
            if frame[0] >> 4 == 4 {
                packets.push(frame.to_vec());
            } else {
                let src = peer_ipv4(&peer);
                packets.push(synthesize_ipv4(src, local, protocol, frame));
            }
        }
    }
    let mut remaining: &mut [u8] = buf;
    let mut output: Vec<&'a [u8]> = Vec::with_capacity(packets.len());
    for packet in &packets {
        if packet.len() > remaining.len() {
            break;
        }
        let (slot, rest) = remaining.split_at_mut(packet.len());
        slot.copy_from_slice(packet);
        output.push(slot);
        remaining = rest;
    }
    Ok(output)
}

fn peer_ipv4(peer: &libc::sockaddr_storage) -> Ipv4Addr {
    if i32::from(peer.ss_family) == libc::AF_INET {
        // SAFETY: the family was checked before the cast.
        let addr = unsafe { &*(peer as *const libc::sockaddr_storage as *const libc::sockaddr_in) };
        Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes())
    } else {
        Ipv4Addr::UNSPECIFIED
    }
}

fn synthesize_ipv4(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut packet = vec![0u8; total];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = protocol;
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    let sum = ipv4_header_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet[20..].copy_from_slice(payload);
    packet
}

pub(crate) fn build_ipv4(
    pkt: &OutboundPacket,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    id: u16,
) -> Result<Vec<Vec<u8>>> {
    let protocol = match pkt.proto {
        Protocol::Tcp => 6u8,
        Protocol::Udp => 17u8,
        Protocol::Sctp => 132u8,
        Protocol::Icmp => 1u8,
        Protocol::IpProto(number) => number,
    };
    let src_port = pkt.src_port_override.unwrap_or(45_000);
    let dst_port = pkt.dst.port();
    let payload = &pkt.payload;
    let segment = match pkt.proto {
        Protocol::Tcp => build_tcp(
            src,
            dst,
            src_port,
            dst_port,
            pkt.tcp_seq.unwrap_or(0x1234_5678),
            pkt.tcp_ack.unwrap_or(0),
            pkt.tcp_flags,
            pkt.tcp_window.unwrap_or(64_240),
            &pkt.tcp_options,
            payload,
        ),
        Protocol::Udp => build_udp(src, dst, src_port, dst_port, payload),
        Protocol::Icmp => build_icmp(payload),
        Protocol::Sctp => payload.clone(),
        Protocol::IpProto(_) => payload.clone(),
    };
    let ttl = pkt.ttl_override.unwrap_or(64);
    let tos = pkt.tos_override.unwrap_or(0);
    let total = 20 + segment.len();
    if total > 65_535 {
        return Err(Error::Config(
            "probe exceeds the maximum IPv4 packet size".into(),
        ));
    }
    let df_flag = if pkt.df == Some(true) { 0x4000u16 } else { 0 };
    let mtu = pkt.fragment_mtu.unwrap_or(u16::MAX).max(28) as usize;
    if total <= mtu || pkt.fragment_mtu.is_none() {
        return Ok(vec![ipv4_packet(
            src, dst, protocol, ttl, tos, id, df_flag, &segment,
        )]);
    }
    let chunk_size = ((mtu - 20) / 8).max(1) * 8;
    let mut fragments = Vec::new();
    let mut offset = 0usize;
    while offset < segment.len() {
        let end = (offset + chunk_size).min(segment.len());
        let more = end < segment.len();
        // DF is incompatible with fragmentation; MF/DF are mutually exclusive.
        let flags = if more { 0x2000u16 } else { 0 };
        let fragment_offset = (offset / 8) as u16;
        fragments.push(ipv4_packet(
            src,
            dst,
            protocol,
            ttl,
            tos,
            id,
            flags | fragment_offset,
            &segment[offset..end],
        ));
        offset = end;
    }
    Ok(fragments)
}

#[allow(clippy::too_many_arguments)]
fn ipv4_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    ttl: u8,
    tos: u8,
    id: u16,
    flags_offset: u16,
    segment: &[u8],
) -> Vec<u8> {
    let total = 20 + segment.len();
    let mut packet = vec![0u8; total];
    packet[0] = 0x45;
    packet[1] = tos;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[4..6].copy_from_slice(&id.to_be_bytes());
    packet[6..8].copy_from_slice(&flags_offset.to_be_bytes());
    packet[8] = ttl;
    packet[9] = protocol;
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    let sum = ipv4_header_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet[20..].copy_from_slice(segment);
    packet
}

fn ipv4_header_checksum(header: &[u8]) -> u16 {
    let sum = add_words(0, header);
    finish_checksum(sum)
}

#[allow(clippy::too_many_arguments)]
fn build_tcp(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: TcpFlags,
    window: u16,
    options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    // TCP options must be padded to a 4-byte boundary.
    let mut option_bytes = options.to_vec();
    while option_bytes.len() % 4 != 0 {
        option_bytes.push(0); // End-of-option-list padding
    }
    let data_offset = 20 + option_bytes.len();
    let mut tcp = vec![0u8; data_offset + payload.len()];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = ((data_offset / 4) as u8) << 4;
    tcp[13] = flags.bits();
    tcp[14..16].copy_from_slice(&window.to_be_bytes());
    tcp[20..data_offset].copy_from_slice(&option_bytes);
    tcp[data_offset..].copy_from_slice(payload);
    let sum = pseudo_sum_v4(src, dst, 6, tcp.len() as u16);
    let sum = add_words(sum, &tcp);
    let checksum = finish_checksum(sum);
    tcp[16..18].copy_from_slice(&checksum.to_be_bytes());
    tcp
}

fn build_udp(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let length = 8 + payload.len();
    let mut udp = vec![0u8; length];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&(length as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let sum = pseudo_sum_v4(src, dst, 17, length as u16);
    let sum = add_words(sum, &udp);
    let mut checksum = finish_checksum(sum);
    if checksum == 0 {
        checksum = 0xffff;
    }
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());
    udp
}

fn build_icmp(payload: &[u8]) -> Vec<u8> {
    let mut icmp = vec![0u8; 8 + payload.len()];
    icmp[0] = 8;
    icmp[4..6].copy_from_slice(&0x4e4bu16.to_be_bytes());
    icmp[6..8].copy_from_slice(&1u16.to_be_bytes());
    icmp[8..].copy_from_slice(payload);
    let sum = add_words(0, &icmp);
    let checksum = finish_checksum(sum);
    icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
    icmp
}

fn pseudo_sum_v4(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, length: u16) -> u32 {
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src.octets());
    pseudo[4..8].copy_from_slice(&dst.octets());
    pseudo[9] = protocol;
    pseudo[10..12].copy_from_slice(&length.to_be_bytes());
    add_words(0, &pseudo)
}

pub(crate) fn add_words(mut sum: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    let rest = chunks.remainder();
    if let [last] = rest {
        sum += u32::from(u16::from_be_bytes([*last, 0]));
    }
    sum
}

pub(crate) fn finish_checksum(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Return the TCP flag byte for a packet, exposed for probe builders.
pub fn flag_bits(flags: TcpFlags) -> u8 {
    flags.bits()
}

/// Return `true` when the technique requires a sequence/acknowledgment pair.
pub fn technique_needs_sequence(technique: ScanTechnique) -> bool {
    matches!(technique, ScanTechnique::Syn | ScanTechnique::Ack)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn checksum_round_trips() {
        let data =
            b"\x45\x00\x00\x14\x00\x01\x00\x00\x40\x06\x00\x00\x7f\x00\x00\x01\x7f\x00\x00\x01";
        let sum = ipv4_header_checksum(data);
        let mut copy = data.to_vec();
        copy[10..12].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(ipv4_header_checksum(&copy), 0);
    }

    #[test]
    fn tcp_builds_expected_lengths() {
        let segment = build_tcp(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            40000,
            80,
            1,
            0,
            TcpFlags::syn(),
            64_240,
            &[],
            &[],
        );
        assert_eq!(segment.len(), 20);
        assert_eq!(segment[13], 0b0000_0010);
    }

    #[test]
    fn tcp_options_window_and_df_are_honoured() {
        let mut pkt = OutboundPacket::new(
            SocketAddr::from(([127, 0, 0, 1], 80)),
            Protocol::Tcp,
            ScanTechnique::Syn,
        );
        pkt.tcp_flags = TcpFlags::syn();
        pkt.tcp_options = vec![2, 4, 0x05, 0xb4]; // MSS 1460
        pkt.tcp_window = Some(1234);
        pkt.df = Some(true);
        let frames = build_ipv4(&pkt, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, 7).expect("build");
        let ip = &frames[0];
        assert_eq!(
            u16::from_be_bytes([ip[6], ip[7]]) & 0x4000,
            0x4000,
            "DF bit must be set"
        );
        let tcp = &ip[20..];
        assert_eq!(tcp[12] >> 4, 6, "data offset covers a 24-byte header");
        assert_eq!(u16::from_be_bytes([tcp[14], tcp[15]]), 1234);
        assert_eq!(&tcp[20..24], &[2, 4, 0x05, 0xb4]);
    }

    #[test]
    fn fragments_respect_mtu() {
        let mut pkt = OutboundPacket::new(
            SocketAddr::from(([127, 0, 0, 1], 80)),
            Protocol::Udp,
            ScanTechnique::Udp,
        );
        pkt.payload = vec![0u8; 200];
        pkt.fragment_mtu = Some(100);
        let fragments =
            build_ipv4(&pkt, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, 7).expect("build");
        assert!(fragments.len() > 1);
        assert!(fragments.iter().all(|fragment| fragment.len() <= 100));
    }

    #[test]
    fn sctp_payload_becomes_the_ip_payload_verbatim() {
        let mut pkt = OutboundPacket::new(
            SocketAddr::from(([192, 0, 2, 20], 80)),
            Protocol::Sctp,
            ScanTechnique::Sctp,
        );
        // 12-byte SCTP common header with no chunks; the backend must not
        // rewrite the SCTP ports or the checksum.
        pkt.payload = vec![0x9c, 0x40, 0x00, 0x50, 0, 0, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd];
        let packets =
            build_ipv4(&pkt, Ipv4Addr::LOCALHOST, Ipv4Addr::new(192, 0, 2, 20), 9).expect("build");
        assert_eq!(packets.len(), 1);
        let packet = &packets[0];
        assert_eq!(packet[9], 132, "IPv4 protocol number");
        assert_eq!(&packet[20..], &pkt.payload[..]);
        assert_eq!(u16::from_be_bytes([packet[20], packet[21]]), 0x9c40);
    }

    #[test]
    fn ip_protocol_probe_is_an_empty_ip_packet() {
        let pkt = OutboundPacket::new(
            SocketAddr::from(([192, 0, 2, 20], 47)),
            Protocol::IpProto(47),
            ScanTechnique::IpProto,
        );
        let packets =
            build_ipv4(&pkt, Ipv4Addr::LOCALHOST, Ipv4Addr::new(192, 0, 2, 20), 3).expect("build");
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].len(), 20);
        assert_eq!(packets[0][9], 47);
        assert_eq!(u16::from_be_bytes([packets[0][2], packets[0][3]]), 20);
    }

    #[test]
    fn receiver_protocols_add_extra_numbers_without_duplicates() {
        assert_eq!(
            receiver_protocols(&[]),
            vec![
                libc::IPPROTO_ICMP as u8,
                libc::IPPROTO_TCP as u8,
                libc::IPPROTO_UDP as u8
            ]
        );
        assert_eq!(
            receiver_protocols(&[132]),
            vec![
                libc::IPPROTO_ICMP as u8,
                libc::IPPROTO_TCP as u8,
                libc::IPPROTO_UDP as u8,
                132
            ]
        );
        // 1/6/17 are already covered by the base set.
        assert_eq!(receiver_protocols(&[1, 6, 17, 47]).len(), 4);
    }
}
