//! ICMP echo host discovery.
//!
//! Discovery opens one `SOCK_RAW` ICMP socket, binds it to the selected
//! interface, sends echo requests in bounded batches, and matches echo replies
//! by identifier and sequence number. It works on any Unix platform where the
//! process may open raw sockets (macOS and Linux both support it).

use std::collections::{HashMap, VecDeque};
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use rand::Rng;
use tracing::warn;

use nosk_common::{Error, Interface, Result};

use crate::interfaces::is_privileged;
use crate::raw::{add_words, finish_checksum};
use crate::sys::{bind_to_interface, poll_read, OwnedFd};

/// ICMP type for an echo request.
const ICMP_ECHO_REQUEST: u8 = 8;
/// ICMP type for an echo reply.
const ICMP_ECHO_REPLY: u8 = 0;
/// Maximum number of echo requests sent before polling for replies.
const SEND_BATCH: usize = 64;
/// Longest single poll wait while requests are outstanding.
const POLL_INTERVAL: Duration = Duration::from_millis(25);
/// Number of targets covered by one echo identifier before a new identifier is
/// allocated. Keeps the sequence space collision-free for realistic target sets.
const TARGETS_PER_ID: usize = 32_000;
/// Echo payload length.
const ECHO_PAYLOAD_LEN: usize = 8;
/// IPv4 header length when no options are present.
const IPV4_HEADER_LEN: usize = 20;

/// A decoded ICMP echo reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct EchoReply {
    /// Source address from the IPv4 header, when the platform delivered one.
    source: Option<Ipv4Addr>,
    /// Echo identifier.
    id: u16,
    /// Echo sequence number.
    seq: u16,
}

/// Discover responsive IPv4 hosts with ICMP echo requests.
///
/// IPv6 targets are ignored by this backend. The interface is used to bind the
/// raw socket where the platform supports device binding. Returns the
/// responder addresses sorted ascending.
pub fn icmp_echo_discover(
    interface: &Interface,
    targets: &[IpAddr],
    timeout: Duration,
) -> Result<Vec<IpAddr>> {
    if !is_privileged() {
        return Err(Error::Privilege(
            "icmp echo discovery",
            "raw ICMP sockets require root".into(),
        ));
    }
    let mut seen: HashMap<Ipv4Addr, ()> = HashMap::new();
    let mut addresses: Vec<Ipv4Addr> = Vec::new();
    for target in targets {
        if let IpAddr::V4(address) = target {
            if *address != Ipv4Addr::UNSPECIFIED && seen.insert(*address, ()).is_none() {
                addresses.push(*address);
            }
        }
    }
    if addresses.is_empty() {
        return Ok(Vec::new());
    }
    let socket = open_icmp_socket()?;
    if let Err(err) = bind_to_interface(socket.raw(), interface) {
        warn!(
            interface = %interface.name,
            error = %err,
            "failed to bind ICMP socket to interface"
        );
    }

    let mut rng = rand::thread_rng();
    let base_id = rng.gen_range(1..=u16::MAX);
    let base_seq = rng.gen::<u16>();
    let mut queue: VecDeque<(u16, u16, Ipv4Addr)> = VecDeque::with_capacity(addresses.len());
    for (target_index, target) in addresses.iter().enumerate() {
        let id = base_id.wrapping_add((target_index / TARGETS_PER_ID) as u16);
        let seq = base_seq.wrapping_add((target_index % TARGETS_PER_ID) as u16);
        queue.push_back((id, seq, *target));
    }

    let mut pending: HashMap<(u16, u16), Ipv4Addr> = HashMap::new();
    let mut responders: Vec<Ipv4Addr> = Vec::new();
    let payload = [0u8; ECHO_PAYLOAD_LEN];
    let mut buffer = vec![0u8; 2048];
    let deadline = Instant::now() + timeout;

    loop {
        for _ in 0..SEND_BATCH {
            let Some((id, seq, target)) = queue.pop_front() else {
                break;
            };
            let request = build_echo_request(id, seq, &payload);
            send_echo(socket.raw(), target, &request)?;
            pending.insert((id, seq), target);
        }
        if pending.is_empty() {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let wait = (deadline - now).min(POLL_INTERVAL);
        if !poll_read(socket.raw(), wait)? {
            continue;
        }
        while let Some(length) = recv_icmp(socket.raw(), &mut buffer)? {
            let Some(reply) = parse_echo_reply(&buffer[..length]) else {
                continue;
            };
            let Some(target) = pending.remove(&(reply.id, reply.seq)) else {
                continue;
            };
            if reply.source.is_none() || reply.source == Some(target) {
                responders.push(target);
            }
        }
    }
    responders.sort_unstable();
    responders.dedup();
    Ok(responders.into_iter().map(IpAddr::V4).collect())
}

/// Build an ICMP echo request with a valid checksum.
fn build_echo_request(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0u8; 8 + payload.len()];
    packet[0] = ICMP_ECHO_REQUEST;
    packet[1] = 0;
    packet[4..6].copy_from_slice(&id.to_be_bytes());
    packet[6..8].copy_from_slice(&seq.to_be_bytes());
    packet[8..].copy_from_slice(payload);
    let checksum = finish_checksum(add_words(0, &packet));
    packet[2..4].copy_from_slice(&checksum.to_be_bytes());
    packet
}

/// Return the ICMP message carried by a received datagram.
///
/// Raw ICMP sockets deliver the IPv4 header on both macOS and Linux; the
/// header is skipped when present. Datagrams without a header are accepted so
/// the parser also works with synthetic test inputs.
fn icmp_message(datagram: &[u8]) -> Option<&[u8]> {
    let version = datagram.first()? >> 4;
    if version != 4 {
        return Some(datagram);
    }
    if datagram.len() < IPV4_HEADER_LEN {
        return None;
    }
    let header_len = usize::from(datagram[0] & 0x0f) * 4;
    if header_len < IPV4_HEADER_LEN || datagram.len() < header_len {
        return None;
    }
    if datagram[9] != libc::IPPROTO_ICMP as u8 {
        return None;
    }
    Some(&datagram[header_len..])
}

/// Parse an ICMP echo reply, returning its identifier, sequence, and source.
fn parse_echo_reply(datagram: &[u8]) -> Option<EchoReply> {
    let source = ipv4_source(datagram);
    let message = icmp_message(datagram)?;
    if message.len() < 8 {
        return None;
    }
    if message[0] != ICMP_ECHO_REPLY || message[1] != 0 {
        return None;
    }
    Some(EchoReply {
        source,
        id: u16::from_be_bytes([message[4], message[5]]),
        seq: u16::from_be_bytes([message[6], message[7]]),
    })
}

/// Return the source address of an IPv4 header, if the datagram carries one.
fn ipv4_source(datagram: &[u8]) -> Option<Ipv4Addr> {
    if datagram.first()? >> 4 != 4 || datagram.len() < IPV4_HEADER_LEN {
        return None;
    }
    let mut address = [0u8; 4];
    address.copy_from_slice(&datagram[12..16]);
    Some(Ipv4Addr::from(address))
}

/// Open a raw ICMP socket.
fn open_icmp_socket() -> Result<OwnedFd> {
    // SAFETY: socket(2) is called with constant, valid arguments.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP) };
    if fd < 0 {
        return Err(Error::Io(std::io::Error::last_os_error()));
    }
    Ok(OwnedFd::new(fd))
}

/// Send one ICMP echo request to `target`.
fn send_echo(fd: libc::c_int, target: Ipv4Addr, packet: &[u8]) -> Result<()> {
    let mut address: libc::sockaddr_in = {
        // SAFETY: `sockaddr_in` is a plain-old-data structure for which all
        // zero bytes are a valid value.
        unsafe { std::mem::zeroed() }
    };
    address.sin_family = libc::AF_INET as libc::sa_family_t;
    address.sin_addr.s_addr = u32::from_ne_bytes(target.octets());
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    {
        address.sin_len = size_of::<libc::sockaddr_in>() as u8;
    }
    // SAFETY: `address` is fully initialised and `packet` is a valid slice.
    let rc = unsafe {
        libc::sendto(
            fd,
            packet.as_ptr() as *const libc::c_void,
            packet.len(),
            0,
            &address as *const libc::sockaddr_in as *const libc::sockaddr,
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(Error::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

/// Receive one datagram without blocking.
fn recv_icmp(fd: libc::c_int, buffer: &mut [u8]) -> Result<Option<usize>> {
    let mut peer: libc::sockaddr_storage = {
        // SAFETY: `sockaddr_storage` is a plain-old-data structure for which all
        // zero bytes are a valid value.
        unsafe { std::mem::zeroed() }
    };
    let mut peer_len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: `buffer` is writable for its length and `peer` is a valid
    // writable sockaddr_storage of the length passed.
    let received = unsafe {
        libc::recvfrom(
            fd,
            buffer.as_mut_ptr() as *mut libc::c_void,
            buffer.len(),
            libc::MSG_DONTWAIT,
            &mut peer as *mut libc::sockaddr_storage as *mut libc::sockaddr,
            &mut peer_len,
        )
    };
    if received < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock
            || err.kind() == std::io::ErrorKind::Interrupted
        {
            return Ok(None);
        }
        return Err(Error::Io(err));
    }
    Ok(Some(received as usize))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a synthetic IPv4 + ICMP echo reply datagram.
    fn echo_reply_datagram(source: Ipv4Addr, id: u16, seq: u16) -> Vec<u8> {
        let request = build_echo_request(id, seq, &[0u8; ECHO_PAYLOAD_LEN]);
        let mut datagram = vec![0u8; IPV4_HEADER_LEN];
        datagram[0] = 0x45;
        datagram[9] = libc::IPPROTO_ICMP as u8;
        datagram[12..16].copy_from_slice(&source.octets());
        datagram[16..20].copy_from_slice(&Ipv4Addr::new(192, 0, 2, 10).octets());
        datagram.extend_from_slice(&request);
        // Turn the request into a reply; checksums are not revalidated on receive.
        datagram[IPV4_HEADER_LEN] = ICMP_ECHO_REPLY;
        datagram
    }

    #[test]
    fn echo_request_checksum_is_valid() {
        let request = build_echo_request(0x1234, 0x5678, &[0u8; ECHO_PAYLOAD_LEN]);
        assert_eq!(request.len(), 8 + ECHO_PAYLOAD_LEN);
        assert_eq!(request[0], ICMP_ECHO_REQUEST);
        assert_eq!(u16::from_be_bytes([request[4], request[5]]), 0x1234);
        assert_eq!(u16::from_be_bytes([request[6], request[7]]), 0x5678);
        // The summed one's-complement of a checksummed message is zero.
        assert_eq!(finish_checksum(add_words(0, &request)), 0);
    }

    #[test]
    fn parses_reply_with_ip_header() {
        let source = Ipv4Addr::new(192, 0, 2, 55);
        let datagram = echo_reply_datagram(source, 0xbeef, 42);
        let reply = parse_echo_reply(&datagram).expect("reply");
        assert_eq!(reply.id, 0xbeef);
        assert_eq!(reply.seq, 42);
        assert_eq!(reply.source, Some(source));
    }

    #[test]
    fn parses_reply_without_ip_header() {
        let request = build_echo_request(7, 9, &[0u8; ECHO_PAYLOAD_LEN]);
        let mut reply = request;
        reply[0] = ICMP_ECHO_REPLY;
        let parsed = parse_echo_reply(&reply).expect("reply");
        assert_eq!(parsed.id, 7);
        assert_eq!(parsed.seq, 9);
        assert_eq!(parsed.source, None);
    }

    #[test]
    fn rejects_non_reply_and_truncated_datagrams() {
        let request = build_echo_request(1, 2, &[0u8; ECHO_PAYLOAD_LEN]);
        assert!(parse_echo_reply(&request).is_none());
        assert!(parse_echo_reply(&request[..4]).is_none());
        let mut bad_code = vec![0u8; 8];
        bad_code[1] = 3;
        assert!(parse_echo_reply(&bad_code).is_none());
        assert!(parse_echo_reply(&[]).is_none());
    }

    #[test]
    #[ignore = "requires root and a loopback interface"]
    fn discovers_loopback_with_icmp() {
        let list = crate::interfaces::interfaces().expect("interfaces");
        let Some(interface) = list
            .into_iter()
            .find(|candidate| candidate.name.starts_with("lo") && candidate.first_ipv4().is_some())
        else {
            return;
        };
        let addresses = icmp_echo_discover(
            &interface,
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            Duration::from_secs(1),
        )
        .expect("icmp discovery");
        assert!(addresses.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }

    #[test]
    fn ignores_ipv6_targets() {
        let interface = Interface {
            name: "test0".to_string(),
            index: 1,
            mac: None,
            ipv4: Vec::new(),
            ipv6: Vec::new(),
            mtu: 1500,
            supports_xdp: false,
        };
        let result = icmp_echo_discover(
            &interface,
            &["2001:db8::1".parse().expect("address")],
            Duration::from_millis(1),
        );
        // Either the privilege check fails or an empty set is returned; both are
        // valid on an unprivileged host and neither touches the network.
        match result {
            Ok(addresses) => assert!(addresses.is_empty()),
            Err(Error::Privilege(..)) => {}
            Err(err) => panic!("unexpected error: {err}"),
        }
    }
}
