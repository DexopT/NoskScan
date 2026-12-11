//! Linux layer-2 transport over `AF_PACKET`, including ARP discovery.
//!
//! The backend emits and captures complete Ethernet frames on a single
//! interface. It reports `l2 = true`, which is what enables ARP-based host
//! discovery and MAC address collection. On platforms without `AF_PACKET` the
//! same public API exists but every operation returns
//! [`Error::TransportUnavailable`].
//!
//! The ARP frame builders and parsers are platform independent so they can be
//! unit tested without privileges or Linux.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::time::Duration;

use nosk_common::{Error, Interface, MacAddr, Result};

use crate::traits::{OutboundPacket, Transport, TransportCaps};

/// Length of an Ethernet II header in bytes.
const ETHERNET_HEADER_LEN: usize = 14;
/// Length of the ARP payload for IPv4 over Ethernet.
const ARP_PAYLOAD_LEN: usize = 28;
/// EtherType for IPv4.
const ETHERTYPE_IPV4: u16 = 0x0800;
/// EtherType for ARP.
const ETHERTYPE_ARP: u16 = 0x0806;
/// EtherType for an 802.1Q VLAN tag.
const ETHERTYPE_VLAN: u16 = 0x8100;
/// ARP operation code for a request.
const ARP_OPERATION_REQUEST: u16 = 1;
/// ARP operation code for a reply.
const ARP_OPERATION_REPLY: u16 = 2;
/// The all-ones hardware broadcast address.
const BROADCAST_MAC: MacAddr = MacAddr([0xff; 6]);
/// `PACKET_OUTGOING` from `linux/if_packet.h`.
#[cfg(target_os = "linux")]
const PACKET_OUTGOING: u8 = 4;
/// How long a single neighbor resolution may take.
#[cfg(target_os = "linux")]
const ARP_RESOLVE_TIMEOUT: Duration = Duration::from_millis(500);
/// Maximum number of ARP requests sent before waiting for replies.
#[cfg(target_os = "linux")]
const ARP_BATCH_SIZE: usize = 64;
/// Pause between ARP batches, keeping the request rate bounded.
#[cfg(target_os = "linux")]
const ARP_BATCH_PAUSE: Duration = Duration::from_millis(20);

/// A decoded ARP packet for IPv4 over Ethernet.
///
/// The wire frame is an Ethernet header followed by this payload; the
/// [`parse_arp_frame`] and [`build_arp_request`] helpers translate between the
/// two representations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArpPacket {
    /// ARP operation code: 1 for a request, 2 for a reply.
    pub operation: u16,
    /// Sender hardware address.
    pub sender_mac: MacAddr,
    /// Sender protocol (IPv4) address.
    pub sender_ip: Ipv4Addr,
    /// Target hardware address; the broadcast address in a request.
    pub target_mac: MacAddr,
    /// Target protocol (IPv4) address.
    pub target_ip: Ipv4Addr,
}

/// Build an Ethernet frame carrying an ARP request for `target_ip`.
pub fn build_arp_request(source_mac: MacAddr, source_ip: Ipv4Addr, target_ip: Ipv4Addr) -> Vec<u8> {
    build_arp_frame(
        BROADCAST_MAC,
        ArpPacket {
            operation: ARP_OPERATION_REQUEST,
            sender_mac: source_mac,
            sender_ip: source_ip,
            target_mac: BROADCAST_MAC,
            target_ip,
        },
    )
}

/// Build an Ethernet frame carrying an ARP reply.
pub fn build_arp_reply(
    source_mac: MacAddr,
    source_ip: Ipv4Addr,
    target_mac: MacAddr,
    target_ip: Ipv4Addr,
) -> Vec<u8> {
    build_arp_frame(
        target_mac,
        ArpPacket {
            operation: ARP_OPERATION_REPLY,
            sender_mac: source_mac,
            sender_ip: source_ip,
            target_mac,
            target_ip,
        },
    )
}

/// Build a complete Ethernet frame for `arp`.
fn build_arp_frame(destination: MacAddr, arp: ArpPacket) -> Vec<u8> {
    let mut payload = [0u8; ARP_PAYLOAD_LEN];
    payload[0..2].copy_from_slice(&1u16.to_be_bytes()); // HTYPE Ethernet
    payload[2..4].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes()); // PTYPE IPv4
    payload[4] = 6; // HLEN
    payload[5] = 4; // PLEN
    payload[6..8].copy_from_slice(&arp.operation.to_be_bytes());
    payload[8..14].copy_from_slice(&arp.sender_mac.0);
    payload[14..18].copy_from_slice(&arp.sender_ip.octets());
    payload[18..24].copy_from_slice(&arp.target_mac.0);
    payload[24..28].copy_from_slice(&arp.target_ip.octets());
    ethernet_frame(destination, arp.sender_mac, ETHERTYPE_ARP, &payload)
}

/// Parse a complete Ethernet frame as an ARP-for-IPv4 packet.
///
/// Returns `None` when the frame is too short, is not Ethernet/IPv4 ARP, uses
/// unexpected hardware or protocol lengths, or has an unknown operation.
pub fn parse_arp_frame(frame: &[u8]) -> Option<ArpPacket> {
    if frame.len() < ETHERNET_HEADER_LEN + ARP_PAYLOAD_LEN {
        return None;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != ETHERTYPE_ARP {
        return None;
    }
    let payload = &frame[ETHERNET_HEADER_LEN..ETHERNET_HEADER_LEN + ARP_PAYLOAD_LEN];
    let hardware_type = u16::from_be_bytes([payload[0], payload[1]]);
    let protocol_type = u16::from_be_bytes([payload[2], payload[3]]);
    let hardware_len = payload[4];
    let protocol_len = payload[5];
    if hardware_type != 1 || protocol_type != ETHERTYPE_IPV4 {
        return None;
    }
    if hardware_len != 6 || protocol_len != 4 {
        return None;
    }
    let operation = u16::from_be_bytes([payload[6], payload[7]]);
    if operation != ARP_OPERATION_REQUEST && operation != ARP_OPERATION_REPLY {
        return None;
    }
    let mut sender_mac = [0u8; 6];
    sender_mac.copy_from_slice(&payload[8..14]);
    let mut sender_ip = [0u8; 4];
    sender_ip.copy_from_slice(&payload[14..18]);
    let mut target_mac = [0u8; 6];
    target_mac.copy_from_slice(&payload[18..24]);
    let mut target_ip = [0u8; 4];
    target_ip.copy_from_slice(&payload[24..28]);
    Some(ArpPacket {
        operation,
        sender_mac: MacAddr(sender_mac),
        sender_ip: Ipv4Addr::from(sender_ip),
        target_mac: MacAddr(target_mac),
        target_ip: Ipv4Addr::from(target_ip),
    })
}

/// Build a complete Ethernet frame.
fn ethernet_frame(
    destination: MacAddr,
    source: MacAddr,
    ethertype: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = vec![0u8; ETHERNET_HEADER_LEN + payload.len()];
    frame[0..6].copy_from_slice(&destination.0);
    frame[6..12].copy_from_slice(&source.0);
    frame[12..14].copy_from_slice(&ethertype.to_be_bytes());
    frame[ETHERNET_HEADER_LEN..].copy_from_slice(payload);
    frame
}

/// Return the IPv4 packet carried by an Ethernet frame, with the link-layer
/// header (including any single 802.1Q VLAN tag) stripped.
///
/// Returns `None` for ARP, non-IPv4, or truncated frames.
pub fn ipv4_payload(frame: &[u8]) -> Option<&[u8]> {
    let mut offset = ETHERNET_HEADER_LEN;
    let mut ethertype = u16::from_be_bytes([*frame.get(12)?, *frame.get(13)?]);
    if ethertype == ETHERTYPE_VLAN {
        ethertype = u16::from_be_bytes([*frame.get(16)?, *frame.get(17)?]);
        offset += 4;
    }
    if ethertype != ETHERTYPE_IPV4 {
        return None;
    }
    let payload = frame.get(offset..)?;
    if payload.is_empty() || payload[0] >> 4 != 4 {
        return None;
    }
    Some(payload)
}

/// A bounded neighbor cache keyed by IPv4 address.
#[derive(Default)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct NeighborCache {
    entries: HashMap<Ipv4Addr, MacAddr>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl NeighborCache {
    /// Look up a cached hardware address.
    fn get(&self, address: Ipv4Addr) -> Option<MacAddr> {
        self.entries.get(&address).copied()
    }

    /// Insert or replace a cached hardware address.
    fn insert(&mut self, address: Ipv4Addr, mac: MacAddr) {
        self.entries.insert(address, mac);
    }

    /// Return the number of cached neighbors.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Lock a mutex, recovering the guard when a previous holder panicked.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicU16, Ordering};
    use std::time::Instant;

    use crate::interfaces::is_privileged;
    use crate::raw::build_ipv4;
    use crate::sys::{bind_to_interface, poll_read, OwnedFd};

    /// Cached default gateway; the outer `Option` distinguishes "not resolved
    /// yet" from "resolved and absent".
    type GatewayCache = Option<Option<Ipv4Addr>>;

    /// A layer-2 transport bound to one Linux network interface.
    pub struct L2Transport {
        fd: OwnedFd,
        arp_fd: OwnedFd,
        interface: Interface,
        source: Ipv4Addr,
        source_mac: MacAddr,
        next_id: AtomicU16,
        neighbors: Mutex<NeighborCache>,
        gateway: Mutex<GatewayCache>,
    }

    impl L2Transport {
        /// Open layer-2 sockets bound to `interface`.
        ///
        /// The interface must have both an IPv4 address and a hardware address.
        pub fn open(interface: &Interface) -> Result<Self> {
            if !is_privileged() {
                return Err(Error::Privilege(
                    "layer-2 transport",
                    "AF_PACKET sockets require root".into(),
                ));
            }
            let source = interface.first_ipv4().ok_or_else(|| {
                Error::TransportUnavailable("interface has no IPv4 address".into())
            })?;
            let source_mac = interface.mac.ok_or_else(|| {
                Error::TransportUnavailable("interface has no MAC address".into())
            })?;
            if interface.index == 0 {
                return Err(Error::TransportUnavailable(
                    "interface has no operating-system index".into(),
                ));
            }
            let fd = open_packet_socket(interface)?;
            let arp_fd = open_packet_socket(interface)?;
            for socket in [&fd, &arp_fd] {
                if let Err(err) = bind_to_interface(socket.raw(), interface) {
                    tracing::warn!(
                        interface = %interface.name,
                        error = %err,
                        "failed to bind AF_PACKET socket to interface"
                    );
                }
            }
            Ok(Self {
                fd,
                arp_fd,
                interface: interface.clone(),
                source,
                source_mac,
                next_id: AtomicU16::new(1),
                neighbors: Mutex::new(NeighborCache::default()),
                gateway: Mutex::new(None),
            })
        }

        /// Resolve the hardware address of `target` with ARP.
        ///
        /// Successful resolutions are cached for the lifetime of the transport
        /// and later calls do not touch the wire.
        pub fn resolve(&self, target: Ipv4Addr, timeout: Duration) -> Result<MacAddr> {
            if target.is_broadcast() {
                return Ok(BROADCAST_MAC);
            }
            if let Some(mac) = lock(&self.neighbors).get(target) {
                return Ok(mac);
            }
            let request = build_arp_request(self.source_mac, self.source, target);
            send_frame(self.arp_fd.raw(), &self.interface, &request, BROADCAST_MAC)?;
            let deadline = Instant::now() + timeout;
            let mut buffer = vec![0u8; 2048];
            loop {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                if !poll_read(self.arp_fd.raw(), deadline - now)? {
                    break;
                }
                match recv_frame(self.arp_fd.raw(), &mut buffer)? {
                    Some((length, packet_type)) => {
                        if packet_type == PACKET_OUTGOING {
                            continue;
                        }
                        if let Some(arp) = parse_arp_frame(&buffer[..length]) {
                            if arp.operation == ARP_OPERATION_REPLY
                                && arp.sender_ip == target
                                && !arp.sender_mac.is_broadcast()
                            {
                                lock(&self.neighbors).insert(target, arp.sender_mac);
                                return Ok(arp.sender_mac);
                            }
                        }
                    }
                    None => break,
                }
            }
            Err(Error::TransportUnavailable(format!(
                "ARP resolution timed out for {target} on {}",
                self.interface.name
            )))
        }

        /// Return the IPv4 address configured on the bound interface.
        fn source_ipv4(&self) -> Ipv4Addr {
            self.source
        }

        /// Return the hardware address of the bound interface.
        fn source_mac(&self) -> MacAddr {
            self.source_mac
        }

        /// Return `true` when `target` is on one of the interface subnets.
        fn is_on_link(&self, target: Ipv4Addr) -> bool {
            self.interface
                .ipv4
                .iter()
                .any(|network| network.contains(&target))
        }

        /// Return the next hop for `target`: the target itself on-link, or the
        /// default gateway otherwise.
        fn next_hop(&self, target: Ipv4Addr) -> Result<Ipv4Addr> {
            if self.is_on_link(target) {
                return Ok(target);
            }
            let mut gateway = lock(&self.gateway);
            if gateway.is_none() {
                *gateway = Some(read_default_gateway(&self.interface.name));
            }
            match *gateway {
                Some(Some(address)) => Ok(address),
                _ => Err(Error::TransportUnavailable(format!(
                    "no route to {target} on interface {}",
                    self.interface.name
                ))),
            }
        }
    }

    impl Transport for L2Transport {
        fn caps(&self) -> TransportCaps {
            TransportCaps {
                zero_copy: false,
                raw: true,
                spoofing: true,
                l2: true,
                passive: false,
                max_batch: 64,
            }
        }

        fn send_batch(&self, pkts: &[OutboundPacket]) -> Result<usize> {
            let mut sent = 0usize;
            for packet in pkts {
                let destination = match packet.dst.ip() {
                    IpAddr::V4(address) => address,
                    IpAddr::V6(_) => {
                        return Err(Error::TransportUnavailable(
                            "layer-2 transport is IPv4-only".into(),
                        ))
                    }
                };
                let source = match packet.spoof_src {
                    Some(IpAddr::V4(address)) => address,
                    Some(IpAddr::V6(_)) => {
                        return Err(Error::Config(
                            "cannot spoof an IPv6 source in an IPv4 frame".into(),
                        ))
                    }
                    None => self.source,
                };
                let destination_mac = if destination.is_broadcast() {
                    BROADCAST_MAC
                } else {
                    let hop = self.next_hop(destination)?;
                    self.resolve(hop, ARP_RESOLVE_TIMEOUT)?
                };
                let id = packet
                    .ip_id
                    .unwrap_or_else(|| self.next_id.fetch_add(1, Ordering::Relaxed));
                for fragment in build_ipv4(packet, source, destination, id)? {
                    let frame =
                        ethernet_frame(destination_mac, self.source_mac, ETHERTYPE_IPV4, &fragment);
                    send_frame(self.fd.raw(), &self.interface, &frame, destination_mac)?;
                }
                sent += 1;
            }
            Ok(sent)
        }

        fn recv_batch<'a>(&'a self, buf: &'a mut [u8], timeout: Duration) -> Result<Vec<&'a [u8]>> {
            if buf.is_empty() || !poll_read(self.fd.raw(), timeout)? {
                return Ok(Vec::new());
            }
            let mut scratch = vec![0u8; 65_536];
            let mut packets: Vec<Vec<u8>> = Vec::new();
            while let Some((length, packet_type)) = recv_frame(self.fd.raw(), &mut scratch)? {
                if packet_type == PACKET_OUTGOING {
                    continue;
                }
                if let Some(payload) = ipv4_payload(&scratch[..length]) {
                    packets.push(payload.to_vec());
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

        fn name(&self) -> &'static str {
            "l2"
        }
    }

    /// Discover IPv4 hosts with broadcast ARP requests.
    ///
    /// Requests are sent in bounded batches of [`ARP_BATCH_SIZE`] at a rate
    /// limited by [`ARP_BATCH_PAUSE`]; replies are collected until `timeout`
    /// expires. The interface must have an IPv4 address and a MAC address.
    pub fn arp_discover(
        interface: &Interface,
        targets: &[IpAddr],
        timeout: Duration,
    ) -> Result<Vec<(IpAddr, MacAddr)>> {
        let transport = L2Transport::open(interface)?;
        let mut queue: Vec<Ipv4Addr> = Vec::new();
        let mut wanted: HashSet<Ipv4Addr> = HashSet::new();
        for target in targets {
            if let IpAddr::V4(address) = target {
                if *address != Ipv4Addr::UNSPECIFIED && wanted.insert(*address) {
                    queue.push(*address);
                }
            }
        }
        if queue.is_empty() {
            return Ok(Vec::new());
        }
        let deadline = Instant::now() + timeout;
        let mut replies: HashMap<Ipv4Addr, MacAddr> = HashMap::new();
        let mut scratch = vec![0u8; 2048];
        let mut index = 0usize;
        while index < queue.len() && Instant::now() < deadline {
            let end = (index + ARP_BATCH_SIZE).min(queue.len());
            for target in &queue[index..end] {
                let request =
                    build_arp_request(transport.source_mac(), transport.source_ipv4(), *target);
                send_frame(
                    transport.arp_fd.raw(),
                    &transport.interface,
                    &request,
                    BROADCAST_MAC,
                )?;
            }
            index = end;
            let pause_deadline = Instant::now() + ARP_BATCH_PAUSE;
            let window_end = if pause_deadline < deadline {
                pause_deadline
            } else {
                deadline
            };
            collect_arp_replies(&transport, &mut scratch, &wanted, &mut replies, window_end)?;
        }
        collect_arp_replies(&transport, &mut scratch, &wanted, &mut replies, deadline)?;
        let mut output: Vec<(IpAddr, MacAddr)> = replies
            .into_iter()
            .map(|(address, mac)| (IpAddr::V4(address), mac))
            .collect();
        output.sort_by_key(|(address, _)| *address);
        Ok(output)
    }

    /// Collect ARP replies until `until`, inserting matches into `replies`.
    fn collect_arp_replies(
        transport: &L2Transport,
        scratch: &mut [u8],
        wanted: &HashSet<Ipv4Addr>,
        replies: &mut HashMap<Ipv4Addr, MacAddr>,
        until: Instant,
    ) -> Result<()> {
        loop {
            let now = Instant::now();
            if now >= until {
                break;
            }
            if !poll_read(transport.arp_fd.raw(), until - now)? {
                break;
            }
            match recv_frame(transport.arp_fd.raw(), scratch)? {
                Some((length, packet_type)) => {
                    if packet_type == PACKET_OUTGOING {
                        continue;
                    }
                    if let Some(arp) = parse_arp_frame(&scratch[..length]) {
                        if arp.operation == ARP_OPERATION_REPLY
                            && wanted.contains(&arp.sender_ip)
                            && !arp.sender_mac.is_broadcast()
                        {
                            replies.insert(arp.sender_ip, arp.sender_mac);
                            lock(&transport.neighbors).insert(arp.sender_ip, arp.sender_mac);
                        }
                    }
                }
                None => break,
            }
        }
        Ok(())
    }

    /// Read the default gateway for `interface` from `/proc/net/route`.
    fn read_default_gateway(interface: &str) -> Option<Ipv4Addr> {
        let contents = std::fs::read_to_string("/proc/net/route").ok()?;
        for line in contents.lines().skip(1) {
            let mut fields = line.split_whitespace();
            let name = fields.next()?;
            let destination = fields.next()?;
            let gateway = fields.next()?;
            if name != interface || destination != "00000000" {
                continue;
            }
            let raw = u32::from_str_radix(gateway, 16).ok()?;
            // /proc/net/route prints IPv4 addresses as host-order hex.
            return Some(Ipv4Addr::from(raw.swap_bytes()));
        }
        None
    }

    /// Open a raw packet socket and bind it to the interface index.
    fn open_packet_socket(interface: &Interface) -> Result<OwnedFd> {
        // The protocol argument is in network byte order, as is `sll_protocol`.
        let protocol = (libc::ETH_P_ALL as u16).to_be() as libc::c_int;
        // SAFETY: socket(2) is called with constant, valid arguments.
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, protocol) };
        if fd < 0 {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        let owned = OwnedFd::new(fd);
        let mut address: libc::sockaddr_ll = {
            // SAFETY: `sockaddr_ll` is a plain-old-data structure for which all
            // zero bytes are a valid value.
            unsafe { std::mem::zeroed() }
        };
        address.sll_family = libc::AF_PACKET as libc::c_ushort;
        address.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        address.sll_ifindex = interface.index as libc::c_int;
        // SAFETY: `address` is fully initialised and the length matches its type.
        let rc = unsafe {
            libc::bind(
                owned.raw(),
                &address as *const libc::sockaddr_ll as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        let buffer_size: libc::c_int = 4 * 1024 * 1024;
        // SAFETY: the pointer and length describe an initialised c_int.
        unsafe {
            libc::setsockopt(
                owned.raw(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &buffer_size as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        Ok(owned)
    }

    /// Send one complete Ethernet frame out of `interface`.
    fn send_frame(
        fd: libc::c_int,
        interface: &Interface,
        frame: &[u8],
        destination: MacAddr,
    ) -> Result<()> {
        let mut address: libc::sockaddr_ll = {
            // SAFETY: `sockaddr_ll` is a plain-old-data structure for which all
            // zero bytes are a valid value.
            unsafe { std::mem::zeroed() }
        };
        address.sll_family = libc::AF_PACKET as libc::c_ushort;
        address.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        address.sll_ifindex = interface.index as libc::c_int;
        address.sll_halen = 6;
        address.sll_addr[..6].copy_from_slice(&destination.0);
        // SAFETY: `frame` is a valid slice and `address` is fully initialised.
        let rc = unsafe {
            libc::sendto(
                fd,
                frame.as_ptr() as *const libc::c_void,
                frame.len(),
                0,
                &address as *const libc::sockaddr_ll as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    }

    /// Receive one frame, returning its length and `sll_pkttype`.
    fn recv_frame(fd: libc::c_int, buffer: &mut [u8]) -> Result<Option<(usize, u8)>> {
        let mut address: libc::sockaddr_ll = {
            // SAFETY: `sockaddr_ll` is a plain-old-data structure for which all
            // zero bytes are a valid value.
            unsafe { std::mem::zeroed() }
        };
        let mut address_len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
        // SAFETY: `buffer` is writable for its length and `address` is a valid
        // writable sockaddr_ll of the length passed.
        let received = unsafe {
            libc::recvfrom(
                fd,
                buffer.as_mut_ptr() as *mut libc::c_void,
                buffer.len(),
                libc::MSG_DONTWAIT,
                &mut address as *mut libc::sockaddr_ll as *mut libc::sockaddr,
                &mut address_len,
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
        Ok(Some((received as usize, address.sll_pkttype)))
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::*;

    /// A layer-2 transport placeholder for platforms without `AF_PACKET`.
    ///
    /// The type exists so the public API is identical on every platform, but
    /// nothing can be opened and every operation reports
    /// [`Error::TransportUnavailable`].
    pub struct L2Transport;

    impl L2Transport {
        /// Always fails: `AF_PACKET` is Linux-only.
        pub fn open(interface: &Interface) -> Result<Self> {
            let _ = interface;
            Err(unavailable())
        }

        /// Always fails: neighbor resolution needs `AF_PACKET`.
        pub fn resolve(&self, target: Ipv4Addr, timeout: Duration) -> Result<MacAddr> {
            let _ = (target, timeout);
            Err(unavailable())
        }
    }

    impl Transport for L2Transport {
        fn caps(&self) -> TransportCaps {
            TransportCaps::default()
        }

        fn send_batch(&self, pkts: &[OutboundPacket]) -> Result<usize> {
            let _ = pkts;
            Err(unavailable())
        }

        fn recv_batch<'a>(&'a self, buf: &'a mut [u8], timeout: Duration) -> Result<Vec<&'a [u8]>> {
            let _ = (buf, timeout);
            Err(unavailable())
        }

        fn name(&self) -> &'static str {
            "l2"
        }
    }

    /// Always fails: ARP discovery is only available on Linux.
    pub fn arp_discover(
        interface: &Interface,
        targets: &[IpAddr],
        timeout: Duration,
    ) -> Result<Vec<(IpAddr, MacAddr)>> {
        let _ = (interface, targets, timeout);
        Err(unavailable())
    }

    /// Build the platform-unavailable error reported by the stub.
    fn unavailable() -> Error {
        Error::TransportUnavailable(
            "the AF_PACKET layer-2 backend is only available on Linux".into(),
        )
    }
}

pub use platform::{arp_discover, L2Transport};

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_os = "linux"))]
    fn interface() -> Interface {
        Interface {
            name: "test0".to_string(),
            index: 7,
            mac: Some(MacAddr([0x02, 0, 0, 0, 0, 1])),
            ipv4: vec!["192.0.2.10/24".parse().expect("network")],
            ipv6: Vec::new(),
            mtu: 1500,
            supports_xdp: false,
        }
    }

    #[test]
    fn arp_request_has_expected_layout() {
        let source = MacAddr([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        let frame = build_arp_request(
            source,
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(192, 0, 2, 20),
        );
        assert_eq!(frame.len(), ETHERNET_HEADER_LEN + ARP_PAYLOAD_LEN);
        assert_eq!(&frame[0..6], &[0xff; 6]);
        assert_eq!(&frame[6..12], &source.0);
        assert_eq!(u16::from_be_bytes([frame[12], frame[13]]), ETHERTYPE_ARP);
        let arp = parse_arp_frame(&frame).expect("parse request");
        assert_eq!(arp.operation, ARP_OPERATION_REQUEST);
        assert_eq!(arp.sender_mac, source);
        assert_eq!(arp.sender_ip, Ipv4Addr::new(192, 0, 2, 10));
        assert_eq!(arp.target_mac, BROADCAST_MAC);
        assert_eq!(arp.target_ip, Ipv4Addr::new(192, 0, 2, 20));
    }

    #[test]
    fn arp_reply_round_trips() {
        let source = MacAddr([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let target = MacAddr([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        let frame = build_arp_reply(
            source,
            Ipv4Addr::new(192, 0, 2, 20),
            target,
            Ipv4Addr::new(192, 0, 2, 10),
        );
        assert_eq!(&frame[0..6], &target.0);
        let arp = parse_arp_frame(&frame).expect("parse reply");
        assert_eq!(arp.operation, ARP_OPERATION_REPLY);
        assert_eq!(arp.sender_mac, source);
        assert_eq!(arp.sender_ip, Ipv4Addr::new(192, 0, 2, 20));
        assert_eq!(arp.target_ip, Ipv4Addr::new(192, 0, 2, 10));
    }

    #[test]
    fn parse_arp_rejects_malformed_frames() {
        let frame = build_arp_request(
            MacAddr([0x02, 0, 0, 0, 0, 1]),
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(192, 0, 2, 20),
        );
        assert!(parse_arp_frame(&frame[..20]).is_none());
        let mut wrong_ethertype = frame.clone();
        wrong_ethertype[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        assert!(parse_arp_frame(&wrong_ethertype).is_none());
        let mut wrong_hardware_len = frame.clone();
        wrong_hardware_len[ETHERNET_HEADER_LEN + 4] = 8;
        assert!(parse_arp_frame(&wrong_hardware_len).is_none());
        let mut wrong_operation = frame;
        wrong_operation[ETHERNET_HEADER_LEN + 6..ETHERNET_HEADER_LEN + 8]
            .copy_from_slice(&9u16.to_be_bytes());
        assert!(parse_arp_frame(&wrong_operation).is_none());
    }

    #[test]
    fn ipv4_payload_strips_link_layer() {
        let ip = [
            0x45u8, 0, 0, 20, 0, 1, 0, 0, 64, 6, 0, 0, 192, 0, 2, 10, 192, 0, 2, 20,
        ];
        let frame = ethernet_frame(
            BROADCAST_MAC,
            MacAddr([0x02, 0, 0, 0, 0, 1]),
            ETHERTYPE_IPV4,
            &ip,
        );
        assert_eq!(ipv4_payload(&frame), Some(&ip[..]));

        let arp = build_arp_request(
            MacAddr([0x02, 0, 0, 0, 0, 1]),
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(192, 0, 2, 20),
        );
        assert!(ipv4_payload(&arp).is_none());

        let mut vlan = vec![0u8; ETHERNET_HEADER_LEN];
        vlan[0..6].copy_from_slice(&BROADCAST_MAC.0);
        vlan[12..14].copy_from_slice(&ETHERTYPE_VLAN.to_be_bytes());
        vlan.extend_from_slice(&[0x00, 0x64]);
        vlan.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        vlan.extend_from_slice(&ip);
        assert_eq!(ipv4_payload(&vlan), Some(&ip[..]));

        assert!(ipv4_payload(&frame[..10]).is_none());
    }

    #[test]
    fn neighbor_cache_stores_and_overwrites() {
        let mut cache = NeighborCache::default();
        let address = Ipv4Addr::new(192, 0, 2, 20);
        assert!(cache.get(address).is_none());
        cache.insert(address, MacAddr([1, 2, 3, 4, 5, 6]));
        assert_eq!(cache.get(address), Some(MacAddr([1, 2, 3, 4, 5, 6])));
        cache.insert(address, MacAddr([6, 5, 4, 3, 2, 1]));
        assert_eq!(cache.get(address), Some(MacAddr([6, 5, 4, 3, 2, 1])));
        assert_eq!(cache.len(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root and a real network interface"]
    fn opens_a_real_interface() {
        let list = crate::interfaces::interfaces().expect("interfaces");
        let Some(interface) = list
            .into_iter()
            .find(|candidate| candidate.first_ipv4().is_some() && candidate.mac.is_some())
        else {
            return;
        };
        let transport = L2Transport::open(&interface).expect("open layer-2 transport");
        assert!(transport.caps().l2);
        assert_eq!(transport.name(), "l2");
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn layer_two_is_unavailable_off_linux() {
        let interface = interface();
        assert!(matches!(
            L2Transport::open(&interface),
            Err(Error::TransportUnavailable(_))
        ));
        assert!(matches!(
            arp_discover(
                &interface,
                &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20))],
                Duration::from_millis(10)
            ),
            Err(Error::TransportUnavailable(_))
        ));
    }
}
