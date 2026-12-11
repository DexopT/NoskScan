//! Packet parsing into a backend-independent view.
//!
//! Besides the protocols etherparse dissects (TCP, UDP, ICMP), this module
//! understands the SCTP common header and SCTP chunk types, and can build an
//! SCTP INIT probe packet. SCTP is carried opaquely by the kernel, so noskscan
//! owns both the header layout and the CRC-32c checksum.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use nosk_common::{Protocol, ScanTechnique};
use nosk_transport::TcpFlags;
use serde::{Deserialize, Serialize};

/// A structured view of an IP packet used by correlation and probe classifiers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedPacket {
    /// Source IP address.
    pub src: Option<IpAddr>,
    /// Destination IP address.
    pub dst: Option<IpAddr>,
    /// Transport protocol.
    pub protocol: Option<Protocol>,
    /// Source port for TCP, UDP, or SCTP.
    pub src_port: Option<u16>,
    /// Destination port for TCP, UDP, or SCTP.
    pub dst_port: Option<u16>,
    /// TCP control flags.
    pub tcp_flags: Option<TcpFlags>,
    /// TCP sequence number.
    pub tcp_seq: Option<u32>,
    /// TCP acknowledgment number.
    pub tcp_ack: Option<u32>,
    /// TCP receive window.
    pub tcp_window: Option<u16>,
    /// IP time-to-live or hop limit.
    pub ttl: Option<u8>,
    /// IPv4 identification field.
    pub ip_id: Option<u16>,
    /// Whether the IPv4 don't-fragment bit is set.
    pub ip_df: bool,
    /// ICMP type.
    pub icmp_type: Option<u8>,
    /// ICMP code.
    pub icmp_code: Option<u8>,
    /// Type of the first SCTP chunk, when the packet carries an SCTP payload.
    #[serde(default)]
    pub sctp_chunk_type: Option<u8>,
    /// Verification tag from the SCTP common header.
    #[serde(default)]
    pub sctp_verification_tag: Option<u32>,
    /// Transport payload.
    pub payload: Vec<u8>,
    /// Exact bytes that were parsed.
    pub raw: Vec<u8>,
}

impl ParsedPacket {
    /// Build a minimal parsed packet for evidence produced without a wire packet.
    pub fn synthetic(peer: SocketAddr, local_port: u16) -> Self {
        Self {
            src: Some(peer.ip()),
            dst: None,
            protocol: Some(Protocol::Tcp),
            src_port: Some(peer.port()),
            dst_port: Some(local_port),
            ..Self::default()
        }
    }

    /// Build a parsed packet directly from fields, for tests and synthetic evidence.
    #[allow(clippy::too_many_arguments)]
    pub fn from_fields(
        src: IpAddr,
        dst: IpAddr,
        protocol: Protocol,
        src_port: Option<u16>,
        dst_port: Option<u16>,
        flags: Option<TcpFlags>,
        seq: Option<u32>,
        ack: Option<u32>,
    ) -> Self {
        Self {
            src: Some(src),
            dst: Some(dst),
            protocol: Some(protocol),
            src_port,
            dst_port,
            tcp_flags: flags,
            tcp_seq: seq,
            tcp_ack: ack,
            ..Self::default()
        }
    }

    /// Return `true` when this is a TCP SYN/ACK segment.
    pub fn is_syn_ack(&self) -> bool {
        self.tcp_flags
            .map(|flags| flags.syn && flags.ack && !flags.rst)
            .unwrap_or(false)
    }

    /// Return `true` when this is a TCP RST segment.
    pub fn is_rst(&self) -> bool {
        self.tcp_flags.map(|flags| flags.rst).unwrap_or(false)
    }

    /// Return `true` when this is an ICMP destination-unreachable message.
    pub fn is_icmp_unreachable(&self) -> bool {
        self.icmp_type == Some(3) || self.icmp_type == Some(1)
    }

    /// Return `true` when this is an ICMP protocol-unreachable message
    /// (type 3, code 2): the host explicitly answered that it does not
    /// implement the probed IP protocol.
    pub fn is_icmp_protocol_unreachable(&self) -> bool {
        self.icmp_type == Some(3) && self.icmp_code == Some(2)
    }

    /// Return the four-tuple `(src, src_port, dst_port)` of the embedded packet
    /// carried by an ICMP error, if present.
    pub fn embedded_tuple(&self) -> Option<(IpAddr, u16, u16)> {
        if !self.is_icmp_unreachable() {
            return None;
        }
        let inner = parse(&self.payload)?;
        Some((inner.src?, inner.src_port?, inner.dst_port?))
    }

    /// Parse the IPv4 packet embedded in an ICMP error payload.
    ///
    /// This parser works directly on the quoted bytes instead of round-tripping
    /// through [`parse`], because RFC 792 only requires the original IP header
    /// plus the first eight payload bytes to be quoted. Eight bytes are enough
    /// for the SCTP and UDP port pair but not for a complete TCP header, and
    /// etherparse rejects a truncated transport header outright. The quoted
    /// packet is the probe noskscan sent, so its destination is the scanned
    /// target and its source ports are the probe's source ports.
    ///
    /// Returns `None` when the packet is not an ICMP error, when no IPv4 packet
    /// is quoted, or when the quoted transport header is too short to prove a
    /// port pair.
    pub fn embedded_ip(&self) -> Option<EmbeddedPacket> {
        if !self.is_icmp_unreachable() {
            return None;
        }
        let data = self.payload.as_slice();
        if data.len() < 20 || data[0] >> 4 != 4 {
            return None;
        }
        let header_len = usize::from(data[0] & 0x0f) * 4;
        if header_len < 20 || data.len() < header_len {
            return None;
        }
        let protocol = protocol_from_u8(data[9]);
        let src = IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15]));
        let dst = IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19]));
        let transport = &data[header_len..];
        let (src_port, dst_port) =
            if matches!(protocol, Protocol::Tcp | Protocol::Udp | Protocol::Sctp) {
                let ports = transport.get(0..4)?;
                (
                    Some(u16::from_be_bytes([ports[0], ports[1]])),
                    Some(u16::from_be_bytes([ports[2], ports[3]])),
                )
            } else {
                (None, None)
            };
        let sctp_chunk_type = if protocol == Protocol::Sctp {
            transport.get(12).copied()
        } else {
            None
        };
        Some(EmbeddedPacket {
            src,
            dst,
            protocol,
            src_port,
            dst_port,
            sctp_chunk_type,
        })
    }

    /// Return the technique name for provenance, based on the flags observed.
    pub fn technique_hint(&self) -> Option<ScanTechnique> {
        self.tcp_flags.map(|flags| {
            if flags.syn && !flags.ack {
                ScanTechnique::Syn
            } else if flags.fin && flags.psh && flags.urg {
                ScanTechnique::Xmas
            } else if flags.fin {
                ScanTechnique::Fin
            } else if !flags.fin
                && !flags.syn
                && !flags.rst
                && !flags.psh
                && !flags.urg
                && !flags.ack
            {
                ScanTechnique::Null
            } else {
                ScanTechnique::Ack
            }
        })
    }
}

/// A minimal view of the IP packet quoted by an ICMP error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EmbeddedPacket {
    /// Source address of the quoted packet (the local scanning address).
    pub src: IpAddr,
    /// Destination address of the quoted packet (the scanned target).
    pub dst: IpAddr,
    /// Protocol number carried by the quoted packet.
    pub protocol: Protocol,
    /// Source port of the quoted packet, for TCP, UDP, and SCTP.
    pub src_port: Option<u16>,
    /// Destination port of the quoted packet, for TCP, UDP, and SCTP.
    pub dst_port: Option<u16>,
    /// First SCTP chunk type of the quoted packet, when quoted far enough.
    pub sctp_chunk_type: Option<u8>,
}

/// SCTP chunk type for an INIT chunk (RFC 4960 §3.3.2).
///
/// Note that chunk type 0 is DATA (RFC 4960 §3.3.1); an SCTP scanner must send
/// type 1 for a target's SCTP stack to answer with INIT ACK or ABORT.
pub const SCTP_CHUNK_INIT: u8 = 1;
/// SCTP chunk type for an INIT ACK chunk (RFC 4960 §3.3.3).
pub const SCTP_CHUNK_INIT_ACK: u8 = 2;
/// SCTP chunk type for an ABORT chunk (RFC 4960 §3.3.7).
pub const SCTP_CHUNK_ABORT: u8 = 6;

/// Length of the SCTP common header in bytes.
pub const SCTP_COMMON_HEADER_LEN: usize = 12;
/// Length of a fixed INIT chunk with no optional parameters.
pub const SCTP_INIT_CHUNK_LEN: usize = 20;

/// The fields of an SCTP common header plus the first chunk type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SctpHeader {
    /// SCTP source port.
    pub src_port: u16,
    /// SCTP destination port.
    pub dst_port: u16,
    /// Verification tag.
    pub verification_tag: u32,
    /// Checksum carried in the packet, decoded as the little-endian CRC-32c.
    pub checksum: u32,
    /// Type of the first chunk, when at least one chunk byte is present.
    pub chunk_type: Option<u8>,
}

/// Parse the SCTP common header and the first chunk type from an IP payload.
///
/// Returns `None` when fewer than [`SCTP_COMMON_HEADER_LEN`] bytes are present.
pub fn parse_sctp(payload: &[u8]) -> Option<SctpHeader> {
    if payload.len() < SCTP_COMMON_HEADER_LEN {
        return None;
    }
    Some(SctpHeader {
        src_port: u16::from_be_bytes([payload[0], payload[1]]),
        dst_port: u16::from_be_bytes([payload[2], payload[3]]),
        verification_tag: u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]),
        checksum: u32::from_le_bytes([payload[8], payload[9], payload[10], payload[11]]),
        chunk_type: payload.get(SCTP_COMMON_HEADER_LEN).copied(),
    })
}

/// CRC-32c (Castagnoli) as used by SCTP, using the reflected polynomial
/// `0x82f63b78` and an initial/final inversion.
///
/// A bitwise implementation is deliberate: SCTP probes are tiny, so a table
/// would only add a static without measurable throughput.
pub fn crc32c(data: &[u8]) -> u32 {
    const POLYNOMIAL: u32 = 0x82f6_3b78;
    let mut crc = 0xffff_ffffu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLYNOMIAL & mask);
        }
    }
    !crc
}

/// Build an SCTP INIT packet: common header, INIT chunk, and CRC-32c checksum.
///
/// The verification tag is zero because an INIT opens the association
/// (RFC 4960 §3.3.2). The CRC-32c covers the whole packet with the checksum
/// field zeroed and is stored little-endian (RFC 4960 §6.8 / Appendix B).
pub fn build_sctp_init(
    src_port: u16,
    dst_port: u16,
    initiate_tag: u32,
    initial_tsn: u32,
) -> Vec<u8> {
    let mut packet = vec![0u8; SCTP_COMMON_HEADER_LEN + SCTP_INIT_CHUNK_LEN];
    packet[0..2].copy_from_slice(&src_port.to_be_bytes());
    packet[2..4].copy_from_slice(&dst_port.to_be_bytes());
    // Verification tag (4..8) is zero, and the checksum (8..12) starts zeroed.
    packet[12] = SCTP_CHUNK_INIT;
    packet[13] = 0;
    packet[14..16].copy_from_slice(&(SCTP_INIT_CHUNK_LEN as u16).to_be_bytes());
    packet[16..20].copy_from_slice(&initiate_tag.to_be_bytes());
    // Advertised receiver window credit.
    packet[20..24].copy_from_slice(&65_535u32.to_be_bytes());
    // Number of outbound and inbound streams.
    packet[24..26].copy_from_slice(&10u16.to_be_bytes());
    packet[26..28].copy_from_slice(&10u16.to_be_bytes());
    packet[28..32].copy_from_slice(&initial_tsn.to_be_bytes());
    let checksum = crc32c(&packet);
    packet[8..12].copy_from_slice(&checksum.to_le_bytes());
    packet
}

/// Parse an IPv4/IPv6 packet, falling back to an Ethernet frame when needed.
pub fn parse(bytes: &[u8]) -> Option<ParsedPacket> {
    let sliced = SlicedPacket::from_ip(bytes)
        .or_else(|_| SlicedPacket::from_ethernet(bytes))
        .ok()?;
    let mut parsed = ParsedPacket {
        raw: bytes.to_vec(),
        ..ParsedPacket::default()
    };
    // The IP payload is needed for protocols etherparse does not dissect
    // (SCTP, GRE, ESP, AH, ...). It is only used when no transport slice exists.
    let ip_payload: &[u8] = match sliced.net.as_ref()? {
        NetSlice::Ipv4(ipv4) => {
            let header = ipv4.header();
            parsed.src = Some(IpAddr::V4(header.source_addr()));
            parsed.dst = Some(IpAddr::V4(header.destination_addr()));
            parsed.protocol = Some(protocol_from_u8(u8::from(header.protocol())));
            parsed.ttl = Some(header.ttl());
            parsed.ip_id = Some(header.identification());
            parsed.ip_df = header.dont_fragment();
            ipv4.payload().payload
        }
        NetSlice::Ipv6(ipv6) => {
            let header = ipv6.header();
            parsed.src = Some(IpAddr::V6(header.source_addr()));
            parsed.dst = Some(IpAddr::V6(header.destination_addr()));
            parsed.protocol = Some(protocol_from_u8(u8::from(header.next_header())));
            parsed.ttl = Some(header.hop_limit());
            ipv6.payload().payload
        }
    };
    if let Some(transport) = sliced.transport.as_ref() {
        match transport {
            TransportSlice::Tcp(tcp) => {
                parsed.payload = tcp.payload().to_vec();
                parsed.protocol = Some(Protocol::Tcp);
                parsed.src_port = Some(tcp.source_port());
                parsed.dst_port = Some(tcp.destination_port());
                parsed.tcp_seq = Some(tcp.sequence_number());
                parsed.tcp_ack = Some(tcp.acknowledgment_number());
                parsed.tcp_window = Some(tcp.window_size());
                parsed.tcp_flags = Some(TcpFlags {
                    fin: tcp.fin(),
                    syn: tcp.syn(),
                    rst: tcp.rst(),
                    psh: tcp.psh(),
                    ack: tcp.ack(),
                    urg: tcp.urg(),
                    ece: tcp.ece(),
                    cwr: tcp.cwr(),
                });
            }
            TransportSlice::Udp(udp) => {
                parsed.payload = udp.payload().to_vec();
                parsed.protocol = Some(Protocol::Udp);
                parsed.src_port = Some(udp.source_port());
                parsed.dst_port = Some(udp.destination_port());
            }
            TransportSlice::Icmpv4(icmp) => {
                parsed.payload = icmp.payload().to_vec();
                parsed.protocol = Some(Protocol::Icmp);
                parsed.icmp_type = Some(icmp.type_u8());
                parsed.icmp_code = Some(icmp.code_u8());
            }
            TransportSlice::Icmpv6(icmp) => {
                parsed.payload = icmp.payload().to_vec();
                parsed.protocol = Some(Protocol::Icmp);
                parsed.icmp_type = Some(icmp.type_u8());
                parsed.icmp_code = Some(icmp.code_u8());
            }
        }
    } else {
        // No transport slice: keep the raw IP payload so callers can inspect
        // protocols etherparse does not dissect.
        parsed.payload = ip_payload.to_vec();
    }
    if parsed.protocol == Some(Protocol::Sctp) {
        if let Some(header) = parse_sctp(&parsed.payload) {
            parsed.src_port = Some(header.src_port);
            parsed.dst_port = Some(header.dst_port);
            parsed.sctp_chunk_type = header.chunk_type;
            parsed.sctp_verification_tag = Some(header.verification_tag);
        }
    }
    Some(parsed)
}

/// Convert an IP protocol number into the shared [`Protocol`] type.
pub const fn protocol_from_u8(number: u8) -> Protocol {
    match number {
        6 => Protocol::Tcp,
        17 => Protocol::Udp,
        132 => Protocol::Sctp,
        1 => Protocol::Icmp,
        other => Protocol::IpProto(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::PacketBuilder;

    #[test]
    fn parses_ipv4_tcp() {
        let builder = PacketBuilder::ipv4([127, 0, 0, 1], [127, 0, 0, 1], 64)
            .tcp(40000, 80, 123, 64240)
            .syn();
        let mut packet = Vec::new();
        builder.write(&mut packet, &[]).expect("build");
        let parsed = parse(&packet).expect("parse");
        assert_eq!(parsed.protocol, Some(Protocol::Tcp));
        assert_eq!(parsed.src_port, Some(40000));
        assert_eq!(parsed.dst_port, Some(80));
        assert!(parsed.tcp_flags.map(|f| f.syn).unwrap_or(false));
    }

    #[test]
    fn synthetic_packet_helpers() {
        let packet = ParsedPacket::from_fields(
            "127.0.0.1".parse().expect("ip"),
            "127.0.0.1".parse().expect("ip"),
            Protocol::Tcp,
            Some(1234),
            Some(80),
            Some(TcpFlags::syn_ack()),
            Some(99),
            Some(1),
        );
        assert!(packet.is_syn_ack());
        assert!(!packet.is_rst());
    }

    #[test]
    fn crc32c_matches_the_known_vector() {
        // The standard CRC-32c check value for "123456789".
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
        assert_eq!(crc32c(b""), 0);
    }

    #[test]
    fn sctp_init_round_trips_through_the_parser() {
        let packet = build_sctp_init(40_000, 80, 0xdead_beef, 0x0000_0001);
        assert_eq!(packet.len(), SCTP_COMMON_HEADER_LEN + SCTP_INIT_CHUNK_LEN);
        assert_eq!(packet[12], 1, "RFC 4960 defines INIT as chunk type 1");
        let header = parse_sctp(&packet).expect("common header");
        assert_eq!(header.src_port, 40_000);
        assert_eq!(header.dst_port, 80);
        assert_eq!(header.verification_tag, 0, "INIT opens the association");
        assert_eq!(header.chunk_type, Some(SCTP_CHUNK_INIT));

        // The stored checksum is the little-endian CRC-32c of the packet with
        // the checksum field zeroed.
        let mut zeroed = packet.clone();
        zeroed[8..12].fill(0);
        assert_eq!(header.checksum, crc32c(&zeroed));
    }

    #[test]
    fn parse_extracts_sctp_fields_from_an_ipv4_packet() {
        let payload = build_sctp_init(40_000, 80, 0x0102_0304, 7);
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 132;
        packet[12..16].copy_from_slice(&[192, 0, 2, 10]);
        packet[16..20].copy_from_slice(&[192, 0, 2, 20]);
        packet.extend_from_slice(&payload);
        let parsed = parse(&packet).expect("parse");
        assert_eq!(parsed.protocol, Some(Protocol::Sctp));
        assert_eq!(parsed.src_port, Some(40_000));
        assert_eq!(parsed.dst_port, Some(80));
        assert_eq!(parsed.sctp_chunk_type, Some(SCTP_CHUNK_INIT));
        assert_eq!(parsed.sctp_verification_tag, Some(0));
        assert_eq!(parsed.payload, payload);
    }

    #[test]
    fn opaque_ip_payloads_are_retained() {
        // A GRE (protocol 47) packet: etherparse leaves the payload opaque.
        let mut packet = vec![0u8; 24];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&24u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 47;
        packet[12..16].copy_from_slice(&[192, 0, 2, 20]);
        packet[16..20].copy_from_slice(&[192, 0, 2, 10]);
        packet[20..24].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        let parsed = parse(&packet).expect("parse");
        assert_eq!(parsed.protocol, Some(Protocol::IpProto(47)));
        assert_eq!(parsed.payload, vec![0xaa, 0xbb, 0xcc, 0xdd]);
        assert_eq!(parsed.src_port, None);
    }

    fn icmp_error_with_embedded(embedded: &[u8]) -> ParsedPacket {
        let mut packet = ParsedPacket {
            protocol: Some(Protocol::Icmp),
            icmp_type: Some(3),
            icmp_code: Some(2),
            ..ParsedPacket::default()
        };
        packet.payload = embedded.to_vec();
        packet
    }

    fn ipv4_header(protocol: u8, src: [u8; 4], dst: [u8; 4], payload_len: usize) -> Vec<u8> {
        let mut header = vec![0u8; 20];
        header[0] = 0x45;
        header[2..4].copy_from_slice(&((20 + payload_len) as u16).to_be_bytes());
        header[8] = 64;
        header[9] = protocol;
        header[12..16].copy_from_slice(&src);
        header[16..20].copy_from_slice(&dst);
        header
    }

    #[test]
    fn embedded_ip_parses_sctp_ports_and_protocol() {
        let mut embedded = ipv4_header(132, [192, 0, 2, 10], [192, 0, 2, 20], 8);
        embedded.extend_from_slice(&[0x9c, 0x40, 0x00, 0x50, 0, 0, 0, 0]);
        let packet = icmp_error_with_embedded(&embedded);
        let inner = packet.embedded_ip().expect("embedded packet");
        assert_eq!(inner.src, "192.0.2.10".parse::<IpAddr>().expect("ip"));
        assert_eq!(inner.dst, "192.0.2.20".parse::<IpAddr>().expect("ip"));
        assert_eq!(inner.protocol, Protocol::Sctp);
        assert_eq!(inner.src_port, Some(40_000));
        assert_eq!(inner.dst_port, Some(80));
    }

    #[test]
    fn embedded_ip_parses_protocol_only_packets() {
        let embedded = ipv4_header(47, [192, 0, 2, 10], [192, 0, 2, 20], 0);
        let packet = icmp_error_with_embedded(&embedded);
        let inner = packet.embedded_ip().expect("embedded packet");
        assert_eq!(inner.protocol, Protocol::IpProto(47));
        assert_eq!(inner.src_port, None);
        assert_eq!(inner.dst_port, None);
    }

    #[test]
    fn parse_extracts_the_quoted_packet_from_a_wire_icmp_error() {
        // Build the ICMP error by hand: IPv4 header (router -> scanner), ICMP
        // type 3 code 2, unused word, and the quoted probe.
        let quoted = ipv4_header(132, [192, 0, 2, 10], [192, 0, 2, 20], 8);
        let mut quoted = quoted;
        quoted.extend_from_slice(&[0x9c, 0x40, 0x00, 0x50, 0, 0, 0, 0]);
        let mut packet = ipv4_header(1, [192, 0, 2, 30], [192, 0, 2, 10], 8 + quoted.len());
        packet.extend_from_slice(&[3, 2, 0, 0, 0, 0, 0, 0]);
        packet.extend_from_slice(&quoted);
        let parsed = parse(&packet).expect("parse");
        assert_eq!(parsed.protocol, Some(Protocol::Icmp));
        assert_eq!(parsed.icmp_type, Some(3));
        assert_eq!(parsed.icmp_code, Some(2));
        assert!(parsed.is_icmp_protocol_unreachable());
        let inner = parsed.embedded_ip().expect("quoted probe");
        assert_eq!(inner.dst, "192.0.2.20".parse::<IpAddr>().expect("ip"));
        assert_eq!(inner.protocol, Protocol::Sctp);
        assert_eq!(inner.src_port, Some(40_000));
        assert_eq!(inner.dst_port, Some(80));
    }
}
