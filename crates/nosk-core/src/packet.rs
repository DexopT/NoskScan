//! Packet parsing into a backend-independent view.

use std::net::{IpAddr, SocketAddr};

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

    /// Return the four-tuple `(src, src_port, dst_port)` of the embedded packet
    /// carried by an ICMP error, if present.
    pub fn embedded_tuple(&self) -> Option<(IpAddr, u16, u16)> {
        if !self.is_icmp_unreachable() {
            return None;
        }
        let inner = parse(&self.payload)?;
        Some((inner.src?, inner.src_port?, inner.dst_port?))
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

/// Parse an IPv4/IPv6 packet, falling back to an Ethernet frame when needed.
pub fn parse(bytes: &[u8]) -> Option<ParsedPacket> {
    let sliced = SlicedPacket::from_ip(bytes)
        .or_else(|_| SlicedPacket::from_ethernet(bytes))
        .ok()?;
    let mut parsed = ParsedPacket {
        raw: bytes.to_vec(),
        ..ParsedPacket::default()
    };
    match sliced.net.as_ref()? {
        NetSlice::Ipv4(ipv4) => {
            let header = ipv4.header();
            parsed.src = Some(IpAddr::V4(header.source_addr()));
            parsed.dst = Some(IpAddr::V4(header.destination_addr()));
            parsed.protocol = Some(protocol_from_u8(u8::from(header.protocol())));
            parsed.ttl = Some(header.ttl());
            parsed.ip_id = Some(header.identification());
            parsed.ip_df = header.dont_fragment();
        }
        NetSlice::Ipv6(ipv6) => {
            let header = ipv6.header();
            parsed.src = Some(IpAddr::V6(header.source_addr()));
            parsed.dst = Some(IpAddr::V6(header.destination_addr()));
            parsed.protocol = Some(protocol_from_u8(u8::from(header.next_header())));
            parsed.ttl = Some(header.hop_limit());
        }
    }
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
}
