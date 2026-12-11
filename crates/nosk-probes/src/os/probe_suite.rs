//! The canonical Nmap-style OS probe suite used for active fingerprinting.
//!
//! Nmap's OS detection sends a fixed family of probes and derives its
//! fingerprint from how the target answers each one. This module models that
//! suite with exactly [`PROBE_COUNT`] probes:
//!
//! | # | Probe | Family | Purpose |
//! |---|-------|--------|---------|
//! | 1 | [`ProbeSpec`] `SEQ`  | TSEQ sequence  | first IP-ID / ISN sample |
//! | 2 | `OPS`  | TSEQ options   | TCP option ordering preference |
//! | 3 | `WIN`  | TSEQ window    | receive-window reaction |
//! | 4 | `ECN`  | TSEQ ECN       | explicit-congestion-notification handling |
//! | 5 | `T1`   | T1             | SYN with full options, DF set |
//! | 6 | `T2`   | T2             | SYN without options, DF clear |
//! | 7 | `T3`   | T3             | SYN, options, zero probe window |
//! | 8 | `T4`   | T4             | ACK with options, DF set |
//! | 9 | `T5`   | T5             | SYN, options, all-ones probe window |
//! | 10 | `T6`  | T6             | ACK with options, DF clear |
//! | 11 | `T7`  | T7             | SYN, options, zero window, DF clear |
//! | 12 | `U1`  | U1             | UDP datagram to a closed port |
//! | 13 | `IE1` | IE             | smallest ICMP echo request sample |
//! | 14 | `IE2` | IE             | larger ICMP echo request sample |
//! | 15 | `SEQ2`| TSEQ sequence  | repeated ISN / IP-ID sample |
//! | 16 | `T1R` | T1             | repeated T1 sample for loss tolerance |
//!
//! The last two probes are the documented extra jobs that Nmap performs as
//! repeated samples; they keep the suite at exactly [`PROBE_COUNT`] jobs while
//! covering the canonical TSEQ (`SEQ`/`OPS`/`WIN`/`ECN`), `T1`-`T7`, `U1` and
//! `IE` families.
//!
//! # Transport limitations
//!
//! A probe is a complete description of an Nmap probe: TCP flags, sequence and
//! acknowledgment numbers, probe window, TCP options, TTL, TOS, IPv4 ID, DF,
//! destination port and payload. The raw IPv4 transport in `nosk-transport`
//! currently builds a fixed 20-byte TCP header with a fixed window and no TCP
//! options and cannot set the DF bit on outbound packets, so
//! [`ProbeSpec::build`] carries every field that transport can express: flags,
//! sequence, acknowledgment, IPv4 ID, TTL, TOS, source port, payload and
//! destination. The full window/option definitions remain part of the spec so
//! extraction, tests, and a future transport that exposes those overrides
//! share one authoritative definition; [`ProbeSpec::encode_tcp_options`]
//! exposes the exact wire encoding.

use std::net::{Ipv4Addr, SocketAddr};

use nosk_common::{Protocol, ScanTechnique};
use nosk_transport::{OutboundPacket, TcpFlags};

/// Number of probes in the OS probe suite.
pub const PROBE_COUNT: usize = 16;

/// A TCP option in a probe definition.
///
/// The values are encoded verbatim in wire format by [`TcpOption::encode`];
/// callers are responsible for keeping a list 4-byte aligned, which every
/// probe in [`suite`] does.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpOption {
    /// Maximum segment size (kind 2, length 4).
    Mss(u16),
    /// SACK permitted (kind 4, length 2).
    SackPermitted,
    /// Timestamp (kind 8, length 10) with the value and echo fields.
    Timestamp(u32, u32),
    /// Window scale (kind 3, length 3).
    WindowScale(u8),
    /// One-byte NOP padding (kind 1).
    Nop,
    /// End of option list (kind 0).
    End,
    /// SACK blocks header (kind 5, length 2).
    Sack,
}

impl TcpOption {
    /// Return the wire-format option kind.
    pub const fn kind(self) -> u8 {
        match self {
            Self::Mss(_) => 2,
            Self::SackPermitted => 4,
            Self::Timestamp(_, _) => 8,
            Self::WindowScale(_) => 3,
            Self::Nop => 1,
            Self::End => 0,
            Self::Sack => 5,
        }
    }

    /// Append this option to `output` in wire format.
    pub fn encode(self, output: &mut Vec<u8>) {
        match self {
            Self::Mss(value) => {
                output.push(2);
                output.push(4);
                output.extend_from_slice(&value.to_be_bytes());
            }
            Self::SackPermitted => {
                output.push(4);
                output.push(2);
            }
            Self::Timestamp(value, echo) => {
                output.push(8);
                output.push(10);
                output.extend_from_slice(&value.to_be_bytes());
                output.extend_from_slice(&echo.to_be_bytes());
            }
            Self::WindowScale(scale) => {
                output.push(3);
                output.push(3);
                output.push(scale);
            }
            Self::Nop => output.push(1),
            Self::End => output.push(0),
            Self::Sack => {
                output.push(5);
                output.push(2);
            }
        }
    }
}

/// Encode a complete TCP option list in wire format.
///
/// The output is not padded. A valid TCP option area must be a multiple of four
/// bytes; every option list in [`suite`] is.
pub fn encode_options(options: &[TcpOption]) -> Vec<u8> {
    let mut output = Vec::with_capacity(options.len() * 4);
    for option in options {
        option.encode(&mut output);
    }
    output
}

/// The Nmap probe family a [`ProbeSpec`] belongs to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeFamily {
    /// TSEQ sequence-generation sample (`SEQ`).
    Sequence,
    /// TSEQ option-ordering test (`OPS`).
    Options,
    /// TSEQ receive-window test (`WIN`).
    Window,
    /// TSEQ explicit-congestion-notification test (`ECN`).
    Ecn,
    /// One of the numbered TCP probes `T1` through `T7`.
    Tcp(u8),
    /// The UDP probe `U1`.
    Udp,
    /// An ICMP echo probe (`IE1` or `IE2`).
    Icmp,
}

/// One OS probe definition.
///
/// Every field is public because the suite doubles as the documentation of
/// what is sent and as the source of the per-probe observation names used by
/// signature matching.
#[derive(Clone, Copy, Debug)]
pub struct ProbeSpec {
    /// Unique probe name, for example `T1`.
    pub name: &'static str,
    /// Nmap family this probe belongs to.
    pub family: ProbeFamily,
    /// One-line human description used in documentation and logs.
    pub description: &'static str,
    /// Transport protocol.
    pub protocol: Protocol,
    /// TCP control flags.
    pub tcp_flags: TcpFlags,
    /// Explicit TCP sequence number, when the probe pins it.
    pub tcp_seq: Option<u32>,
    /// Explicit TCP acknowledgment number, when the probe pins it.
    pub tcp_ack: Option<u32>,
    /// Probe-side TCP receive window (metadata; see module docs).
    pub tcp_window: u16,
    /// Ordered TCP options (metadata; see module docs).
    pub tcp_options: &'static [TcpOption],
    /// Explicit IPv4 identification field.
    pub ip_id: Option<u16>,
    /// IP time-to-live.
    pub ttl: u8,
    /// IP type-of-service byte.
    pub tos: u8,
    /// Whether the probe sets the IPv4 don't-fragment bit (metadata).
    pub df: bool,
    /// Destination port; zero for ICMP probes.
    pub dst_port: u16,
    /// Layer-4 payload bytes.
    pub payload: &'static [u8],
}

impl ProbeSpec {
    /// Return the destination socket address for `target`.
    pub fn destination(&self, target: Ipv4Addr) -> SocketAddr {
        SocketAddr::from((target, self.dst_port))
    }

    /// Return the scan technique used to tag this probe in provenance.
    pub fn technique(&self) -> ScanTechnique {
        match self.protocol {
            Protocol::Tcp if self.tcp_flags.ack && !self.tcp_flags.syn => ScanTechnique::Ack,
            Protocol::Tcp => ScanTechnique::Syn,
            Protocol::Udp => ScanTechnique::Udp,
            _ => ScanTechnique::IpProto,
        }
    }

    /// Build the outbound packet for this probe.
    ///
    /// `src_port` is pinned so that the matching response can be correlated by
    /// its destination port; [`crate::os::fingerprint`] allocates one source
    /// port per probe.
    pub fn build(&self, target: Ipv4Addr, src_port: u16) -> OutboundPacket {
        let mut packet =
            OutboundPacket::new(self.destination(target), self.protocol, self.technique());
        packet.tcp_flags = self.tcp_flags;
        packet.tcp_seq = self.tcp_seq;
        packet.tcp_ack = self.tcp_ack;
        packet.tcp_window = Some(self.tcp_window);
        packet.tcp_options = self.encode_tcp_options();
        packet.df = Some(self.df);
        packet.ip_id = self.ip_id;
        packet.src_port_override = Some(src_port);
        packet.ttl_override = Some(self.ttl);
        packet.tos_override = Some(self.tos);
        packet.payload = self.payload.to_vec();
        packet
    }

    /// Encode this probe's TCP option list in wire format.
    pub fn encode_tcp_options(&self) -> Vec<u8> {
        encode_options(self.tcp_options)
    }
}

const NO_OPTIONS: &[TcpOption] = &[];

/// Classic Linux/full option set: MSS, SACK, timestamp, NOP, window scale.
const OPTIONS_FULL: &[TcpOption] = &[
    TcpOption::Mss(1460),
    TcpOption::SackPermitted,
    TcpOption::Timestamp(0, 0),
    TcpOption::Nop,
    TcpOption::WindowScale(10),
];

/// Option-ordering probe: MSS, NOP, window scale, two NOPs, SACK.
const OPTIONS_OPS: &[TcpOption] = &[
    TcpOption::Mss(1460),
    TcpOption::Nop,
    TcpOption::WindowScale(10),
    TcpOption::Nop,
    TcpOption::Nop,
    TcpOption::SackPermitted,
];

const U1_PAYLOAD: [u8; 300] = [0x41; 300];
const IE1_PAYLOAD: [u8; 120] = [0x5a; 120];
const IE2_PAYLOAD: [u8; 150] = [0x5a; 150];

const FLAGS_SYN: TcpFlags = TcpFlags::syn();
const FLAGS_ACK: TcpFlags = TcpFlags::ack();
const FLAGS_SYN_ECN: TcpFlags = TcpFlags {
    fin: false,
    syn: true,
    rst: false,
    psh: false,
    ack: false,
    urg: false,
    ece: true,
    cwr: true,
};

static SUITE: [ProbeSpec; PROBE_COUNT] = [
    ProbeSpec {
        name: "SEQ",
        family: ProbeFamily::Sequence,
        description: "SYN packet used to sample sequence-number and IP-ID generation",
        protocol: Protocol::Tcp,
        tcp_flags: FLAGS_SYN,
        tcp_seq: Some(0x1234_5678),
        tcp_ack: None,
        tcp_window: 65_535,
        tcp_options: NO_OPTIONS,
        ip_id: None,
        ttl: 64,
        tos: 0,
        df: true,
        dst_port: 80,
        payload: &[],
    },
    ProbeSpec {
        name: "OPS",
        family: ProbeFamily::Options,
        description: "SYN packet that probes the target's TCP option ordering",
        protocol: Protocol::Tcp,
        tcp_flags: FLAGS_SYN,
        tcp_seq: Some(0x2345_6789),
        tcp_ack: None,
        tcp_window: 65_535,
        tcp_options: OPTIONS_OPS,
        ip_id: None,
        ttl: 64,
        tos: 0,
        df: true,
        dst_port: 80,
        payload: &[],
    },
    ProbeSpec {
        name: "WIN",
        family: ProbeFamily::Window,
        description: "SYN packet with a zero probe window to sample window handling",
        protocol: Protocol::Tcp,
        tcp_flags: FLAGS_SYN,
        tcp_seq: Some(0x3456_789a),
        tcp_ack: None,
        tcp_window: 0,
        tcp_options: OPTIONS_FULL,
        ip_id: None,
        ttl: 64,
        tos: 0,
        df: true,
        dst_port: 80,
        payload: &[],
    },
    ProbeSpec {
        name: "ECN",
        family: ProbeFamily::Ecn,
        description: "SYN packet with ECE and CWR set to probe ECN support",
        protocol: Protocol::Tcp,
        tcp_flags: FLAGS_SYN_ECN,
        tcp_seq: Some(0x4567_89ab),
        tcp_ack: None,
        tcp_window: 65_535,
        tcp_options: OPTIONS_FULL,
        ip_id: None,
        ttl: 64,
        tos: 0x02,
        df: true,
        dst_port: 80,
        payload: &[],
    },
    ProbeSpec {
        name: "T1",
        family: ProbeFamily::Tcp(1),
        description: "SYN with full options and DF set, the primary fingerprint probe",
        protocol: Protocol::Tcp,
        tcp_flags: FLAGS_SYN,
        tcp_seq: Some(0x5678_9abc),
        tcp_ack: None,
        tcp_window: 65_535,
        tcp_options: OPTIONS_FULL,
        ip_id: None,
        ttl: 64,
        tos: 0,
        df: true,
        dst_port: 80,
        payload: &[],
    },
    ProbeSpec {
        name: "T2",
        family: ProbeFamily::Tcp(2),
        description: "SYN without options and DF clear",
        protocol: Protocol::Tcp,
        tcp_flags: FLAGS_SYN,
        tcp_seq: Some(0x6789_abcd),
        tcp_ack: None,
        tcp_window: 65_535,
        tcp_options: NO_OPTIONS,
        ip_id: None,
        ttl: 64,
        tos: 0,
        df: false,
        dst_port: 80,
        payload: &[],
    },
    ProbeSpec {
        name: "T3",
        family: ProbeFamily::Tcp(3),
        description: "SYN with options, a zero probe window, and DF clear",
        protocol: Protocol::Tcp,
        tcp_flags: FLAGS_SYN,
        tcp_seq: Some(0x789a_bcde),
        tcp_ack: None,
        tcp_window: 0,
        tcp_options: OPTIONS_FULL,
        ip_id: None,
        ttl: 64,
        tos: 0,
        df: false,
        dst_port: 80,
        payload: &[],
    },
    ProbeSpec {
        name: "T4",
        family: ProbeFamily::Tcp(4),
        description: "ACK with options and DF set to sample acknowledgment handling",
        protocol: Protocol::Tcp,
        tcp_flags: FLAGS_ACK,
        tcp_seq: Some(0x89ab_cdef),
        tcp_ack: Some(0),
        tcp_window: 65_535,
        tcp_options: OPTIONS_FULL,
        ip_id: None,
        ttl: 64,
        tos: 0,
        df: true,
        dst_port: 80,
        payload: &[],
    },
    ProbeSpec {
        name: "T5",
        family: ProbeFamily::Tcp(5),
        description: "SYN with options, an all-ones probe window, and DF set",
        protocol: Protocol::Tcp,
        tcp_flags: FLAGS_SYN,
        tcp_seq: Some(0x9abc_def0),
        tcp_ack: None,
        tcp_window: 0xffff,
        tcp_options: OPTIONS_FULL,
        ip_id: None,
        ttl: 64,
        tos: 0,
        df: true,
        dst_port: 80,
        payload: &[],
    },
    ProbeSpec {
        name: "T6",
        family: ProbeFamily::Tcp(6),
        description: "ACK with options and DF clear",
        protocol: Protocol::Tcp,
        tcp_flags: FLAGS_ACK,
        tcp_seq: Some(0xabcd_ef01),
        tcp_ack: Some(0),
        tcp_window: 65_535,
        tcp_options: OPTIONS_FULL,
        ip_id: None,
        ttl: 64,
        tos: 0,
        df: false,
        dst_port: 80,
        payload: &[],
    },
    ProbeSpec {
        name: "T7",
        family: ProbeFamily::Tcp(7),
        description: "SYN with options, a zero probe window, and DF clear",
        protocol: Protocol::Tcp,
        tcp_flags: FLAGS_SYN,
        tcp_seq: Some(0xbcde_f012),
        tcp_ack: None,
        tcp_window: 0,
        tcp_options: OPTIONS_FULL,
        ip_id: None,
        ttl: 64,
        tos: 0,
        df: false,
        dst_port: 80,
        payload: &[],
    },
    ProbeSpec {
        name: "U1",
        family: ProbeFamily::Udp,
        description: "UDP datagram to a closed port to elicit an ICMP unreachable",
        protocol: Protocol::Udp,
        tcp_flags: TcpFlags::empty(),
        tcp_seq: None,
        tcp_ack: None,
        tcp_window: 0,
        tcp_options: NO_OPTIONS,
        ip_id: None,
        ttl: 64,
        tos: 0,
        df: false,
        dst_port: 33_434,
        payload: &U1_PAYLOAD,
    },
    ProbeSpec {
        name: "IE1",
        family: ProbeFamily::Icmp,
        description: "ICMP echo request with a 120-byte payload",
        protocol: Protocol::Icmp,
        tcp_flags: TcpFlags::empty(),
        tcp_seq: None,
        tcp_ack: None,
        tcp_window: 0,
        tcp_options: NO_OPTIONS,
        ip_id: None,
        ttl: 64,
        tos: 0,
        df: false,
        dst_port: 0,
        payload: &IE1_PAYLOAD,
    },
    ProbeSpec {
        name: "IE2",
        family: ProbeFamily::Icmp,
        description: "ICMP echo request with a 150-byte payload",
        protocol: Protocol::Icmp,
        tcp_flags: TcpFlags::empty(),
        tcp_seq: None,
        tcp_ack: None,
        tcp_window: 0,
        tcp_options: NO_OPTIONS,
        ip_id: None,
        ttl: 64,
        tos: 0,
        df: false,
        dst_port: 0,
        payload: &IE2_PAYLOAD,
    },
    ProbeSpec {
        name: "SEQ2",
        family: ProbeFamily::Sequence,
        description: "second sequence-generation sample with a different sequence number",
        protocol: Protocol::Tcp,
        tcp_flags: FLAGS_SYN,
        tcp_seq: Some(0xcdef_0123),
        tcp_ack: None,
        tcp_window: 65_535,
        tcp_options: NO_OPTIONS,
        ip_id: None,
        ttl: 64,
        tos: 0,
        df: true,
        dst_port: 80,
        payload: &[],
    },
    ProbeSpec {
        name: "T1R",
        family: ProbeFamily::Tcp(1),
        description: "repeat of T1 so a dropped first sample does not lose the probe",
        protocol: Protocol::Tcp,
        tcp_flags: FLAGS_SYN,
        tcp_seq: Some(0x5678_9abc),
        tcp_ack: None,
        tcp_window: 65_535,
        tcp_options: OPTIONS_FULL,
        ip_id: None,
        ttl: 64,
        tos: 0,
        df: true,
        dst_port: 80,
        payload: &[],
    },
];

/// Return the canonical OS probe suite.
pub fn suite() -> &'static [ProbeSpec] {
    debug_assert_eq!(SUITE.len(), PROBE_COUNT);
    &SUITE
}

/// Build every probe for `target`, allocating source ports from `src_port_base`.
///
/// Source port `src_port_base + index` belongs to `suite()[index]`, which is how
/// responses are correlated back to probes.
pub fn build_suite(target: Ipv4Addr, src_port_base: u16) -> Vec<OutboundPacket> {
    suite()
        .iter()
        .enumerate()
        .map(|(index, probe)| probe.build(target, src_port_base.wrapping_add(index as u16)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_has_exactly_sixteen_unique_probes() {
        let probes = suite();
        assert_eq!(PROBE_COUNT, 16);
        assert_eq!(probes.len(), PROBE_COUNT);
        let mut names: Vec<&str> = probes.iter().map(|probe| probe.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), PROBE_COUNT);
    }

    #[test]
    fn suite_covers_every_nmap_family() {
        let probes = suite();
        for name in [
            "SEQ", "OPS", "WIN", "ECN", "T1", "T2", "T3", "T4", "T5", "T6", "T7",
        ] {
            assert!(
                probes.iter().any(|probe| probe.name == name),
                "missing probe {name}"
            );
        }
        assert!(probes.iter().any(|probe| probe.name == "U1"));
        assert!(
            probes
                .iter()
                .filter(|probe| probe.name.starts_with("IE"))
                .count()
                >= 2
        );
        assert_eq!(
            probes
                .iter()
                .filter(|probe| matches!(probe.family, ProbeFamily::Sequence))
                .count(),
            2
        );
        assert_eq!(
            probes
                .iter()
                .filter(|probe| matches!(probe.family, ProbeFamily::Tcp(_)))
                .count(),
            8
        );
    }

    #[test]
    fn every_probe_builds_a_valid_packet() {
        let target = Ipv4Addr::new(192, 0, 2, 1);
        for (index, probe) in suite().iter().enumerate() {
            let src_port = 40_000 + index as u16;
            let packet = probe.build(target, src_port);
            assert_eq!(packet.dst, SocketAddr::from((target, probe.dst_port)));
            assert_eq!(packet.proto, probe.protocol);
            assert_eq!(packet.tcp_flags, probe.tcp_flags);
            assert_eq!(packet.tcp_seq, probe.tcp_seq);
            assert_eq!(packet.tcp_ack, probe.tcp_ack);
            assert_eq!(packet.ip_id, probe.ip_id);
            assert_eq!(packet.src_port_override, Some(src_port));
            assert_eq!(packet.ttl_override, Some(probe.ttl));
            assert_eq!(packet.tos_override, Some(probe.tos));
            assert_eq!(packet.payload, probe.payload.to_vec());
            assert_eq!(packet.technique, probe.technique());
            assert!(packet.payload.len() <= 65_535 - 20);

            let options = probe.encode_tcp_options();
            assert!(
                options.len() <= 40,
                "TCP option area is {}+ bytes",
                options.len()
            );
            assert_eq!(
                options.len() % 4,
                0,
                "TCP option area must be 4-byte aligned"
            );
            if probe.protocol != Protocol::Tcp {
                assert!(
                    options.is_empty(),
                    "non-TCP probe {} has options",
                    probe.name
                );
            }
        }
    }

    #[test]
    fn tcp_option_encoding_matches_the_definitions() {
        assert_eq!(
            encode_options(OPTIONS_FULL),
            vec![
                2, 4, 0x05, 0xb4, // MSS 1460
                4, 2, // SACK permitted
                8, 10, 0, 0, 0, 0, 0, 0, 0, 0, // timestamp
                1, // NOP
                3, 3, 10, // window scale 10
            ]
        );
        assert_eq!(TcpOption::Mss(1460).kind(), 2);
        assert_eq!(TcpOption::Timestamp(1, 2).kind(), 8);
        assert_eq!(encode_options(&[TcpOption::End]), vec![0]);
        assert_eq!(encode_options(&[TcpOption::Nop]), vec![1]);
    }

    #[test]
    fn build_suite_allocates_one_source_port_per_probe() {
        let packets = build_suite(Ipv4Addr::LOCALHOST, 32_000);
        assert_eq!(packets.len(), PROBE_COUNT);
        for (index, packet) in packets.iter().enumerate() {
            assert_eq!(packet.src_port_override, Some(32_000 + index as u16));
        }
    }
}
