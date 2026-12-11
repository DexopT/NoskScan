//! Turn raw IPv4 responses into the observation pairs consumed by
//! [`crate::os::match_os`].
//!
//! A fingerprint signature is a list of `(test, regex)` pairs. This module is
//! the canonical producer of those tests: it reports the fields Nmap derives
//! from the OS probe responses (TTL, receive window, DF, IPv4 ID, MSS, TCP
//! option ordering, timestamps, flags, sequence/acknowledgment numbers, and
//! ICMP response types) as decimal or symbolic strings.
//!
//! TCP options are parsed by hand from the packet bytes because
//! [`nosk_core::ParsedPacket`] intentionally exposes only header fields; the
//! parser lives here so that another crate owning the packet model is not
//! disturbed.

use nosk_common::Protocol;
use nosk_core::ParsedPacket;
use nosk_transport::TcpFlags;

/// Observation name for the response presence marker.
///
/// The value is `TCP`, `UDP`, `ICMP`, or `NONE`.
pub const KEY_RESP: &str = "RESP";
/// Observation name for the IPv4 time-to-live or IPv6 hop limit.
pub const KEY_TTL: &str = "TTL";
/// Observation name for the TCP receive window.
pub const KEY_WINDOW: &str = "WINDOW";
/// Observation name for the IPv4 don't-fragment bit (`0` or `1`).
pub const KEY_DF: &str = "DF";
/// Observation name for the IPv4 identification field.
pub const KEY_IPID: &str = "IPID";
/// Observation name for the MSS option value, or `0` when absent.
pub const KEY_MSS: &str = "MSS";
/// Observation name for the ordered TCP option letters, for example `MSTNW`.
pub const KEY_OPT: &str = "OPT";
/// Observation name for timestamp presence (`0` or `1`).
pub const KEY_TS: &str = "TS";
/// Observation name for the timestamp value, or `0` when absent.
pub const KEY_TSVAL: &str = "TSVAL";
/// Observation name for the TCP flag letters, for example `SA` or `RA`.
pub const KEY_FLAGS: &str = "FLAGS";
/// Observation name for the TCP sequence number.
pub const KEY_SEQ: &str = "SEQ";
/// Observation name for the TCP acknowledgment number.
pub const KEY_ACK: &str = "ACK";
/// Observation name for the ICMP type.
pub const KEY_ICMP: &str = "ICMP";
/// Observation name for the ICMP code.
pub const KEY_ICMP_CODE: &str = "ICMP.CODE";

/// Every observation name emitted by [`extract_observations`].
pub const OBSERVATION_KEYS: [&str; 14] = [
    KEY_RESP,
    KEY_TTL,
    KEY_WINDOW,
    KEY_DF,
    KEY_IPID,
    KEY_MSS,
    KEY_OPT,
    KEY_TS,
    KEY_TSVAL,
    KEY_FLAGS,
    KEY_SEQ,
    KEY_ACK,
    KEY_ICMP,
    KEY_ICMP_CODE,
];

/// TCP options parsed from a packet's wire bytes.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TcpOptions {
    /// MSS option value, when present.
    pub mss: Option<u16>,
    /// Window-scale option value, when present.
    pub window_scale: Option<u8>,
    /// Timestamp value and echo reply, when present.
    pub timestamp: Option<(u32, u32)>,
    /// Whether SACK-permitted was offered.
    pub sack_permitted: bool,
    /// Ordered option letters, for example `MSTNW`.
    pub letters: String,
}

impl TcpOptions {
    /// Return `true` when the packet carried no TCP options.
    pub fn is_empty(&self) -> bool {
        self.letters.is_empty()
    }
}

/// Extract canonical observation pairs from a set of response packets.
///
/// TCP fields come from the most informative TCP response (a SYN/ACK first,
/// then a non-RST segment, then an RST), ICMP fields come from the first ICMP
/// response. When the target answered only ICMP, the TTL/DF/IPID observations
/// are taken from that ICMP packet. An empty input still yields a `RESP=NONE`
/// marker so callers can distinguish "no response" from "not probed".
pub fn extract_observations(packets: &[ParsedPacket]) -> Vec<(String, String)> {
    let tcp = primary_tcp(packets);
    let icmp = packets.iter().find(|packet| {
        matches!(packet.protocol, Some(Protocol::Icmp)) && packet.icmp_type.is_some()
    });
    let udp = packets
        .iter()
        .find(|packet| matches!(packet.protocol, Some(Protocol::Udp)));

    let marker = if tcp.is_some() {
        "TCP"
    } else if icmp.is_some() {
        "ICMP"
    } else if udp.is_some() {
        "UDP"
    } else {
        "NONE"
    };

    let mut observations = vec![(KEY_RESP.to_string(), marker.to_string())];
    if let Some(packet) = tcp {
        observations.extend(tcp_observations("", packet));
    } else if let Some(packet) = icmp {
        observations.extend(ip_observations("", packet));
    }
    if let Some(packet) = icmp {
        observations.extend(icmp_observations("", packet));
    }
    observations
}

/// Extract observations for a single probe, prefixed with the probe name.
///
/// Keys are emitted as `T1.TTL`, `T1.RESP`, and so on. This richer form lets a
/// signature distinguish probe families (`T1` through `T7`) from each other;
/// [`extract_observations`] only reports the aggregate view.
pub fn extract_probe_observations(probe: &str, packet: &ParsedPacket) -> Vec<(String, String)> {
    let prefix = format!("{probe}.");
    let mut observations = vec![(
        format!("{prefix}{KEY_RESP}"),
        protocol_marker(packet).to_string(),
    )];
    match packet.protocol {
        Some(Protocol::Tcp) => observations.extend(tcp_observations(&prefix, packet)),
        Some(Protocol::Icmp) => {
            observations.extend(ip_observations(&prefix, packet));
            observations.extend(icmp_observations(&prefix, packet));
        }
        Some(Protocol::Udp) => observations.extend(ip_observations(&prefix, packet)),
        _ => {}
    }
    observations
}

/// Parse raw IPv4 frames and extract canonical observations.
///
/// Frames that do not parse are ignored. Both bare IPv4 packets and Ethernet
/// frames carrying an IPv4 packet are accepted.
pub fn extract_from_bytes(frames: &[&[u8]]) -> Vec<(String, String)> {
    let packets: Vec<ParsedPacket> = frames
        .iter()
        .filter_map(|frame| nosk_core::parse(frame))
        .collect();
    extract_observations(&packets)
}

/// Parse the TCP option area of a packet.
///
/// Returns the default (empty) options when the packet is not a parseable
/// IPv4/TCP packet or carries no option bytes.
pub fn parse_tcp_options(packet: &ParsedPacket) -> TcpOptions {
    let Some(bytes) = tcp_option_bytes(packet) else {
        return TcpOptions::default();
    };
    let mut options = TcpOptions::default();
    let mut index = 0usize;
    while index < bytes.len() {
        let kind = bytes[index];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            options.letters.push('N');
            index += 1;
            continue;
        }
        if index + 1 >= bytes.len() {
            break;
        }
        let length = bytes[index + 1] as usize;
        if length < 2 || index + length > bytes.len() {
            break;
        }
        match kind {
            2 if length == 4 => {
                options.mss = Some(u16::from_be_bytes([bytes[index + 2], bytes[index + 3]]));
                options.letters.push('M');
            }
            3 if length == 3 => {
                options.window_scale = Some(bytes[index + 2]);
                options.letters.push('W');
            }
            4 if length == 2 => {
                options.sack_permitted = true;
                options.letters.push('S');
            }
            5 => options.letters.push('K'),
            8 if length == 10 => {
                let value = u32::from_be_bytes([
                    bytes[index + 2],
                    bytes[index + 3],
                    bytes[index + 4],
                    bytes[index + 5],
                ]);
                let echo = u32::from_be_bytes([
                    bytes[index + 6],
                    bytes[index + 7],
                    bytes[index + 8],
                    bytes[index + 9],
                ]);
                options.timestamp = Some((value, echo));
                options.letters.push('T');
            }
            _ => options.letters.push('?'),
        }
        index += length;
    }
    options
}

fn tcp_observations(prefix: &str, packet: &ParsedPacket) -> Vec<(String, String)> {
    let options = parse_tcp_options(packet);
    let (timestamp_present, timestamp_value) = match options.timestamp {
        Some((value, _)) => (1, value),
        None => (0, 0),
    };
    let mut observations = ip_observations(prefix, packet);
    observations.push((
        format!("{prefix}{KEY_WINDOW}"),
        packet.tcp_window.unwrap_or(0).to_string(),
    ));
    observations.push((
        format!("{prefix}{KEY_MSS}"),
        options.mss.unwrap_or(0).to_string(),
    ));
    observations.push((format!("{prefix}{KEY_OPT}"), options.letters));
    observations.push((format!("{prefix}{KEY_TS}"), timestamp_present.to_string()));
    observations.push((format!("{prefix}{KEY_TSVAL}"), timestamp_value.to_string()));
    observations.push((
        format!("{prefix}{KEY_FLAGS}"),
        flags_string(packet.tcp_flags.unwrap_or_default()),
    ));
    observations.push((
        format!("{prefix}{KEY_SEQ}"),
        packet.tcp_seq.unwrap_or(0).to_string(),
    ));
    observations.push((
        format!("{prefix}{KEY_ACK}"),
        packet.tcp_ack.unwrap_or(0).to_string(),
    ));
    observations
}

fn ip_observations(prefix: &str, packet: &ParsedPacket) -> Vec<(String, String)> {
    vec![
        (
            format!("{prefix}{KEY_TTL}"),
            packet.ttl.unwrap_or(0).to_string(),
        ),
        (
            format!("{prefix}{KEY_DF}"),
            u8::from(packet.ip_df).to_string(),
        ),
        (
            format!("{prefix}{KEY_IPID}"),
            packet.ip_id.unwrap_or(0).to_string(),
        ),
    ]
}

fn icmp_observations(prefix: &str, packet: &ParsedPacket) -> Vec<(String, String)> {
    match (packet.icmp_type, packet.icmp_code) {
        (Some(kind), code) => vec![
            (format!("{prefix}{KEY_ICMP}"), kind.to_string()),
            (
                format!("{prefix}{KEY_ICMP_CODE}"),
                code.unwrap_or(0).to_string(),
            ),
        ],
        _ => Vec::new(),
    }
}

fn protocol_marker(packet: &ParsedPacket) -> &'static str {
    match packet.protocol {
        Some(Protocol::Tcp) => "TCP",
        Some(Protocol::Udp) => "UDP",
        Some(Protocol::Icmp) => "ICMP",
        Some(Protocol::Sctp) => "SCTP",
        Some(Protocol::IpProto(_)) => "OTHER",
        None => "NONE",
    }
}

fn primary_tcp(packets: &[ParsedPacket]) -> Option<&ParsedPacket> {
    tcp_packets(packets)
        .find(|packet| packet.is_syn_ack())
        .or_else(|| tcp_packets(packets).find(|packet| !packet.is_rst()))
        .or_else(|| tcp_packets(packets).next())
}

fn tcp_packets(packets: &[ParsedPacket]) -> impl Iterator<Item = &ParsedPacket> + '_ {
    packets
        .iter()
        .filter(|packet| matches!(packet.protocol, Some(Protocol::Tcp)))
}

/// Return the TCP flags as Nmap-style letters in canonical order.
///
/// The order is FIN, SYN, RST, PSH, ACK, URG, ECE, CWR, so a SYN/ACK segment
/// is `SA` and an RST/ACK segment is `RA`.
pub fn flags_string(flags: TcpFlags) -> String {
    let mut letters = String::with_capacity(8);
    for (set, letter) in [
        (flags.fin, 'F'),
        (flags.syn, 'S'),
        (flags.rst, 'R'),
        (flags.psh, 'P'),
        (flags.ack, 'A'),
        (flags.urg, 'U'),
        (flags.ece, 'E'),
        (flags.cwr, 'C'),
    ] {
        if set {
            letters.push(letter);
        }
    }
    letters
}

fn tcp_option_bytes(packet: &ParsedPacket) -> Option<&[u8]> {
    let raw = packet.raw.as_slice();
    let ip_offset = ipv4_offset(raw)?;
    if raw.len() < ip_offset + 20 {
        return None;
    }
    let ip_header_length = usize::from(raw[ip_offset] & 0x0f) * 4;
    if ip_header_length < 20 {
        return None;
    }
    let tcp_offset = ip_offset.checked_add(ip_header_length)?;
    if raw.len() < tcp_offset + 20 {
        return None;
    }
    let tcp_header_length = usize::from(raw[tcp_offset + 12] >> 4) * 4;
    if !(20..=60).contains(&tcp_header_length) {
        return None;
    }
    let end = tcp_offset.checked_add(tcp_header_length)?;
    if raw.len() < end {
        return None;
    }
    Some(&raw[tcp_offset + 20..end])
}

fn ipv4_offset(raw: &[u8]) -> Option<usize> {
    if raw.len() >= 20 && raw[0] >> 4 == 4 {
        return Some(0);
    }
    if raw.len() >= 34 && raw[12..14] == [0x08, 0x00] {
        return Some(14);
    }
    None
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    const SRC: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));

    fn synthetic_tcp() -> ParsedPacket {
        let mut packet = ParsedPacket::from_fields(
            SRC,
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            Protocol::Tcp,
            Some(80),
            Some(40_000),
            Some(TcpFlags::syn_ack()),
            Some(1_000),
            Some(7),
        );
        packet.ttl = Some(64);
        packet.ip_id = Some(1_234);
        packet.ip_df = true;
        packet.tcp_window = Some(64_240);
        packet
    }

    fn raw_tcp(flags: u8, options: &[u8]) -> Vec<u8> {
        let ip_header = 20usize;
        let tcp_header = 20 + options.len();
        let total = ip_header + tcp_header;
        let mut packet = vec![0u8; total];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[4..6].copy_from_slice(&4_321u16.to_be_bytes());
        packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        packet[8] = 63;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[192, 0, 2, 10]);
        packet[16..20].copy_from_slice(&[127, 0, 0, 1]);
        let tcp = &mut packet[ip_header..];
        tcp[0..2].copy_from_slice(&80u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&40_000u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&2_000u32.to_be_bytes());
        tcp[8..12].copy_from_slice(&9u32.to_be_bytes());
        tcp[12] = (((20 + options.len()) / 4) as u8) << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&64_860u16.to_be_bytes());
        tcp[20..].copy_from_slice(options);
        packet
    }

    fn full_options() -> Vec<u8> {
        vec![
            2, 4, 0x05, 0xb4, // MSS 1460
            4, 2, // SACK permitted
            8, 10, 0, 0, 0x04, 0xd2, 0, 0, 0, 0, // timestamp 1234
            1, // NOP
            3, 3, 7, // window scale 7
        ]
    }

    fn observations(pairs: &[(String, String)]) -> Vec<(&str, &str)> {
        pairs
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect()
    }

    #[test]
    fn extracts_known_values_from_synthetic_packet() {
        let pairs = extract_observations(&[synthetic_tcp()]);
        let observed = observations(&pairs);
        assert!(observed.contains(&(KEY_RESP, "TCP")));
        assert!(observed.contains(&(KEY_TTL, "64")));
        assert!(observed.contains(&(KEY_WINDOW, "64240")));
        assert!(observed.contains(&(KEY_DF, "1")));
        assert!(observed.contains(&(KEY_IPID, "1234")));
        assert!(observed.contains(&(KEY_MSS, "0")));
        assert!(observed.contains(&(KEY_OPT, "")));
        assert!(observed.contains(&(KEY_TS, "0")));
        assert!(observed.contains(&(KEY_FLAGS, "SA")));
        assert!(observed.contains(&(KEY_SEQ, "1000")));
        assert!(observed.contains(&(KEY_ACK, "7")));
    }

    #[test]
    fn extracts_tcp_options_and_header_fields_from_raw_bytes() {
        let frame = raw_tcp(0b0001_0010, &full_options());
        let pairs = extract_from_bytes(&[&frame]);
        let observed = observations(&pairs);
        assert!(observed.contains(&(KEY_TTL, "63")));
        assert!(observed.contains(&(KEY_WINDOW, "64860")));
        assert!(observed.contains(&(KEY_DF, "1")));
        assert!(observed.contains(&(KEY_IPID, "4321")));
        assert!(observed.contains(&(KEY_MSS, "1460")));
        assert!(observed.contains(&(KEY_OPT, "MSTNW")));
        assert!(observed.contains(&(KEY_TS, "1")));
        assert!(observed.contains(&(KEY_TSVAL, "1234")));
        assert!(observed.contains(&(KEY_FLAGS, "SA")));
    }

    #[test]
    fn rst_without_options_reports_absent_option_values() {
        let frame = raw_tcp(0b0001_0100, &[]);
        let pairs = extract_from_bytes(&[&frame]);
        let observed = observations(&pairs);
        assert!(observed.contains(&(KEY_FLAGS, "RA")));
        assert!(observed.contains(&(KEY_MSS, "0")));
        assert!(observed.contains(&(KEY_OPT, "")));
        assert!(observed.contains(&(KEY_TS, "0")));
        assert!(observed.contains(&(KEY_WINDOW, "64860")));
    }

    #[test]
    fn icmp_only_responses_report_icmp_type_and_ip_fields() {
        let mut packet = ParsedPacket::from_fields(
            SRC,
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            Protocol::Icmp,
            None,
            None,
            None,
            None,
            None,
        );
        packet.ttl = Some(64);
        packet.ip_id = Some(77);
        packet.icmp_type = Some(3);
        packet.icmp_code = Some(3);
        let pairs = extract_observations(&[packet]);
        let observed = observations(&pairs);
        assert!(observed.contains(&(KEY_RESP, "ICMP")));
        assert!(observed.contains(&(KEY_ICMP, "3")));
        assert!(observed.contains(&(KEY_ICMP_CODE, "3")));
        assert!(observed.contains(&(KEY_TTL, "64")));
        assert!(observed.contains(&(KEY_IPID, "77")));
    }

    #[test]
    fn probe_observations_use_the_probe_name_as_prefix() {
        let pairs = extract_probe_observations("T1", &synthetic_tcp());
        let observed = observations(&pairs);
        assert!(observed.contains(&("T1.RESP", "TCP")));
        assert!(observed.contains(&("T1.TTL", "64")));
        assert!(observed.contains(&("T1.WINDOW", "64240")));
        assert!(observed.contains(&("T1.FLAGS", "SA")));
    }

    #[test]
    fn empty_input_yields_none_marker() {
        let pairs = extract_observations(&[]);
        assert_eq!(pairs, vec![(KEY_RESP.to_string(), "NONE".to_string())]);
    }

    #[test]
    fn flags_string_uses_canonical_order() {
        assert_eq!(flags_string(TcpFlags::syn_ack()), "SA");
        assert_eq!(flags_string(TcpFlags::rst()), "R");
        assert_eq!(flags_string(TcpFlags::empty()), "");
        assert_eq!(
            flags_string(TcpFlags {
                fin: true,
                syn: true,
                rst: true,
                psh: true,
                ack: true,
                urg: true,
                ece: true,
                cwr: true,
            }),
            "FSRPAUEC"
        );
    }
}
