//! Probe protocol selection and encapsulation.

use std::net::IpAddr;

/// Transport encapsulation used for a probe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportMode {
    /// Plain TCP.
    Tcp,
    /// Plain UDP.
    Udp,
    /// QUIC over UDP.
    Quic,
    /// DNS query encapsulation over UDP.
    Dns,
    /// ICMP echo payload encapsulation.
    IcmpTunnel,
    /// IPv6 extension-header encapsulation.
    Ipv6ExtHdr,
}

/// Context describing a target for protocol selection.
#[derive(Clone, Copy, Debug)]
pub struct TargetCtx {
    /// Target address.
    pub ip: IpAddr,
    /// Target port.
    pub port: u16,
    /// Whether the target looks like a server.
    pub server_like: bool,
}

/// Selects a transport mode for a target.
pub trait ProtocolSelector: Send + Sync {
    /// Choose the mode.
    fn select(&self, ctx: &TargetCtx) -> TransportMode;
}

/// Default selector: QUIC for HTTPS-like ports, DNS for 53, TCP otherwise.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultSelector;

impl ProtocolSelector for DefaultSelector {
    fn select(&self, ctx: &TargetCtx) -> TransportMode {
        match ctx.port {
            443 | 8443 | 4443 => TransportMode::Quic,
            53 => TransportMode::Dns,
            _ => TransportMode::Tcp,
        }
    }
}

/// Build a minimal payload that encodes the scanned port in the selected mode.
pub fn encapsulate(mode: TransportMode, port: u16) -> Vec<u8> {
    match mode {
        TransportMode::Tcp | TransportMode::Udp => Vec::new(),
        TransportMode::Quic => {
            let mut packet = vec![0xc0, 0x00, 0x00, 0x00, 0x01];
            packet.extend_from_slice(&port.to_be_bytes());
            packet.extend_from_slice(b"noskscan-quic-initial");
            packet
        }
        TransportMode::Dns => {
            let name = format!("_nosk{port}.probe.example");
            let mut query = vec![
                0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ];
            for label in name.split('.') {
                query.push(label.len() as u8);
                query.extend_from_slice(label.as_bytes());
            }
            query.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
            query
        }
        TransportMode::IcmpTunnel => {
            let mut payload = vec![0u8; 8];
            payload[4..6].copy_from_slice(&port.to_be_bytes());
            payload
        }
        TransportMode::Ipv6ExtHdr => vec![0x00, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_prefers_quic_for_https() {
        let ctx = TargetCtx {
            ip: "127.0.0.1".parse().expect("ip"),
            port: 443,
            server_like: true,
        };
        assert_eq!(DefaultSelector.select(&ctx), TransportMode::Quic);
    }

    #[test]
    fn dns_encapsulation_contains_port() {
        let payload = encapsulate(TransportMode::Dns, 5353);
        let text = String::from_utf8_lossy(&payload);
        assert!(text.contains("5353"));
    }
}
