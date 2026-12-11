//! Domain types shared by every noskscan crate.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

/// A transport-layer protocol, an ICMP pseudo-protocol, or a raw IP protocol number.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum Protocol {
    /// Transmission Control Protocol.
    Tcp,
    /// User Datagram Protocol.
    Udp,
    /// Stream Control Transmission Protocol.
    Sctp,
    /// Internet Control Message Protocol.
    Icmp,
    /// A raw IP protocol number carried in the IP header.
    IpProto(u8),
}

impl Protocol {
    /// Return the canonical lowercase name of the protocol.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Sctp => "sctp",
            Self::Icmp => "icmp",
            Self::IpProto(_) => "ip",
        }
    }

    /// Return the IP protocol number, if the protocol has a fixed one.
    pub const fn number(self) -> Option<u8> {
        match self {
            Self::Tcp => Some(6),
            Self::Udp => Some(17),
            Self::Sctp => Some(132),
            Self::Icmp => Some(1),
            Self::IpProto(n) => Some(n),
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IpProto(n) => write!(f, "ip:{n}"),
            other => f.write_str(other.name()),
        }
    }
}

/// The state assigned to a single port after scanning.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum PortState {
    /// A service accepted the probe.
    Open,
    /// The host actively rejected the probe.
    Closed,
    /// No response was received within the retry budget.
    Filtered,
    /// The probe produced no response and the technique cannot distinguish open from filtered.
    OpenFiltered,
    /// The host is reachable but a stateful device prevents state classification.
    Unfiltered,
    /// The port was observed through passive traffic capture.
    PassiveObserved,
}

impl PortState {
    /// Return the lowercase label used by all report sinks.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::Filtered => "filtered",
            Self::OpenFiltered => "open|filtered",
            Self::Unfiltered => "unfiltered",
            Self::PassiveObserved => "passive",
        }
    }
}

impl fmt::Display for PortState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The liveness state assigned to a host.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum HostState {
    /// The host answered at least one discovery or scan probe.
    Up,
    /// The host did not answer within the discovery budget.
    Down,
    /// The host is reachable but explicitly filtered.
    Firewalled,
}

impl HostState {
    /// Return the lowercase label used by all report sinks.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
            Self::Firewalled => "filtered",
        }
    }
}

/// A 48-bit Ethernet media access control address.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct MacAddr(pub [u8; 6]);

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

impl MacAddr {
    /// Return `true` when the address is the all-ones broadcast address.
    pub const fn is_broadcast(self) -> bool {
        self.0[0] == 0xff
            && self.0[1] == 0xff
            && self.0[2] == 0xff
            && self.0[3] == 0xff
            && self.0[4] == 0xff
            && self.0[5] == 0xff
    }
}

/// A network interface discovered on the local machine.
#[derive(Clone, Debug)]
pub struct Interface {
    /// Operating-system interface name, such as `en0`.
    pub name: String,
    /// Numeric interface index.
    pub index: u32,
    /// Hardware address, when the interface has one.
    pub mac: Option<MacAddr>,
    /// IPv4 networks configured on the interface.
    pub ipv4: Vec<Ipv4Net>,
    /// IPv6 networks configured on the interface.
    pub ipv6: Vec<Ipv6Net>,
    /// Interface maximum transmission unit.
    pub mtu: u32,
    /// Whether the local driver advertises AF_XDP support.
    pub supports_xdp: bool,
}

impl Interface {
    /// Return the first IPv4 address configured on the interface.
    pub fn first_ipv4(&self) -> Option<Ipv4Addr> {
        self.ipv4.first().map(Ipv4Net::addr)
    }

    /// Return the first IPv6 address configured on the interface.
    pub fn first_ipv6(&self) -> Option<Ipv6Addr> {
        self.ipv6.first().map(Ipv6Net::addr)
    }
}

/// A port-scanning or discovery technique.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum ScanTechnique {
    /// TCP SYN scanning with half-open semantics.
    Syn,
    /// Full TCP connect performed by the operating system.
    Connect,
    /// TCP FIN scanning.
    Fin,
    /// TCP NULL scanning.
    Null,
    /// TCP XMAS scanning.
    Xmas,
    /// TCP ACK scanning for firewall mapping.
    Ack,
    /// UDP scanning with ICMP error correlation.
    Udp,
    /// SCTP INIT scanning.
    Sctp,
    /// IP protocol scanning.
    IpProto,
    /// Idle (zombie) scanning.
    Idle,
}

impl ScanTechnique {
    /// Return the lowercase name used by the CLI and report provenance.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Syn => "syn",
            Self::Connect => "connect",
            Self::Fin => "fin",
            Self::Null => "null",
            Self::Xmas => "xmas",
            Self::Ack => "ack",
            Self::Udp => "udp",
            Self::Sctp => "sctp",
            Self::IpProto => "ip-proto",
            Self::Idle => "idle",
        }
    }

    /// Return `true` when the technique requires raw packet construction.
    pub const fn requires_raw(self) -> bool {
        !matches!(self, Self::Connect | Self::Udp)
    }
}

impl fmt::Display for ScanTechnique {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_names() {
        assert_eq!(Protocol::Tcp.name(), "tcp");
        assert_eq!(Protocol::IpProto(47).to_string(), "ip:47");
        assert_eq!(Protocol::Udp.number(), Some(17));
    }

    #[test]
    fn mac_display() {
        let mac = MacAddr([0x02, 0x00, 0x5a, 0x1b, 0x2c, 0x3d]);
        assert_eq!(mac.to_string(), "02:00:5a:1b:2c:3d");
        assert!(!mac.is_broadcast());
    }
}
