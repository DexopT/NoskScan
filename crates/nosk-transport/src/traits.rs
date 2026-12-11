//! The transport abstraction and its capability declaration.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use nosk_common::{Protocol, Result, ScanTechnique};
use serde::{Deserialize, Serialize};

/// The set of capabilities a backend actually provides.
///
/// The engine compares this against a probe's requirements before dispatch.
/// A missing capability is always reported, never silently emulated.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TransportCaps {
    /// The backend can move packets without a copy between kernel and user space.
    pub zero_copy: bool,
    /// The backend can emit arbitrary crafted packets.
    pub raw: bool,
    /// The backend can spoof source addresses.
    pub spoofing: bool,
    /// The backend can address layer-2 frames and perform ARP.
    pub l2: bool,
    /// The backend can observe traffic it did not generate.
    pub passive: bool,
    /// Maximum number of packets accepted by a single batch call.
    pub max_batch: usize,
}

impl TransportCaps {
    /// Return `true` when every capability required by `required` is present.
    pub fn satisfies(&self, required: &Self) -> bool {
        (!required.zero_copy || self.zero_copy)
            && (!required.raw || self.raw)
            && (!required.spoofing || self.spoofing)
            && (!required.l2 || self.l2)
            && (!required.passive || self.passive)
    }
}

/// TCP control flags for a crafted segment.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TcpFlags {
    /// FIN flag.
    pub fin: bool,
    /// SYN flag.
    pub syn: bool,
    /// RST flag.
    pub rst: bool,
    /// PSH flag.
    pub psh: bool,
    /// ACK flag.
    pub ack: bool,
    /// URG flag.
    pub urg: bool,
    /// ECE flag.
    pub ece: bool,
    /// CWR flag.
    pub cwr: bool,
}

impl TcpFlags {
    /// No flags set.
    pub const fn empty() -> Self {
        Self {
            fin: false,
            syn: false,
            rst: false,
            psh: false,
            ack: false,
            urg: false,
            ece: false,
            cwr: false,
        }
    }

    /// SYN only.
    pub const fn syn() -> Self {
        Self {
            syn: true,
            ..Self::empty()
        }
    }

    /// SYN and ACK.
    pub const fn syn_ack() -> Self {
        Self {
            syn: true,
            ack: true,
            ..Self::empty()
        }
    }

    /// RST only.
    pub const fn rst() -> Self {
        Self {
            rst: true,
            ..Self::empty()
        }
    }

    /// FIN only.
    pub const fn fin() -> Self {
        Self {
            fin: true,
            ..Self::empty()
        }
    }

    /// FIN, PSH and URG.
    pub const fn xmas() -> Self {
        Self {
            fin: true,
            psh: true,
            urg: true,
            ..Self::empty()
        }
    }

    /// ACK only.
    pub const fn ack() -> Self {
        Self {
            ack: true,
            ..Self::empty()
        }
    }

    /// Build flags from a wire-format flag byte.
    pub const fn from_bits(bits: u8) -> Self {
        Self {
            fin: bits & 0x01 != 0,
            syn: bits & 0x02 != 0,
            rst: bits & 0x04 != 0,
            psh: bits & 0x08 != 0,
            ack: bits & 0x10 != 0,
            urg: bits & 0x20 != 0,
            ece: bits & 0x40 != 0,
            cwr: bits & 0x80 != 0,
        }
    }

    /// Return the wire-format flag byte.
    pub const fn bits(self) -> u8 {
        (self.fin as u8)
            | ((self.syn as u8) << 1)
            | ((self.rst as u8) << 2)
            | ((self.psh as u8) << 3)
            | ((self.ack as u8) << 4)
            | ((self.urg as u8) << 5)
            | ((self.ece as u8) << 6)
            | ((self.cwr as u8) << 7)
    }
}

/// A probe packet handed to a transport backend.
///
/// The backend is responsible for layer-3 and layer-4 headers and checksums.
#[derive(Clone, Debug)]
pub struct OutboundPacket {
    /// Destination address and port.
    pub dst: SocketAddr,
    /// Transport protocol.
    pub proto: Protocol,
    /// Technique that generated this packet.
    pub technique: ScanTechnique,
    /// Layer-4 payload bytes only.
    pub payload: Vec<u8>,
    /// TCP control flags.
    pub tcp_flags: TcpFlags,
    /// Explicit TCP sequence number.
    pub tcp_seq: Option<u32>,
    /// Explicit TCP acknowledgment number.
    pub tcp_ack: Option<u32>,
    /// Explicit TCP receive window.
    pub tcp_window: Option<u16>,
    /// Raw TCP option bytes, already padded to a 4-byte boundary.
    pub tcp_options: Vec<u8>,
    /// Set the IPv4 don't-fragment bit.
    pub df: Option<bool>,
    /// Explicit IP identification value.
    pub ip_id: Option<u16>,
    /// Override for the source port selected by the backend.
    pub src_port_override: Option<u16>,
    /// Override for the IP time-to-live.
    pub ttl_override: Option<u8>,
    /// Override for the IP type-of-service byte.
    pub tos_override: Option<u8>,
    /// Spoofed source address, when the backend supports it.
    pub spoof_src: Option<IpAddr>,
    /// Fragment the packet at this MTU.
    pub fragment_mtu: Option<u16>,
}

impl OutboundPacket {
    /// Build a minimal packet with default flags and no payload.
    pub fn new(dst: SocketAddr, proto: Protocol, technique: ScanTechnique) -> Self {
        Self {
            dst,
            proto,
            technique,
            payload: Vec::new(),
            tcp_flags: TcpFlags::default(),
            tcp_seq: None,
            tcp_ack: None,
            tcp_window: None,
            tcp_options: Vec::new(),
            df: None,
            ip_id: None,
            src_port_override: None,
            ttl_override: None,
            tos_override: None,
            spoof_src: None,
            fragment_mtu: None,
        }
    }
}

/// A packet transport backend.
pub trait Transport: Send + Sync {
    /// Report the capabilities this backend actually provides.
    fn caps(&self) -> TransportCaps;

    /// Send a batch of packets, returning the number accepted by the kernel.
    fn send_batch(&self, pkts: &[OutboundPacket]) -> Result<usize>;

    /// Receive one or more packets into `buf`, blocking up to `timeout`.
    ///
    /// The returned slices borrow from `buf` and are valid until the next call.
    fn recv_batch<'a>(&'a self, buf: &'a mut [u8], timeout: Duration) -> Result<Vec<&'a [u8]>>;

    /// Return the stable backend name used in logs and provenance.
    fn name(&self) -> &'static str;
}
