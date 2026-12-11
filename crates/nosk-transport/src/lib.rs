//! Capability-aware transport backends.
//!
//! Every backend declares exactly what it can do through [`TransportCaps`].
//! The engine never assumes raw sockets, spoofing, or zero-copy support; it
//! compares capabilities before dispatch and reports degradation explicitly.

#![deny(missing_docs)]

pub mod async_;
pub mod discovery;
pub mod interfaces;
pub mod l2;
pub mod raw;
mod sys;
pub mod traits;

pub use async_::{read_banner, tcp_probe, udp_probe, AsyncTransport, ProbeOutcome};
pub use discovery::icmp_echo_discover;
pub use interfaces::{interfaces, is_privileged, select_interface};
pub use l2::{arp_discover, L2Transport};
pub use raw::RawTransport;
pub use traits::{OutboundPacket, TcpFlags, Transport, TransportCaps};
