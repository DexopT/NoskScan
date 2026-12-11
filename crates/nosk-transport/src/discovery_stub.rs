//! ICMP discovery placeholder for platforms without raw ICMP sockets.

use std::net::IpAddr;
use std::time::Duration;

use nosk_common::{Error, Interface, Result};

/// ICMP echo discovery is unavailable on this platform.
pub fn icmp_echo_discover(
    _interface: &Interface,
    _targets: &[IpAddr],
    _timeout: Duration,
) -> Result<Vec<IpAddr>> {
    Err(Error::TransportUnavailable(
        "ICMP echo discovery requires raw sockets (macOS/Linux)".into(),
    ))
}
