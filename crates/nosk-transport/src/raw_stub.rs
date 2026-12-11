//! Raw transport placeholder for platforms without Unix raw sockets.
//!
//! Windows builds are async-only: the type exists so the engine compiles, but
//! every operation reports [`Error::TransportUnavailable`]. The capability
//! contract means callers must check `raw_available()` first.

use std::time::Duration;

use nosk_common::{Error, Interface, Result};

use crate::traits::{OutboundPacket, Transport, TransportCaps};

/// A raw IPv4 transport placeholder for unsupported platforms.
pub struct RawTransport;

impl RawTransport {
    /// Always fails on this platform.
    pub fn open(_interface: &Interface) -> Result<Self> {
        Err(unavailable())
    }

    /// Always fails on this platform.
    pub fn open_for(_interface: &Interface, _extra_protocols: &[u8]) -> Result<Self> {
        Err(unavailable())
    }
}

impl Transport for RawTransport {
    fn caps(&self) -> TransportCaps {
        TransportCaps::default()
    }

    fn send_batch(&self, _pkts: &[OutboundPacket]) -> Result<usize> {
        Err(unavailable())
    }

    fn recv_batch<'a>(&'a self, _buf: &'a mut [u8], _timeout: Duration) -> Result<Vec<&'a [u8]>> {
        Err(unavailable())
    }

    fn name(&self) -> &'static str {
        "raw"
    }
}

fn unavailable() -> Error {
    Error::TransportUnavailable(
        "raw sockets are only supported on macOS and Linux; use the async transport".into(),
    )
}
