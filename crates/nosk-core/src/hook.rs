//! Probe-payload override seam used by extension modules.
//!
//! The engine never depends on the WASM crate: callers (the CLI) adapt a
//! capability-checked module to [`ProbePayloadProvider`] and pass it to
//! [`crate::run_with_top_ports_and_provider`]. Built-in probes win unless the
//! provider returns an override, which mirrors the WASM manifest priority rule
//! (only probe builders above `PRIORITY_OVERRIDE_THRESHOLD` may override).

use std::net::IpAddr;

use nosk_common::{Protocol, ScanTechnique};

/// The probe being built, handed to a payload provider.
#[derive(Clone, Copy, Debug)]
pub struct ProbeOverrideContext {
    /// Target address.
    pub target: IpAddr,
    /// Target port.
    pub port: u16,
    /// Transport protocol.
    pub proto: Protocol,
    /// Raw technique being dispatched.
    pub technique: ScanTechnique,
    /// 1-based attempt number.
    pub attempt: u8,
}

/// Payload bytes and optional TCP flags returned by a provider.
#[derive(Clone, Debug, Default)]
pub struct ProbeOverride {
    /// Layer-4 payload to send instead of the built-in one.
    pub payload: Vec<u8>,
    /// Optional TCP flag byte to apply (only meaningful for TCP probes).
    pub tcp_flags: Option<u8>,
}

/// A source of probe-payload overrides.
pub trait ProbePayloadProvider: Send + Sync {
    /// Return an override for this probe, or `None` to keep the built-in probe.
    fn probe_override(&self, context: &ProbeOverrideContext) -> Option<ProbeOverride>;
}
