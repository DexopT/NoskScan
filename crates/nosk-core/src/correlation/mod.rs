//! Probe correlation: matching responses to outstanding probes.

pub mod stateful;
pub mod stateless;

use std::net::IpAddr;
use std::time::{Duration, Instant};

use nosk_common::{PortState, Protocol, ScanTechnique};
use serde::{Deserialize, Serialize};

use crate::packet::ParsedPacket;

/// The identity of an outstanding probe.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ProbeKey {
    /// Destination address.
    pub dst_ip: IpAddr,
    /// Destination port.
    pub dst_port: u16,
    /// Source port selected for the probe.
    pub src_port: u16,
    /// Transport protocol.
    pub proto: Protocol,
    /// Technique that generated the probe.
    pub technique: ScanTechnique,
}

/// A handle to a registered probe.
#[derive(Clone, Copy, Debug)]
pub struct ProbeHandle {
    /// Probe identity.
    pub key: ProbeKey,
    /// Absolute deadline after which the probe is reaped.
    pub deadline: Instant,
}

/// The bytes and structured view that decided a verdict.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResponseEvidence {
    /// Exact bytes that decided the verdict.
    pub raw: Vec<u8>,
    /// Structured view of those bytes.
    pub parsed: ParsedPacket,
    /// Stable name of the rule that matched, such as `syn_ack.ack_matches`.
    pub matched_on: String,
    /// Round-trip time.
    pub rtt: Duration,
}

impl ResponseEvidence {
    /// Build evidence from a parsed packet and a rule name.
    pub fn new(parsed: &ParsedPacket, matched_on: impl Into<String>, rtt: Duration) -> Self {
        Self {
            raw: parsed.raw.clone(),
            parsed: parsed.clone(),
            matched_on: matched_on.into(),
            rtt,
        }
    }

    /// Build evidence for a probe that produced no wire packet.
    pub fn synthetic(key: &ProbeKey, matched_on: impl Into<String>, rtt: Duration) -> Self {
        let parsed = ParsedPacket::from_fields(
            key.dst_ip,
            key.dst_ip,
            key.proto,
            Some(key.dst_port),
            Some(key.src_port),
            None,
            None,
            None,
        );
        Self::new(&parsed, matched_on, rtt)
    }
}

/// The outcome of a correlated probe.
#[derive(Clone, Debug)]
pub enum Verdict {
    /// The port is open.
    Open {
        /// Supporting evidence.
        evidence: ResponseEvidence,
    },
    /// The port is closed.
    Closed {
        /// Supporting evidence.
        evidence: ResponseEvidence,
    },
    /// The port did not respond within the retry budget.
    Filtered {
        /// Supporting evidence.
        evidence: ResponseEvidence,
    },
    /// The technique cannot distinguish open from filtered.
    OpenFiltered {
        /// Supporting evidence.
        evidence: ResponseEvidence,
    },
    /// The host is reachable but a stateful device answers on its behalf.
    Unfiltered {
        /// Supporting evidence.
        evidence: ResponseEvidence,
    },
}

impl Verdict {
    /// Return the port state represented by this verdict.
    pub const fn state(&self) -> PortState {
        match self {
            Self::Open { .. } => PortState::Open,
            Self::Closed { .. } => PortState::Closed,
            Self::Filtered { .. } => PortState::Filtered,
            Self::OpenFiltered { .. } => PortState::OpenFiltered,
            Self::Unfiltered { .. } => PortState::Unfiltered,
        }
    }

    /// Borrow the evidence attached to the verdict.
    pub const fn evidence(&self) -> &ResponseEvidence {
        match self {
            Self::Open { evidence }
            | Self::Closed { evidence }
            | Self::Filtered { evidence }
            | Self::OpenFiltered { evidence }
            | Self::Unfiltered { evidence } => evidence,
        }
    }

    /// Consume the verdict and return its evidence.
    pub fn into_evidence(self) -> ResponseEvidence {
        match self {
            Self::Open { evidence }
            | Self::Closed { evidence }
            | Self::Filtered { evidence }
            | Self::OpenFiltered { evidence }
            | Self::Unfiltered { evidence } => evidence,
        }
    }
}

/// A store that tracks outstanding probes and correlates responses.
pub trait CorrelationStore: Send + Sync {
    /// Register a probe with an absolute deadline.
    fn register(&self, key: ProbeKey, deadline: Instant) -> ProbeHandle;

    /// Correlate a received packet, returning a verdict if it decides a probe.
    fn on_packet(&self, pkt: &ParsedPacket) -> Option<Verdict>;

    /// Expire probes whose deadlines have passed.
    fn reap(&self, now: Instant) -> Vec<(ProbeHandle, Verdict)>;

    /// Number of probes currently outstanding.
    fn in_flight(&self) -> usize;
}
