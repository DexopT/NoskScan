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

/// How the evidence behind a verdict was obtained.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum EvidenceKind {
    /// Raw bytes captured on a socket. Replayable.
    #[default]
    Captured,
    /// Synthesized from an operating-system verdict (for example a successful
    /// `connect(2)` call). The exact deciding packet was never seen by this
    /// process, so the evidence is informative but not replayable.
    Synthetic {
        /// Syscall or probe mechanism that produced the verdict.
        syscall: String,
    },
}

impl EvidenceKind {
    /// Short human-readable label used by `--explain` and JSON output.
    pub fn label(&self) -> String {
        match self {
            Self::Captured => "captured".to_string(),
            Self::Synthetic { syscall } => format!("synthetic({syscall})"),
        }
    }
}

/// The bytes and structured view that decided a verdict.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResponseEvidence {
    /// How the evidence was obtained.
    #[serde(default)]
    pub kind: EvidenceKind,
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
            kind: EvidenceKind::Captured,
            raw: parsed.raw.clone(),
            parsed: parsed.clone(),
            matched_on: matched_on.into(),
            rtt,
        }
    }

    /// Build timeout evidence: no packet was captured, so the kind is synthetic.
    pub fn timeout(matched_on: impl Into<String>, rtt: Duration) -> Self {
        Self {
            kind: EvidenceKind::Synthetic {
                syscall: "timeout".to_string(),
            },
            raw: Vec::new(),
            parsed: ParsedPacket::default(),
            matched_on: matched_on.into(),
            rtt,
        }
    }

    /// Mark this evidence as synthesized from an operating-system verdict.
    pub fn as_synthetic(mut self, syscall: impl Into<String>) -> Self {
        self.kind = EvidenceKind::Synthetic {
            syscall: syscall.into(),
        };
        self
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
        Self::new(&parsed, matched_on, rtt).as_synthetic("probe")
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

#[cfg(test)]
mod evidence_tests {
    use super::*;

    #[test]
    fn evidence_kind_distinguishes_captured_from_synthetic() {
        let parsed = ParsedPacket::default();
        let captured = ResponseEvidence::new(&parsed, "syn_ack", Duration::ZERO);
        assert_eq!(captured.kind.label(), "captured");
        let synthetic = captured.clone().as_synthetic("connect");
        assert_eq!(synthetic.kind.label(), "synthetic(connect)");
        assert_eq!(
            ResponseEvidence::timeout("no_response", Duration::ZERO)
                .kind
                .label(),
            "synthetic(timeout)"
        );
    }
}
