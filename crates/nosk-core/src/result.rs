//! Scan result data model shared by every report sink.

use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use nosk_common::{HostState, MacAddr, PortState, Protocol};
use serde::{Deserialize, Serialize};

use crate::correlation::{ProbeKey, ResponseEvidence};

/// Why a result exists and which subsystem produced it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Provenance {
    /// Produced by an active probe.
    Active {
        /// Backend name.
        backend: String,
        /// Technique name.
        technique: String,
        /// Worker shard.
        shard: u32,
    },
    /// Observed through passive capture.
    Passive {
        /// Capture source.
        source: String,
    },
    /// Added or modified by an enrichment provider.
    Enriched {
        /// Provider name.
        provider: String,
    },
    /// Escalated from the stateless sweep to deep probing.
    Promoted {
        /// Phase the result was promoted from.
        from: String,
    },
}

/// Service identification for an open port.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Service {
    /// Canonical service name.
    pub name: String,
    /// Product name.
    pub product: Option<String>,
    /// Product version.
    pub version: Option<String>,
    /// Common Platform Enumeration identifiers.
    pub cpe: Vec<String>,
    /// Raw banner captured from the service.
    pub banner: Option<String>,
    /// Confidence in `0..=100`.
    pub confidence: u8,
}

/// Operating-system match for a host.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OsMatch {
    /// Human-readable OS name.
    pub name: String,
    /// Accuracy in `0..=100`.
    pub accuracy: u8,
    /// CPE identifiers.
    pub cpe: Vec<String>,
    /// OS class labels.
    pub classes: Vec<String>,
}

/// A script, detector, or enrichment finding.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScriptFinding {
    /// Finding category, such as `vuln` or `info`.
    pub kind: String,
    /// Script or detector name.
    pub name: String,
    /// Human-readable output.
    pub output: String,
    /// Associated CVE, when applicable.
    pub cve: Option<String>,
    /// Severity label, when applicable.
    pub severity: Option<String>,
}

/// A single passive observation of a host or port.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PassiveObservation {
    /// Observed address.
    pub ip: IpAddr,
    /// Observed hardware address.
    pub mac: Option<MacAddr>,
    /// Observed port.
    pub port: Option<u16>,
    /// Observed protocol.
    pub proto: Option<Protocol>,
    /// Capture source name.
    pub source: String,
    /// Wall-clock time of the observation.
    pub observed_at: SystemTime,
}

/// Result for one scanned port.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PortResult {
    /// Port number.
    pub port: u16,
    /// Protocol.
    pub proto: Protocol,
    /// Final state.
    pub state: PortState,
    /// Service identification, when detected.
    pub service: Option<Service>,
    /// Round-trip time.
    pub rtt: Option<Duration>,
    /// Evidence that decided the state.
    pub evidence: ResponseEvidence,
    /// Result provenance.
    pub provenance: Provenance,
}

/// Which phase of the two-phase scan produced a verdict.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ScanPhase {
    /// Cheap stateless sweep across the full target and port set.
    Sweep,
    /// Stateful deep phase, run only for hosts promoted by the sweep.
    ///
    /// Reserved for a future engine-side deep phase. The CLI currently owns
    /// deep probing, so the engine emits [`ScanPhase::Sweep`] only.
    Deep,
}

/// A single verdict emitted by a scan worker toward the result merger.
///
/// Verdicts travel through the engine's internal channel so that every backend
/// assembles [`PortResult`] values in exactly one place. This type is distinct
/// from [`crate::correlation::Verdict`]; the correlation stores keep their own
/// verdict type.
#[derive(Clone, Debug)]
pub struct ScanVerdict {
    /// Identity of the probe that produced the verdict.
    pub key: ProbeKey,
    /// Classified port state.
    pub state: PortState,
    /// Evidence that decided the state, carried through unchanged.
    pub evidence: ResponseEvidence,
    /// Why this result exists and which subsystem produced it.
    pub provenance: Provenance,
    /// Phase that produced the verdict.
    pub phase: ScanPhase,
}

/// A host found by the discovery phase.
///
/// The MAC address is populated when layer-2 discovery (ARP) learned it, and
/// remains `None` for probe-based discovery methods.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiscoveredHost {
    /// Host address.
    pub addr: IpAddr,
    /// Hardware address learned through ARP, when available.
    pub mac: Option<MacAddr>,
}

/// Result for one scanned or discovered host.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostResult {
    /// Host address.
    pub addr: IpAddr,
    /// Hardware address, when known.
    pub mac: Option<MacAddr>,
    /// Liveness state.
    pub state: HostState,
    /// Reverse or discovered hostname.
    pub hostname: Option<String>,
    /// Port results, sorted by port number.
    pub ports: Vec<PortResult>,
    /// Operating-system match.
    pub os: Option<OsMatch>,
    /// Script and detector findings.
    pub scripts: Vec<ScriptFinding>,
    /// Passive observations.
    pub passive: Vec<PassiveObservation>,
    /// Wall-clock scan start for this host.
    pub scan_started: SystemTime,
    /// Wall-clock scan end for this host.
    pub scan_ended: SystemTime,
}

impl HostResult {
    /// Create an empty host result with the given liveness state.
    pub fn new(addr: IpAddr, state: HostState) -> Self {
        let now = SystemTime::now();
        Self {
            addr,
            mac: None,
            state,
            hostname: None,
            ports: Vec::new(),
            os: None,
            scripts: Vec::new(),
            passive: Vec::new(),
            scan_started: now,
            scan_ended: now,
        }
    }

    /// Insert a port result, replacing an existing entry for the same tuple.
    ///
    /// A non-filtered verdict always wins over a filtered one.
    pub fn upsert_port(&mut self, result: PortResult) {
        if let Some(existing) = self
            .ports
            .iter_mut()
            .find(|entry| entry.port == result.port && entry.proto == result.proto)
        {
            if existing.state == PortState::Filtered || result.state != PortState::Filtered {
                *existing = result;
            }
            return;
        }
        self.ports.push(result);
        self.ports
            .sort_by_key(|entry| (entry.port, entry.proto.number()));
    }

    /// Return an iterator over open ports.
    pub fn open_ports(&self) -> impl Iterator<Item = &PortResult> {
        self.ports
            .iter()
            .filter(|port| port.state == PortState::Open)
    }

    /// Mark the host result as finished at the current time.
    pub fn finish(&mut self) {
        self.scan_ended = SystemTime::now();
    }
}

/// Metadata emitted at the start of a scan.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanMeta {
    /// Scanner name and version.
    pub version: String,
    /// Command line used for the scan.
    pub args: String,
    /// Selected backend name.
    pub backend: String,
    /// Selected interface name.
    pub interface: Option<String>,
    /// Wall-clock start time.
    pub started: SystemTime,
}

/// Summary emitted at the end of a scan.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ScanSummary {
    /// Hosts that responded.
    pub hosts_up: usize,
    /// Hosts that did not respond.
    pub hosts_down: usize,
    /// Open ports found.
    pub open_ports: usize,
    /// Total wall-clock duration.
    pub elapsed: Duration,
    /// Process exit code that should be returned.
    pub exit_code: i32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use nosk_common::MacAddr;

    #[test]
    fn host_result_carries_a_mac_address() {
        let mut host = HostResult::new("192.0.2.10".parse().expect("address"), HostState::Up);
        assert!(host.mac.is_none());
        host.mac = Some(MacAddr([0x02, 0x00, 0x5a, 0x1b, 0x2c, 0x3d]));
        assert_eq!(
            host.mac.map(|mac| mac.to_string()).as_deref(),
            Some("02:00:5a:1b:2c:3d")
        );
        let discovered = DiscoveredHost {
            addr: host.addr,
            mac: host.mac,
        };
        assert_eq!(discovered.addr, host.addr);
        assert!(discovered.mac.is_some());
    }
}
