//! Stateful correlation store.
//!
//! One store is created per worker; the worker owns every probe it registers,
//! so a single mutex around the hash map is uncontended in the normal path.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nosk_common::{PortState, Protocol, ScanTechnique};

use crate::correlation::{CorrelationStore, ProbeHandle, ProbeKey, ResponseEvidence, Verdict};
use crate::packet::ParsedPacket;

/// Minimum retransmission timeout, per RFC 6298.
pub const MIN_RTO: Duration = Duration::from_millis(250);
const ALPHA: f64 = 0.125;
const BETA: f64 = 0.25;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct MatchKey {
    dst: IpAddr,
    dst_port: u16,
    src_port: u16,
    proto: Protocol,
}

impl From<&ProbeKey> for MatchKey {
    fn from(key: &ProbeKey) -> Self {
        Self {
            dst: key.dst_ip,
            dst_port: key.dst_port,
            src_port: key.src_port,
            proto: key.proto,
        }
    }
}

#[derive(Clone, Debug)]
struct ProbeState {
    key: ProbeKey,
    sent_at: Instant,
    deadline: Instant,
    retries_left: u8,
    srtt: Duration,
    rttvar: Duration,
    seq: u32,
}

impl ProbeState {
    fn rto(&self, max_rtt: Duration) -> Duration {
        let variance = self.rttvar.saturating_mul(4).max(MIN_RTO);
        (self.srtt + variance).min(max_rtt).max(MIN_RTO)
    }

    fn observe_rtt(&mut self, sample: Duration) {
        let sample = sample.as_secs_f64();
        if self.srtt.is_zero() {
            self.srtt = Duration::from_secs_f64(sample);
            self.rttvar = Duration::from_secs_f64(sample / 2.0);
            return;
        }
        let srtt = self.srtt.as_secs_f64();
        let rttvar = self.rttvar.as_secs_f64();
        let deviation = (srtt - sample).abs();
        let new_rttvar = (1.0 - BETA) * rttvar + BETA * deviation;
        let new_srtt = (1.0 - ALPHA) * srtt + ALPHA * sample;
        self.srtt = Duration::from_secs_f64(new_srtt.max(0.0));
        self.rttvar = Duration::from_secs_f64(new_rttvar.max(0.0));
    }
}

/// A precise correlation store backed by a sharded hash map.
pub struct StatefulStore {
    entries: Mutex<HashMap<MatchKey, ProbeState>>,
    initial_rtt: Duration,
    max_rtt: Duration,
    retries: u8,
    sequence: AtomicU32,
}

impl StatefulStore {
    /// Create a store with the timing profile's RTT bounds and retry budget.
    pub fn new(initial_rtt: Duration, max_rtt: Duration, retries: u8) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            initial_rtt,
            max_rtt,
            retries,
            sequence: AtomicU32::new(0x1020_3040),
        }
    }

    /// Register a probe with an explicit initial sequence number.
    pub fn register_with_seq(&self, key: ProbeKey, deadline: Instant, seq: u32) -> ProbeHandle {
        let now = Instant::now();
        let initial = self.initial_rtt.min(self.max_rtt);
        let state = ProbeState {
            key,
            sent_at: now,
            deadline,
            retries_left: self.retries,
            srtt: initial,
            rttvar: initial / 2,
            seq,
        };
        if let Ok(mut entries) = self.entries.lock() {
            entries.insert(MatchKey::from(&key), state);
        }
        ProbeHandle { key, deadline }
    }

    fn guard(&self) -> std::sync::MutexGuard<'_, HashMap<MatchKey, ProbeState>> {
        match self.entries.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn classify_tcp(state: &ProbeState, packet: &ParsedPacket, now: Instant) -> Option<Verdict> {
        let evidence = || {
            let mut evidence = ResponseEvidence::new(
                packet,
                "tcp.unclassified",
                now.saturating_duration_since(state.sent_at),
            );
            evidence.rtt = now.saturating_duration_since(state.sent_at);
            evidence
        };
        match state.key.technique {
            ScanTechnique::Syn => {
                if packet.is_syn_ack() {
                    let ack = packet.tcp_ack.unwrap_or(0);
                    let seq = packet.tcp_seq.unwrap_or(0);
                    if ack == state.seq.wrapping_add(1) && seq > 0 {
                        let mut evidence = evidence();
                        evidence.matched_on = "syn_ack.ack_matches".into();
                        return Some(Verdict::Open { evidence });
                    }
                }
                if packet.is_rst() {
                    let seq = packet.tcp_seq.unwrap_or(0);
                    let ack = packet.tcp_ack.unwrap_or(0);
                    if (seq == 0 && ack == 0)
                        || seq == state.seq
                        || ack == state.seq.wrapping_add(1)
                    {
                        let mut evidence = evidence();
                        evidence.matched_on = "rst.seq_in_window".into();
                        return Some(Verdict::Closed { evidence });
                    }
                }
                None
            }
            ScanTechnique::Ack => {
                if packet.is_rst() {
                    let mut evidence = evidence();
                    evidence.matched_on = "rst.stateful_firewall".into();
                    return Some(Verdict::Unfiltered { evidence });
                }
                None
            }
            ScanTechnique::Fin | ScanTechnique::Null | ScanTechnique::Xmas => {
                if packet.is_rst() {
                    let mut evidence = evidence();
                    evidence.matched_on = "rst.closed_port".into();
                    return Some(Verdict::Closed { evidence });
                }
                None
            }
            _ => None,
        }
    }

    fn classify_icmp(state: &ProbeState, packet: &ParsedPacket, now: Instant) -> Option<Verdict> {
        if packet.protocol != Some(Protocol::Icmp) {
            return None;
        }
        let ty = packet.icmp_type?;
        let code = packet.icmp_code.unwrap_or(0);
        if ty != 3 && ty != 1 {
            return None;
        }
        let embedded = packet.embedded_tuple();
        let matches = match embedded {
            Some((inner_src, inner_src_port, inner_dst_port)) => {
                let target_matches =
                    inner_src == state.key.dst_ip || state.key.dst_ip.is_loopback();
                target_matches
                    && inner_src_port == state.key.src_port
                    && inner_dst_port == state.key.dst_port
            }
            None => false,
        };
        if !matches {
            return None;
        }
        let mut evidence = ResponseEvidence::new(
            packet,
            "icmp.unreachable",
            now.saturating_duration_since(state.sent_at),
        );
        match state.key.proto {
            Protocol::Udp => {
                if ty == 3 && code == 3 {
                    evidence.matched_on = "icmp.port_unreachable".into();
                    Some(Verdict::Closed { evidence })
                } else if ty == 3 && matches!(code, 1 | 2 | 9 | 10 | 13) {
                    evidence.matched_on = "icmp.admin_prohibited".into();
                    Some(Verdict::Filtered { evidence })
                } else {
                    evidence.matched_on = "icmp.filtered".into();
                    Some(Verdict::Filtered { evidence })
                }
            }
            _ => {
                if ty == 3 && matches!(code, 0 | 1 | 2 | 3 | 9 | 10 | 13) {
                    evidence.matched_on = "icmp.type3_filtered".into();
                    Some(Verdict::Filtered { evidence })
                } else if ty == 3 && code == 4 {
                    evidence.matched_on = "icmp.frag_needed".into();
                    Some(Verdict::Filtered { evidence })
                } else {
                    None
                }
            }
        }
    }

    fn terminal_state(technique: ScanTechnique) -> Verdict {
        match technique {
            ScanTechnique::Fin | ScanTechnique::Null | ScanTechnique::Xmas => {
                Verdict::OpenFiltered {
                    evidence: ResponseEvidence {
                        raw: Vec::new(),
                        parsed: ParsedPacket::default(),
                        matched_on: "no_response.open_filtered".into(),
                        rtt: Duration::ZERO,
                    },
                }
            }
            ScanTechnique::Ack => Verdict::Filtered {
                evidence: ResponseEvidence {
                    raw: Vec::new(),
                    parsed: ParsedPacket::default(),
                    matched_on: "no_response.filtered".into(),
                    rtt: Duration::ZERO,
                },
            },
            _ => Verdict::Filtered {
                evidence: ResponseEvidence {
                    raw: Vec::new(),
                    parsed: ParsedPacket::default(),
                    matched_on: "retry_budget_exhausted".into(),
                    rtt: Duration::ZERO,
                },
            },
        }
    }
}

impl CorrelationStore for StatefulStore {
    fn register(&self, key: ProbeKey, deadline: Instant) -> ProbeHandle {
        let seq = self.sequence.fetch_add(1, Ordering::Relaxed);
        self.register_with_seq(key, deadline, seq)
    }

    fn on_packet(&self, pkt: &ParsedPacket) -> Option<Verdict> {
        let now = Instant::now();
        let mut guard = self.guard();
        let match_key = if pkt.protocol == Some(Protocol::Icmp) {
            let (inner_src, inner_src_port, inner_dst_port) = pkt.embedded_tuple()?;
            *guard
                .iter()
                .find(|(key, _)| {
                    key.dst == inner_src
                        && key.src_port == inner_src_port
                        && key.dst_port == inner_dst_port
                })
                .map(|(key, _)| key)?
        } else {
            MatchKey {
                dst: pkt.src?,
                dst_port: pkt.src_port?,
                src_port: pkt.dst_port?,
                proto: pkt.protocol?,
            }
        };
        let state = guard.get(&match_key)?;
        let verdict = if pkt.protocol == Some(Protocol::Icmp) {
            Self::classify_icmp(state, pkt, now)
        } else {
            let mut verdict = Self::classify_tcp(state, pkt, now);
            if verdict.is_none() && state.key.proto == Protocol::Udp {
                let mut evidence = ResponseEvidence::new(
                    pkt,
                    "udp_application_response",
                    now.saturating_duration_since(state.sent_at),
                );
                evidence.matched_on = "udp_application_response".into();
                verdict = Some(Verdict::Open { evidence });
            }
            verdict
        }?;
        guard.remove(&match_key);
        Some(verdict)
    }

    fn reap(&self, now: Instant) -> Vec<(ProbeHandle, Verdict)> {
        let mut guard = self.guard();
        let mut expired = Vec::new();
        let mut remove = Vec::new();
        for (match_key, state) in guard.iter_mut() {
            if now < state.deadline {
                continue;
            }
            if state.retries_left > 0 {
                state.retries_left -= 1;
                let rto = state.rto(self.max_rtt);
                state.sent_at = now;
                state.deadline = now + rto;
                continue;
            }
            let mut verdict = Self::terminal_state(state.key.technique);
            match &mut verdict {
                Verdict::OpenFiltered { evidence }
                | Verdict::Filtered { evidence }
                | Verdict::Closed { evidence }
                | Verdict::Open { evidence }
                | Verdict::Unfiltered { evidence } => {
                    evidence.rtt = now.saturating_duration_since(state.sent_at);
                }
            }
            expired.push((
                ProbeHandle {
                    key: state.key,
                    deadline: state.deadline,
                },
                verdict,
            ));
            remove.push(*match_key);
        }
        for key in remove {
            guard.remove(&key);
        }
        expired
    }

    fn in_flight(&self) -> usize {
        self.guard().len()
    }
}

impl StatefulStore {
    /// Update the smoothed RTT for a probe; exposed for tests and retransmit logic.
    pub fn observe_rtt(&self, key: &ProbeKey, sample: Duration) {
        let mut guard = self.guard();
        if let Some(state) = guard.get_mut(&MatchKey::from(key)) {
            state.observe_rtt(sample);
        }
    }

    /// Return the current retransmission timeout for a probe.
    pub fn rto(&self, key: &ProbeKey) -> Option<Duration> {
        self.guard()
            .get(&MatchKey::from(key))
            .map(|state| state.rto(self.max_rtt))
    }
}

/// The port state a retry-exhausted probe should report.
pub const RETRY_EXHAUSTED_STATE: PortState = PortState::Filtered;

#[cfg(test)]
mod tests {
    use super::*;
    use nosk_transport::TcpFlags;

    fn key(technique: ScanTechnique) -> ProbeKey {
        ProbeKey {
            dst_ip: "127.0.0.1".parse().expect("ip"),
            dst_port: 80,
            src_port: 40000,
            proto: Protocol::Tcp,
            technique,
        }
    }

    fn syn_ack(ack: u32, seq: u32) -> ParsedPacket {
        ParsedPacket::from_fields(
            "127.0.0.1".parse().expect("ip"),
            "127.0.0.1".parse().expect("ip"),
            Protocol::Tcp,
            Some(80),
            Some(40000),
            Some(TcpFlags::syn_ack()),
            Some(seq),
            Some(ack),
        )
    }

    #[test]
    fn valid_syn_ack_is_open() {
        let store = StatefulStore::new(Duration::from_secs(1), Duration::from_secs(2), 2);
        let handle = store.register_with_seq(
            key(ScanTechnique::Syn),
            Instant::now() + Duration::from_secs(1),
            100,
        );
        let verdict = store.on_packet(&syn_ack(101, 5000)).expect("verdict");
        assert_eq!(verdict.state(), PortState::Open);
        assert_eq!(verdict.evidence().matched_on, "syn_ack.ack_matches");
        assert_eq!(store.in_flight(), 0);
        assert_eq!(handle.key.dst_port, 80);
    }

    #[test]
    fn wrong_ack_is_ignored() {
        let store = StatefulStore::new(Duration::from_secs(1), Duration::from_secs(2), 2);
        store.register_with_seq(
            key(ScanTechnique::Syn),
            Instant::now() + Duration::from_secs(1),
            100,
        );
        assert!(store.on_packet(&syn_ack(999, 5000)).is_none());
        assert_eq!(store.in_flight(), 1);
    }

    #[test]
    fn rst_is_closed() {
        let store = StatefulStore::new(Duration::from_secs(1), Duration::from_secs(2), 2);
        store.register_with_seq(
            key(ScanTechnique::Syn),
            Instant::now() + Duration::from_secs(1),
            100,
        );
        let packet = ParsedPacket::from_fields(
            "127.0.0.1".parse().expect("ip"),
            "127.0.0.1".parse().expect("ip"),
            Protocol::Tcp,
            Some(80),
            Some(40000),
            Some(TcpFlags::rst()),
            Some(0),
            Some(0),
        );
        let verdict = store.on_packet(&packet).expect("verdict");
        assert_eq!(verdict.state(), PortState::Closed);
    }

    #[test]
    fn ack_rst_is_unfiltered() {
        let store = StatefulStore::new(Duration::from_secs(1), Duration::from_secs(2), 2);
        let mut probe = key(ScanTechnique::Ack);
        probe.dst_port = 443;
        store.register_with_seq(probe, Instant::now() + Duration::from_secs(1), 1);
        let packet = ParsedPacket::from_fields(
            "127.0.0.1".parse().expect("ip"),
            "127.0.0.1".parse().expect("ip"),
            Protocol::Tcp,
            Some(443),
            Some(40000),
            Some(TcpFlags::rst()),
            Some(0),
            Some(0),
        );
        assert_eq!(
            store.on_packet(&packet).expect("verdict").state(),
            PortState::Unfiltered
        );
    }

    #[test]
    fn reap_emits_filtered_after_retries() {
        let store = StatefulStore::new(Duration::from_millis(100), Duration::from_millis(200), 1);
        store.register_with_seq(key(ScanTechnique::Syn), Instant::now(), 100);
        let first = store.reap(Instant::now() + Duration::from_secs(1));
        assert!(first.is_empty(), "first reap retransmits");
        let second = store.reap(Instant::now() + Duration::from_secs(10));
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].1.state(), PortState::Filtered);
    }

    #[test]
    fn fin_no_response_is_open_filtered() {
        let store = StatefulStore::new(Duration::from_millis(50), Duration::from_millis(100), 0);
        store.register_with_seq(key(ScanTechnique::Fin), Instant::now(), 7);
        let expired = store.reap(Instant::now() + Duration::from_secs(1));
        assert_eq!(expired[0].1.state(), PortState::OpenFiltered);
    }
}
