//! Stateless correlation and ZMap-style address permutation.
//!
//! The stateless path stores only in-flight probes, never the target set. The
//! permutation walks the target block in a pseudorandom, bijective order so a
//! sweep can be stopped and resumed without materialising every address.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nosk_common::{PortState, Protocol, ScanTechnique};

use crate::correlation::{CorrelationStore, ProbeHandle, ProbeKey, ResponseEvidence, Verdict};
use crate::packet::{ParsedPacket, SCTP_CHUNK_ABORT, SCTP_CHUNK_INIT_ACK};

/// A multiplicative-group permutation with cycle walking.
#[derive(Clone, Copy, Debug)]
pub struct Permutation {
    n: u64,
    prime: u64,
    a: u64,
    b: u64,
}

impl Permutation {
    /// Build a permutation over `0..n` from a 64-bit seed.
    pub fn new(n: u64, seed: u64) -> Self {
        if n <= 1 {
            return Self {
                n,
                prime: 2,
                a: 1,
                b: 0,
            };
        }
        let prime = next_prime(n);
        let modulus = prime as u128;
        let exponent = (seed % (prime - 2).max(1)) + 1;
        let a = pow_mod(2, exponent, prime);
        let b = splitmix64(seed) % prime;
        debug_assert!(modulus > 0);
        Self { n, prime, a, b }
    }

    /// Return the block size this permutation covers.
    pub const fn len(&self) -> u64 {
        self.n
    }

    /// Return `true` when the permutation covers no addresses.
    pub const fn is_empty(&self) -> bool {
        self.n == 0
    }

    /// Map an index in `0..n` to a permuted index in `0..n`.
    pub fn permute(&self, index: u64) -> u64 {
        if self.n <= 1 {
            return 0;
        }
        let prime = self.prime as u128;
        let mut x = ((self.a as u128 * index as u128 + self.b as u128) % prime) as u64;
        let mut guard = 0u64;
        while x >= self.n {
            x = ((self.a as u128 * x as u128 + self.b as u128) % prime) as u64;
            guard += 1;
            if guard > self.prime {
                break;
            }
        }
        x
    }
}

fn splitmix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

fn pow_mod(base: u64, mut exponent: u64, modulus: u64) -> u64 {
    if modulus <= 1 {
        return 0;
    }
    let mut result = 1u128;
    let mut base = (base % modulus) as u128;
    let modulus = modulus as u128;
    while exponent > 0 {
        if exponent & 1 == 1 {
            result = (result * base) % modulus;
        }
        base = (base * base) % modulus;
        exponent >>= 1;
    }
    result as u64
}

fn is_prime(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    for prime in [2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        if n == prime {
            return true;
        }
        if n % prime == 0 {
            return false;
        }
    }
    let mut d = n - 1;
    let mut s = 0u32;
    while d % 2 == 0 {
        d /= 2;
        s += 1;
    }
    for base in [2u64, 325, 9375, 28_178, 450_775, 9_780_504, 1_795_265_022] {
        let base = base % n;
        if base == 0 {
            continue;
        }
        let mut x = pow_mod(base, d, n);
        if x == 1 || x == n - 1 {
            continue;
        }
        let mut composite = true;
        for _ in 1..s {
            x = ((x as u128 * x as u128) % n as u128) as u64;
            if x == n - 1 {
                composite = false;
                break;
            }
        }
        if composite {
            return false;
        }
    }
    true
}

fn next_prime(n: u64) -> u64 {
    if n <= 2 {
        return 2;
    }
    let mut candidate = n | 1;
    loop {
        if is_prime(candidate) {
            return candidate;
        }
        candidate += 2;
    }
}

/// A store holding only in-flight probes for the stateless sweep.
pub struct StatelessStore {
    entries: Mutex<VecDeque<Entry>>,
    capacity: usize,
    retries: u8,
}

#[derive(Clone, Debug)]
struct Entry {
    key: ProbeKey,
    deadline: Instant,
    sent_at: Instant,
    retries_left: u8,
}

impl StatelessStore {
    /// Create a store with a bounded in-flight window.
    pub fn new(capacity: usize, retries: u8) -> Self {
        Self {
            entries: Mutex::new(VecDeque::with_capacity(capacity.min(65_536))),
            capacity: capacity.max(1),
            retries,
        }
    }

    fn guard(&self) -> std::sync::MutexGuard<'_, VecDeque<Entry>> {
        match self.entries.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn evidence(packet: &ParsedPacket, rule: &str, rtt: Duration) -> ResponseEvidence {
        let mut evidence = ResponseEvidence::new(packet, rule, rtt);
        evidence.matched_on = rule.to_string();
        evidence
    }

    /// Return `true` when `packet` is a response to the probe identified by `key`.
    ///
    /// TCP, UDP, and SCTP probes are answered by a packet from the target whose
    /// source port is the probe's destination port and whose destination port is
    /// the probe's source port. An IP-protocol probe has no ports, so a response
    /// only has to carry the same IP protocol number from the target.
    fn response_matches(key: &ProbeKey, packet: &ParsedPacket) -> bool {
        match key.proto {
            Protocol::IpProto(number) => packet.protocol.and_then(Protocol::number) == Some(number),
            proto => {
                packet.protocol == Some(proto)
                    && packet.src_port == Some(key.dst_port)
                    && packet.dst_port == Some(key.src_port)
            }
        }
    }

    /// Find the in-flight probe an incoming packet correlates with.
    ///
    /// ICMP errors are matched through the packet quoted inside them: the quoted
    /// packet is the probe that was sent, so its destination is the target and
    /// its ports are the probe's ports. SCTP and IP-protocol probes therefore
    /// correlate through exactly the same quoted evidence as TCP and UDP probes,
    /// and an ICMP error generated by a router still finds the right target.
    ///
    /// An ICMP packet that does not quote a probe is not an error: it is a
    /// direct response from the target, which decides an ICMP (protocol 1)
    /// IP-protocol probe.
    fn match_position(entries: &VecDeque<Entry>, packet: &ParsedPacket) -> Option<usize> {
        if packet.protocol == Some(Protocol::Icmp) {
            if let Some(inner) = packet.embedded_ip() {
                let position = entries.iter().position(|entry| {
                    entry.key.dst_ip == inner.dst
                        && match entry.key.proto {
                            Protocol::IpProto(number) => inner.protocol.number() == Some(number),
                            proto => {
                                inner.protocol == proto
                                    && inner.src_port == Some(entry.key.src_port)
                                    && inner.dst_port == Some(entry.key.dst_port)
                            }
                        }
                });
                if position.is_some() {
                    return position;
                }
            }
            let src = packet.src?;
            return entries.iter().position(|entry| {
                entry.key.dst_ip == src
                    && matches!(
                        entry.key.proto,
                        Protocol::IpProto(number)
                            if packet.protocol.and_then(Protocol::number) == Some(number)
                    )
            });
        }
        let src = packet.src?;
        entries
            .iter()
            .position(|entry| entry.key.dst_ip == src && Self::response_matches(&entry.key, packet))
    }

    /// Classify an ICMP error against the probe it matched.
    fn classify_icmp(entry: &Entry, packet: &ParsedPacket, rtt: Duration) -> Option<Verdict> {
        let code = packet.icmp_code.unwrap_or(0);
        match entry.key.proto {
            Protocol::Sctp => {
                // A protocol-unreachable error quotes the INIT probe and proves
                // the host is reachable but does not implement SCTP, so the
                // port is closed. Any other unreachable error is a filter.
                if packet.is_icmp_protocol_unreachable() {
                    Some(Verdict::Closed {
                        evidence: Self::evidence(packet, "sctp.icmp_protocol_unreachable", rtt),
                    })
                } else {
                    Some(Verdict::Filtered {
                        evidence: Self::evidence(packet, "icmp.filtered", rtt),
                    })
                }
            }
            Protocol::IpProto(number) => {
                // An ICMP packet that does not quote the probe is a direct
                // response from the target (for example an echo reply), which
                // proves that the target speaks ICMP.
                let quotes_probe = packet
                    .embedded_ip()
                    .map(|inner| {
                        inner.dst == entry.key.dst_ip && inner.protocol.number() == Some(number)
                    })
                    .unwrap_or(false);
                if !quotes_probe {
                    return Some(Verdict::Open {
                        evidence: Self::evidence(packet, "ip_proto.response", rtt),
                    });
                }
                if packet.is_icmp_protocol_unreachable() {
                    Some(Verdict::Closed {
                        evidence: Self::evidence(packet, "ip_proto.icmp_protocol_unreachable", rtt),
                    })
                } else {
                    Some(Verdict::Filtered {
                        evidence: Self::evidence(packet, "icmp.filtered", rtt),
                    })
                }
            }
            Protocol::Udp if code == 3 => Some(Verdict::Closed {
                evidence: Self::evidence(packet, "icmp.port_unreachable", rtt),
            }),
            _ => Some(Verdict::Filtered {
                evidence: Self::evidence(packet, "icmp.filtered", rtt),
            }),
        }
    }

    /// Classify a matched non-ICMP packet.
    fn classify(entry: &Entry, packet: &ParsedPacket, rtt: Duration) -> Option<Verdict> {
        if packet.protocol == Some(Protocol::Icmp) {
            return Self::classify_icmp(entry, packet, rtt);
        }
        match entry.key.proto {
            Protocol::Sctp => {
                // INIT ACK proves the endpoint accepted the INIT; ABORT proves
                // it processed it but has no listener. Any other chunk type
                // still came from an SCTP stack answering this probe.
                let rule = match packet.sctp_chunk_type {
                    Some(SCTP_CHUNK_INIT_ACK) => "sctp.init_ack",
                    Some(SCTP_CHUNK_ABORT) => "sctp.abort",
                    _ => "sctp.response",
                };
                let evidence = Self::evidence(packet, rule, rtt);
                Some(if packet.sctp_chunk_type == Some(SCTP_CHUNK_ABORT) {
                    Verdict::Closed { evidence }
                } else {
                    Verdict::Open { evidence }
                })
            }
            Protocol::IpProto(_) => Some(Verdict::Open {
                evidence: Self::evidence(packet, "ip_proto.response", rtt),
            }),
            _ => {
                if packet.is_syn_ack() {
                    return Some(Verdict::Open {
                        evidence: Self::evidence(packet, "syn_ack.stateless", rtt),
                    });
                }
                if packet.is_rst() {
                    return Some(Verdict::Closed {
                        evidence: Self::evidence(packet, "rst.stateless", rtt),
                    });
                }
                if entry.key.proto == Protocol::Udp {
                    return Some(Verdict::Open {
                        evidence: Self::evidence(packet, "udp_application_response", rtt),
                    });
                }
                None
            }
        }
    }

    /// Correlate a received packet, returning the probe and verdict it decides.
    ///
    /// The engine needs the matched probe (not only the verdict) so the verdict
    /// carries the exact [`ProbeKey`] that was registered, including the SCTP
    /// source port and the IP-protocol pseudo-port. An entry is removed only
    /// when the packet actually decides it; unclassified traffic leaves the
    /// probe in flight for the retry budget.
    pub fn on_packet_with_key(&self, pkt: &ParsedPacket) -> Option<(ProbeKey, Verdict)> {
        let mut guard = self.guard();
        let position = Self::match_position(&guard, pkt)?;
        let entry = guard.get(position)?.clone();
        let rtt = Instant::now().saturating_duration_since(entry.sent_at);
        let verdict = Self::classify(&entry, pkt, rtt)?;
        guard.remove(position);
        Some((entry.key, verdict))
    }
}

impl CorrelationStore for StatelessStore {
    fn register(&self, key: ProbeKey, deadline: Instant) -> ProbeHandle {
        let mut guard = self.guard();
        if guard.len() >= self.capacity {
            guard.pop_front();
        }
        guard.push_back(Entry {
            key,
            deadline,
            sent_at: Instant::now(),
            retries_left: self.retries,
        });
        ProbeHandle { key, deadline }
    }

    fn on_packet(&self, pkt: &ParsedPacket) -> Option<Verdict> {
        self.on_packet_with_key(pkt).map(|(_, verdict)| verdict)
    }

    fn reap(&self, now: Instant) -> Vec<(ProbeHandle, Verdict)> {
        let mut guard = self.guard();
        let mut output = Vec::new();
        let mut keep = VecDeque::with_capacity(guard.len());
        while let Some(mut entry) = guard.pop_front() {
            if now < entry.deadline {
                keep.push_back(entry);
                continue;
            }
            if entry.retries_left > 0 {
                entry.retries_left -= 1;
                entry.sent_at = now;
                entry.deadline = now + Duration::from_millis(250);
                keep.push_back(entry);
                continue;
            }
            let state = if matches!(
                entry.key.technique,
                ScanTechnique::Fin | ScanTechnique::Null | ScanTechnique::Xmas
            ) {
                PortState::OpenFiltered
            } else {
                PortState::Filtered
            };
            let evidence = ResponseEvidence::timeout(
                "retry_budget_exhausted",
                now.saturating_duration_since(entry.sent_at),
            );
            let verdict = match state {
                PortState::OpenFiltered => Verdict::OpenFiltered { evidence },
                PortState::Closed => Verdict::Closed { evidence },
                _ => Verdict::Filtered { evidence },
            };
            output.push((
                ProbeHandle {
                    key: entry.key,
                    deadline: entry.deadline,
                },
                verdict,
            ));
        }
        *guard = keep;
        output
    }

    fn in_flight(&self) -> usize {
        self.guard().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nosk_transport::TcpFlags;

    fn assert_bijection(n: u64) {
        let permutation = Permutation::new(n, 0xfeed_face);
        let mut seen = vec![false; n as usize];
        for index in 0..n {
            let mapped = permutation.permute(index);
            assert!(mapped < n, "mapped {mapped} out of range for n={n}");
            assert!(!seen[mapped as usize], "duplicate {mapped} for n={n}");
            seen[mapped as usize] = true;
        }
        assert!(seen.iter().all(|value| *value));
    }

    #[test]
    fn permutation_is_bijective_small() {
        for n in [1, 7, 1000, 65_536] {
            assert_bijection(n);
        }
    }

    #[test]
    fn permutation_is_bijective_large() {
        assert_bijection(1 << 24);
    }

    #[test]
    fn permutation_order_is_not_identity() {
        let permutation = Permutation::new(1000, 42);
        let moved = (0..1000).filter(|i| permutation.permute(*i) != *i).count();
        assert!(moved > 900);
    }

    #[test]
    fn stateless_store_matches_syn_ack() {
        let store = StatelessStore::new(16, 0);
        store.register(
            ProbeKey {
                dst_ip: "10.0.0.1".parse().expect("ip"),
                dst_port: 443,
                src_port: 50000,
                proto: Protocol::Tcp,
                technique: ScanTechnique::Syn,
            },
            Instant::now() + Duration::from_secs(1),
        );
        let packet = ParsedPacket::from_fields(
            "10.0.0.1".parse().expect("ip"),
            "10.0.0.2".parse().expect("ip"),
            Protocol::Tcp,
            Some(443),
            Some(50000),
            Some(TcpFlags::syn_ack()),
            Some(9),
            Some(1),
        );
        let verdict = store.on_packet(&packet).expect("verdict");
        assert_eq!(verdict.state(), PortState::Open);
        assert_eq!(store.in_flight(), 0);
    }

    fn register(
        store: &StatelessStore,
        proto: Protocol,
        dst_port: u16,
        src_port: u16,
        technique: ScanTechnique,
    ) {
        store.register(
            ProbeKey {
                dst_ip: "10.0.0.1".parse().expect("ip"),
                dst_port,
                src_port,
                proto,
                technique,
            },
            Instant::now() + Duration::from_secs(1),
        );
    }

    fn sctp_packet(chunk_type: u8) -> ParsedPacket {
        let mut packet = ParsedPacket::from_fields(
            "10.0.0.1".parse().expect("ip"),
            "10.0.0.2".parse().expect("ip"),
            Protocol::Sctp,
            Some(80),
            Some(50000),
            None,
            None,
            None,
        );
        packet.sctp_chunk_type = Some(chunk_type);
        packet
    }

    #[test]
    fn stateless_store_classifies_sctp_chunks() {
        let store = StatelessStore::new(16, 0);
        register(&store, Protocol::Sctp, 80, 50000, ScanTechnique::Sctp);
        let (key, verdict) = store
            .on_packet_with_key(&sctp_packet(SCTP_CHUNK_INIT_ACK))
            .expect("init ack");
        assert_eq!(verdict.state(), PortState::Open);
        assert_eq!(verdict.evidence().matched_on, "sctp.init_ack");
        assert_eq!(key.dst_port, 80);
        assert_eq!(key.proto, Protocol::Sctp);
        assert_eq!(store.in_flight(), 0);

        let store = StatelessStore::new(16, 0);
        register(&store, Protocol::Sctp, 80, 50000, ScanTechnique::Sctp);
        let verdict = store
            .on_packet(&sctp_packet(SCTP_CHUNK_ABORT))
            .expect("abort");
        assert_eq!(verdict.state(), PortState::Closed);
        assert_eq!(verdict.evidence().matched_on, "sctp.abort");
    }

    #[test]
    fn stateless_store_times_out_sctp_as_filtered() {
        let store = StatelessStore::new(16, 0);
        register(&store, Protocol::Sctp, 80, 50000, ScanTechnique::Sctp);
        let verdicts = store.reap(Instant::now() + Duration::from_secs(2));
        assert_eq!(verdicts.len(), 1);
        assert_eq!(verdicts[0].1.state(), PortState::Filtered);
    }

    #[test]
    fn sctp_responses_do_not_match_tcp_probes() {
        let store = StatelessStore::new(16, 0);
        register(&store, Protocol::Tcp, 80, 50000, ScanTechnique::Syn);
        assert!(store.on_packet(&sctp_packet(SCTP_CHUNK_INIT_ACK)).is_none());
        assert_eq!(store.in_flight(), 1);

        let store = StatelessStore::new(16, 0);
        register(&store, Protocol::Udp, 80, 50000, ScanTechnique::Udp);
        assert!(store.on_packet(&sctp_packet(SCTP_CHUNK_INIT_ACK)).is_none());
        assert_eq!(store.in_flight(), 1);

        let store = StatelessStore::new(16, 0);
        register(&store, Protocol::Sctp, 80, 50000, ScanTechnique::Sctp);
        let tcp_syn_ack = ParsedPacket::from_fields(
            "10.0.0.1".parse().expect("ip"),
            "10.0.0.2".parse().expect("ip"),
            Protocol::Tcp,
            Some(80),
            Some(50000),
            Some(TcpFlags::syn_ack()),
            None,
            Some(1),
        );
        assert!(store.on_packet(&tcp_syn_ack).is_none());
        assert_eq!(store.in_flight(), 1);
    }

    #[test]
    fn stateless_store_classifies_sctp_icmp_protocol_unreachable() {
        let store = StatelessStore::new(16, 0);
        register(&store, Protocol::Sctp, 80, 50000, ScanTechnique::Sctp);
        let mut icmp = ParsedPacket {
            protocol: Some(Protocol::Icmp),
            icmp_type: Some(3),
            icmp_code: Some(2),
            ..ParsedPacket::default()
        };
        // Quoted probe: IPv4 header with protocol 132 plus the SCTP ports.
        let mut quoted = vec![0u8; 20];
        quoted[0] = 0x45;
        quoted[2..4].copy_from_slice(&28u16.to_be_bytes());
        quoted[8] = 64;
        quoted[9] = 132;
        quoted[12..16].copy_from_slice(&[10, 0, 0, 2]);
        quoted[16..20].copy_from_slice(&[10, 0, 0, 1]);
        quoted.extend_from_slice(&[0xc3, 0x50, 0x00, 0x50, 0, 0, 0, 0]);
        icmp.payload = quoted;
        let verdict = store.on_packet(&icmp).expect("verdict");
        assert_eq!(verdict.state(), PortState::Closed);
        assert_eq!(
            verdict.evidence().matched_on,
            "sctp.icmp_protocol_unreachable"
        );
    }

    fn ip_proto_packet(protocol: u8) -> ParsedPacket {
        ParsedPacket::from_fields(
            "10.0.0.1".parse().expect("ip"),
            "10.0.0.2".parse().expect("ip"),
            Protocol::IpProto(protocol),
            None,
            None,
            None,
            None,
            None,
        )
    }

    #[test]
    fn stateless_store_classifies_ip_protocol_responses() {
        let store = StatelessStore::new(16, 0);
        register(&store, Protocol::IpProto(47), 47, 0, ScanTechnique::IpProto);
        let (key, verdict) = store
            .on_packet_with_key(&ip_proto_packet(47))
            .expect("verdict");
        assert_eq!(verdict.state(), PortState::Open);
        assert_eq!(verdict.evidence().matched_on, "ip_proto.response");
        assert_eq!(key.proto, Protocol::IpProto(47));
        assert_eq!(key.dst_port, 47, "the pseudo-port is the protocol number");
        assert_eq!(store.in_flight(), 0);

        // A different protocol number must not match.
        let store = StatelessStore::new(16, 0);
        register(&store, Protocol::IpProto(47), 47, 0, ScanTechnique::IpProto);
        assert!(store.on_packet(&ip_proto_packet(50)).is_none());
        assert_eq!(store.in_flight(), 1);
    }

    #[test]
    fn stateless_store_classifies_ip_protocol_unreachable() {
        let store = StatelessStore::new(16, 0);
        register(&store, Protocol::IpProto(47), 47, 0, ScanTechnique::IpProto);
        let mut icmp = ParsedPacket {
            protocol: Some(Protocol::Icmp),
            icmp_type: Some(3),
            icmp_code: Some(2),
            ..ParsedPacket::default()
        };
        let mut quoted = vec![0u8; 20];
        quoted[0] = 0x45;
        quoted[2..4].copy_from_slice(&20u16.to_be_bytes());
        quoted[8] = 64;
        quoted[9] = 47;
        quoted[12..16].copy_from_slice(&[10, 0, 0, 2]);
        quoted[16..20].copy_from_slice(&[10, 0, 0, 1]);
        icmp.payload = quoted;
        let verdict = store.on_packet(&icmp).expect("verdict");
        assert_eq!(verdict.state(), PortState::Closed);
        assert_eq!(
            verdict.evidence().matched_on,
            "ip_proto.icmp_protocol_unreachable"
        );
    }

    #[test]
    fn stateless_store_times_out_ip_protocol_as_filtered() {
        let store = StatelessStore::new(16, 0);
        register(&store, Protocol::IpProto(47), 47, 0, ScanTechnique::IpProto);
        let verdicts = store.reap(Instant::now() + Duration::from_secs(2));
        assert_eq!(verdicts.len(), 1);
        assert_eq!(verdicts[0].1.state(), PortState::Filtered);
        assert_eq!(verdicts[0].0.key.proto, Protocol::IpProto(47));
    }

    #[test]
    fn direct_icmp_response_is_open_for_the_icmp_protocol_probe() {
        let store = StatelessStore::new(16, 0);
        register(&store, Protocol::IpProto(1), 1, 0, ScanTechnique::IpProto);
        // ICMP echo reply from the target: a direct protocol-1 response.
        let reply = ParsedPacket {
            src: Some("10.0.0.1".parse().expect("ip")),
            dst: Some("10.0.0.2".parse().expect("ip")),
            protocol: Some(Protocol::Icmp),
            icmp_type: Some(0),
            icmp_code: Some(0),
            ..ParsedPacket::default()
        };
        let verdict = store.on_packet(&reply).expect("verdict");
        assert_eq!(verdict.state(), PortState::Open);
        assert_eq!(verdict.evidence().matched_on, "ip_proto.response");
        assert_eq!(store.in_flight(), 0);
    }
}
