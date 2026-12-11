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
use crate::packet::ParsedPacket;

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

    /// Remove and return the entry matching an incoming packet.
    fn take_match(entries: &mut VecDeque<Entry>, packet: &ParsedPacket) -> Option<Entry> {
        let position = if packet.protocol == Some(Protocol::Icmp) {
            let (inner_src, inner_src_port, inner_dst_port) = packet.embedded_tuple()?;
            entries.iter().position(|entry| {
                entry.key.dst_ip == inner_src
                    && entry.key.src_port == inner_src_port
                    && entry.key.dst_port == inner_dst_port
            })
        } else {
            let src = packet.src?;
            let src_port = packet.src_port?;
            let dst_port = packet.dst_port?;
            let proto = packet.protocol?;
            entries.iter().position(|entry| {
                entry.key.dst_ip == src
                    && entry.key.dst_port == src_port
                    && entry.key.src_port == dst_port
                    && entry.key.proto == proto
            })
        }?;
        entries.remove(position)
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
        let mut guard = self.guard();
        let entry = Self::take_match(&mut guard, pkt)?;
        let rtt = Instant::now().saturating_duration_since(entry.sent_at);
        if pkt.protocol == Some(Protocol::Icmp) {
            let code = pkt.icmp_code.unwrap_or(0);
            return if entry.key.proto == Protocol::Udp && code == 3 {
                Some(Verdict::Closed {
                    evidence: Self::evidence(pkt, "icmp.port_unreachable", rtt),
                })
            } else {
                Some(Verdict::Filtered {
                    evidence: Self::evidence(pkt, "icmp.filtered", rtt),
                })
            };
        }
        if pkt.is_syn_ack() {
            return Some(Verdict::Open {
                evidence: Self::evidence(pkt, "syn_ack.stateless", rtt),
            });
        }
        if pkt.is_rst() {
            return Some(Verdict::Closed {
                evidence: Self::evidence(pkt, "rst.stateless", rtt),
            });
        }
        if entry.key.proto == Protocol::Udp {
            return Some(Verdict::Open {
                evidence: Self::evidence(pkt, "udp_application_response", rtt),
            });
        }
        None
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
            let evidence = ResponseEvidence {
                raw: Vec::new(),
                parsed: ParsedPacket::default(),
                matched_on: "retry_budget_exhausted".into(),
                rtt: now.saturating_duration_since(entry.sent_at),
            };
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
}
