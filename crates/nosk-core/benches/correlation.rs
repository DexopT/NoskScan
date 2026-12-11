//! Lightweight throughput benchmarks for the correlation and promotion core.
//!
//! These use `harness = false` and the standard library timer so the workspace
//! does not need an extra benchmarking dependency. Run with
//! `cargo bench -p nosk-core`.

use std::hint::black_box;
use std::time::{Duration, Instant};

use nosk_common::{Protocol, ScanTechnique};
use nosk_core::correlation::{CorrelationStore, ProbeKey, ResponseEvidence, Verdict};
use nosk_core::{ParsedPacket, Permutation, PromotionPolicy, PromotionRule, StatefulStore};

fn report(name: &str, operations: u64, elapsed: Duration) {
    let per_second = operations as f64 / elapsed.as_secs_f64();
    println!(
        "{name}: {operations} ops in {:.3}s ({:.0} ops/s, {:.1} ns/op)",
        elapsed.as_secs_f64(),
        per_second,
        1e9 / per_second
    );
}

fn permutation_throughput() {
    const OPERATIONS: u64 = 10_000_000;
    let permutation = Permutation::new(OPERATIONS, 0x5EED);
    let started = Instant::now();
    for index in 0..OPERATIONS {
        black_box(permutation.permute(index));
    }
    report("permutation_throughput", OPERATIONS, started.elapsed());
}

fn stateful_store_cycles() {
    const OPERATIONS: u64 = 100_000;
    let store = StatefulStore::new(Duration::from_millis(10), Duration::from_secs(1), 1);
    let started = Instant::now();
    for index in 0..OPERATIONS {
        let key = ProbeKey {
            dst_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                10,
                ((index >> 16) & 0xff) as u8,
                ((index >> 8) & 0xff) as u8,
                (index & 0xff) as u8,
            )),
            dst_port: 80,
            src_port: (index & 0xffff) as u16,
            proto: Protocol::Tcp,
            technique: ScanTechnique::Syn,
        };
        store.register(key, Instant::now() + Duration::from_millis(1));
        black_box(store.in_flight());
        let now = Instant::now() + Duration::from_millis(2);
        black_box(store.reap(now));
    }
    report("stateful_store_cycles", OPERATIONS, started.elapsed());
}

fn promotion_policy_throughput() {
    const OPERATIONS: u64 = 1_000_000;
    let policy = PromotionPolicy::new(PromotionRule::OnOpenOnly);
    let evidence = ResponseEvidence::new(&ParsedPacket::default(), "bench", Duration::ZERO);
    let open = Verdict::Open {
        evidence: evidence.clone(),
    };
    let closed = Verdict::Closed { evidence };
    let started = Instant::now();
    for index in 0..OPERATIONS {
        let verdict = if index % 2 == 0 { &open } else { &closed };
        black_box(policy.should_promote(verdict));
    }
    report("promotion_policy_throughput", OPERATIONS, started.elapsed());
}

fn main() {
    permutation_throughput();
    stateful_store_cycles();
    promotion_policy_throughput();
}
