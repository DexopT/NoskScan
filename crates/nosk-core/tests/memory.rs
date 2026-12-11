//! Memory-bound acceptance test for a stateless /8 sweep.
//!
//! The sweep is simulated without network I/O: a ZMap-style permutation walks
//! 16,777,216 `/8` addresses while the stateless store keeps only the bounded
//! in-flight window. Peak RSS growth must stay well under the specification's
//! 512 MiB cap, proving the path is O(in-flight), not O(targets).

use std::time::{Duration, Instant};

use nosk_common::{Protocol, ScanTechnique};
use nosk_core::correlation::{CorrelationStore, ProbeKey};
use nosk_core::{Permutation, StatelessStore};

#[cfg(unix)]
fn peak_rss_bytes() -> u64 {
    // SAFETY: getrusage writes into a zeroed rusage; RUSAGE_SELF is valid.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: `usage` is a valid writable rusage for RUSAGE_SELF.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } != 0 {
        return 0;
    }
    // macOS reports bytes, Linux reports KiB.
    #[cfg(target_os = "linux")]
    {
        usage.ru_maxrss as u64 * 1024
    }
    #[cfg(not(target_os = "linux"))]
    {
        usage.ru_maxrss as u64
    }
}

#[cfg(not(unix))]
fn peak_rss_bytes() -> u64 {
    0
}

#[test]
fn permutation_sweep_holds_bounded_memory() {
    const ADDRESSES: u64 = 1 << 24; // one /8
    const IN_FLIGHT: usize = 4096;
    let baseline = peak_rss_bytes();
    let permutation = Permutation::new(ADDRESSES, 0x5EED);
    let store = StatelessStore::new(IN_FLIGHT, 0);
    let mut reaped = 0usize;
    let started = Instant::now();

    for index in 0..ADDRESSES {
        // Advance the permutation, as the sweep does; nothing retains targets.
        let _ = permutation.permute(index);
        if index % 64 == 0 {
            let key = ProbeKey {
                dst_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    10,
                    ((index >> 16) & 0xff) as u8,
                    ((index >> 8) & 0xff) as u8,
                    (index & 0xff) as u8,
                )),
                dst_port: 80,
                src_port: 40000,
                proto: Protocol::Tcp,
                technique: ScanTechnique::Syn,
            };
            store.register(key, Instant::now() + Duration::from_millis(100));
        }
        if index % 4096 == 0 {
            reaped += store.reap(Instant::now() + Duration::from_secs(60)).len();
        }
        assert!(
            store.in_flight() <= IN_FLIGHT,
            "stateless store exceeded its bounded window"
        );
    }
    let peak = peak_rss_bytes();
    let growth = peak.saturating_sub(baseline);
    eprintln!(
        "swept {ADDRESSES} addresses in {:?}; reaped {reaped}; peak RSS growth {} MiB",
        started.elapsed(),
        growth / (1024 * 1024)
    );
    assert!(
        growth < 512 * 1024 * 1024,
        "stateless sweep exceeded the 512 MiB memory cap: {growth} bytes"
    );
}
