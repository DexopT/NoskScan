//! Lock-free counters for scan telemetry.

use std::sync::atomic::{AtomicU64, Ordering};

/// Atomic counters shared by workers, the scheduler, and the reporter.
#[derive(Debug, Default)]
pub struct Metrics {
    packets_sent: AtomicU64,
    packets_received: AtomicU64,
    packets_dropped: AtomicU64,
    retransmits: AtomicU64,
    probes_completed: AtomicU64,
}

/// A point-in-time copy of [`Metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MetricsSnapshot {
    /// Packets written to a transport.
    pub packets_sent: u64,
    /// Packets read from a transport.
    pub packets_received: u64,
    /// Packets or results dropped because a queue was full.
    pub packets_dropped: u64,
    /// Retransmitted probes.
    pub retransmits: u64,
    /// Probes that reached a terminal verdict.
    pub probes_completed: u64,
}

impl Metrics {
    /// Create an empty metrics set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one or more transmitted packets.
    pub fn add_sent(&self, count: u64) {
        self.packets_sent.fetch_add(count, Ordering::Relaxed);
    }

    /// Record one or more received packets.
    pub fn add_received(&self, count: u64) {
        self.packets_received.fetch_add(count, Ordering::Relaxed);
    }

    /// Record one or more dropped packets.
    pub fn add_dropped(&self, count: u64) {
        self.packets_dropped.fetch_add(count, Ordering::Relaxed);
    }

    /// Record one or more retransmissions.
    pub fn add_retransmit(&self, count: u64) {
        self.retransmits.fetch_add(count, Ordering::Relaxed);
    }

    /// Record one or more completed probes.
    pub fn add_completed(&self, count: u64) {
        self.probes_completed.fetch_add(count, Ordering::Relaxed);
    }

    /// Take a consistent-enough snapshot for reporting.
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            packets_sent: self.packets_sent.load(Ordering::Relaxed),
            packets_received: self.packets_received.load(Ordering::Relaxed),
            packets_dropped: self.packets_dropped.load(Ordering::Relaxed),
            retransmits: self.retransmits.load(Ordering::Relaxed),
            probes_completed: self.probes_completed.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_accumulate() {
        let metrics = Metrics::new();
        metrics.add_sent(3);
        metrics.add_sent(4);
        metrics.add_retransmit(1);
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.packets_sent, 7);
        assert_eq!(snapshot.retransmits, 1);
        assert_eq!(snapshot.probes_completed, 0);
    }
}
