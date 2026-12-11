//! IPv6 target-generation plugin interface.

use std::net::Ipv6Addr;
use std::time::Duration;

use ipnet::Ipv6Net;
use nosk_common::Result;

/// Seed data for an IPv6 target-generation run.
#[derive(Clone, Debug)]
pub struct TgaSeed {
    /// Prefix being scanned.
    pub prefix: Ipv6Net,
    /// Known-live addresses used to learn the host pattern.
    pub seeds: Vec<Ipv6Addr>,
    /// Optional region label used by policy packs.
    pub region: Option<String>,
}

/// Feedback for one generated address.
#[derive(Clone, Debug)]
pub struct ProbeOutcome {
    /// Address that was probed.
    pub addr: Ipv6Addr,
    /// Whether the address responded.
    pub responded: bool,
    /// Round-trip time, when it responded.
    pub rtt: Option<Duration>,
}

/// A pluggable IPv6 target generator.
pub trait TgaPlugin: Send + Sync {
    /// Stable plugin name.
    fn name(&self) -> &'static str;

    /// Initialise from seeds.
    fn init(&mut self, seeds: &TgaSeed) -> Result<()>;

    /// Generate the next batch of candidate addresses.
    fn next_batch(&mut self, budget: usize) -> Vec<Ipv6Addr>;

    /// Update the generator's model from scan outcomes.
    fn feedback(&mut self, outcomes: &[ProbeOutcome]);
}
