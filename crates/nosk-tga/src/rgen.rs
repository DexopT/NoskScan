//! RGen-style pattern mining over host hextets.

use std::net::Ipv6Addr;

use nosk_common::Result;
use rand::Rng;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha8Rng;

use crate::traits::{ProbeOutcome, TgaPlugin, TgaSeed};

/// N-gram-inspired generator that assembles host patterns from observed seeds.
pub struct RGen {
    rng: ChaCha8Rng,
    prefix: Option<[u8; 16]>,
    patterns: Vec<[u16; 4]>,
    weights: Vec<u32>,
    pool: Vec<u16>,
}

impl RGen {
    /// Create a generator with a deterministic seed.
    pub fn new(seed: u64) -> Self {
        Self {
            rng: ChaCha8Rng::seed_from_u64(seed),
            prefix: None,
            patterns: Vec::new(),
            weights: Vec::new(),
            pool: Vec::new(),
        }
    }

    fn pattern_of(address: Ipv6Addr) -> [u16; 4] {
        let octets = address.octets();
        [
            u16::from_be_bytes([octets[8], octets[9]]),
            u16::from_be_bytes([octets[10], octets[11]]),
            u16::from_be_bytes([octets[12], octets[13]]),
            u16::from_be_bytes([octets[14], octets[15]]),
        ]
    }

    fn address_from(&self, pattern: [u16; 4]) -> Option<Ipv6Addr> {
        let mut octets = self.prefix?;
        for (index, hextet) in pattern.iter().enumerate() {
            octets[8 + index * 2] = (hextet >> 8) as u8;
            octets[9 + index * 2] = *hextet as u8;
        }
        Some(Ipv6Addr::from(octets))
    }

    fn weighted_pattern(&mut self) -> [u16; 4] {
        let total: u32 = self.weights.iter().sum();
        if total == 0 || self.patterns.is_empty() {
            return [0; 4];
        }
        let mut pick = self.rng.gen_range(0..total);
        for (index, weight) in self.weights.iter().enumerate() {
            if pick < *weight {
                return self.patterns[index];
            }
            pick -= *weight;
        }
        self.patterns[0]
    }
}

impl TgaPlugin for RGen {
    fn name(&self) -> &'static str {
        "rgen"
    }

    fn init(&mut self, seeds: &TgaSeed) -> Result<()> {
        self.prefix = Some(seeds.prefix.network().octets());
        self.patterns.clear();
        self.weights.clear();
        self.pool.clear();
        for address in &seeds.seeds {
            let pattern = Self::pattern_of(*address);
            self.pool.extend_from_slice(&pattern);
            if let Some(position) = self.patterns.iter().position(|known| *known == pattern) {
                self.weights[position] += 1;
            } else {
                self.patterns.push(pattern);
                self.weights.push(1);
            }
        }
        Ok(())
    }

    fn next_batch(&mut self, budget: usize) -> Vec<Ipv6Addr> {
        let mut output = Vec::with_capacity(budget);
        for _ in 0..budget {
            let mut pattern = if self.patterns.is_empty() {
                [0u16; 4]
            } else {
                self.weighted_pattern()
            };
            if !self.pool.is_empty() && self.rng.gen::<f32>() < 0.5 {
                let slot = self.rng.gen_range(0..pattern.len());
                let value = self.pool[self.rng.gen_range(0..self.pool.len())];
                pattern[slot] = value;
            }
            if let Some(address) = self.address_from(pattern) {
                output.push(address);
            }
        }
        output
    }

    fn feedback(&mut self, outcomes: &[ProbeOutcome]) {
        for outcome in outcomes {
            let pattern = Self::pattern_of(outcome.addr);
            if let Some(position) = self.patterns.iter().position(|known| *known == pattern) {
                if outcome.responded {
                    self.weights[position] = self.weights[position].saturating_add(1);
                } else {
                    self.weights[position] = self.weights[position].saturating_sub(1).max(1);
                }
            } else if outcome.responded {
                self.patterns.push(pattern);
                self.weights.push(1);
                self.pool.extend_from_slice(&pattern);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipnet::Ipv6Net;

    #[test]
    fn generates_within_prefix() {
        let mut plugin = RGen::new(3);
        plugin
            .init(&TgaSeed {
                prefix: "2001:db8::/32".parse::<Ipv6Net>().expect("prefix"),
                seeds: vec!["2001:db8::1:2:3:4".parse().expect("addr")],
                region: None,
            })
            .expect("init");
        let prefix: Ipv6Net = "2001:db8::/32".parse().expect("prefix");
        let batch = plugin.next_batch(32);
        assert_eq!(batch.len(), 32);
        assert!(batch.iter().all(|address| prefix.contains(address)));
    }
}
