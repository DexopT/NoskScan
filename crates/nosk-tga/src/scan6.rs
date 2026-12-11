//! 6Scan-style nibble-distribution sampling.

use std::net::Ipv6Addr;

use nosk_common::Result;
use rand::Rng;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha8Rng;

use crate::traits::{ProbeOutcome, TgaPlugin, TgaSeed};

/// Nibble-distribution target generator.
pub struct Scan6 {
    rng: ChaCha8Rng,
    prefix: Option<[u8; 16]>,
    counts: [[u32; 16]; 16],
}

impl Scan6 {
    /// Create a generator with a deterministic seed.
    pub fn new(seed: u64) -> Self {
        Self {
            rng: ChaCha8Rng::seed_from_u64(seed),
            prefix: None,
            counts: [[1u32; 16]; 16],
        }
    }

    fn sample_nibble(&mut self, position: usize) -> u8 {
        let total: u32 = self.counts[position].iter().sum();
        let mut pick = self.rng.gen_range(0..total.max(1));
        for (value, count) in self.counts[position].iter().enumerate() {
            if pick < *count {
                return value as u8;
            }
            pick -= *count;
        }
        0
    }

    fn observe(&mut self, address: Ipv6Addr) {
        let octets = address.octets();
        for index in 0..16 {
            let byte = octets[8 + index / 2];
            let nibble = if index % 2 == 0 {
                byte >> 4
            } else {
                byte & 0x0f
            };
            self.counts[index][nibble as usize] =
                self.counts[index][nibble as usize].saturating_add(1);
        }
    }
}

impl TgaPlugin for Scan6 {
    fn name(&self) -> &'static str {
        "scan6"
    }

    fn init(&mut self, seeds: &TgaSeed) -> Result<()> {
        self.prefix = Some(seeds.prefix.network().octets());
        self.counts = [[1u32; 16]; 16];
        for address in &seeds.seeds {
            self.observe(*address);
        }
        Ok(())
    }

    fn next_batch(&mut self, budget: usize) -> Vec<Ipv6Addr> {
        let Some(mut prefix) = self.prefix else {
            return Vec::new();
        };
        let mut output = Vec::with_capacity(budget);
        for _ in 0..budget {
            for index in 0..16 {
                let nibble = self.sample_nibble(index);
                let byte = &mut prefix[8 + index / 2];
                if index % 2 == 0 {
                    *byte = (*byte & 0x0f) | (nibble << 4);
                } else {
                    *byte = (*byte & 0xf0) | nibble;
                }
            }
            output.push(Ipv6Addr::from(prefix));
        }
        output
    }

    fn feedback(&mut self, outcomes: &[ProbeOutcome]) {
        for outcome in outcomes {
            if outcome.responded {
                self.observe(outcome.addr);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipnet::Ipv6Net;

    fn seed() -> TgaSeed {
        TgaSeed {
            prefix: "2001:db8::/32".parse::<Ipv6Net>().expect("prefix"),
            seeds: vec![
                "2001:db8:1:2:3:4:5:6".parse().expect("addr"),
                "2001:db8:1:2:9:8:7:6".parse().expect("addr"),
            ],
            region: None,
        }
    }

    #[test]
    fn generates_addresses_inside_prefix() {
        let mut plugin = Scan6::new(1);
        plugin.init(&seed()).expect("init");
        let batch = plugin.next_batch(64);
        assert_eq!(batch.len(), 64);
        let prefix: Ipv6Net = "2001:db8::/32".parse().expect("prefix");
        assert!(batch.iter().all(|address| prefix.contains(address)));
    }

    #[test]
    fn feedback_is_accepted() {
        let mut plugin = Scan6::new(2);
        plugin.init(&seed()).expect("init");
        let address = "2001:db8::1".parse().expect("addr");
        plugin.feedback(&[ProbeOutcome {
            addr: address,
            responded: true,
            rtt: None,
        }]);
        assert!(!plugin.next_batch(1).is_empty());
    }
}
