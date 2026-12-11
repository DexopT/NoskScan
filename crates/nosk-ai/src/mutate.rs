//! Deterministic payload and header mutation.

use nosk_transport::OutboundPacket;
use rand::Rng;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha8Rng;

/// Mutates probe packets at one of four increasing levels.
pub struct PayloadMutator {
    level: u8,
    rng: ChaCha8Rng,
}

impl PayloadMutator {
    /// Create a mutator with a deterministic seed.
    pub fn new(level: u8, seed: u64) -> Self {
        Self {
            level: level.min(3),
            rng: ChaCha8Rng::seed_from_u64(seed),
        }
    }

    /// Return the configured mutation level.
    pub const fn level(&self) -> u8 {
        self.level
    }

    /// Apply mutations to a packet in place.
    ///
    /// Every mutation preserves the destination and source-port tuple. Level 0
    /// is a passthrough; level 1 adds TTL fuzz; level 2 adds payload mutation;
    /// level 3 also varies urgent-pointer-adjacent flag combinations.
    pub fn mutate(&mut self, packet: &mut OutboundPacket) {
        if self.level == 0 {
            return;
        }
        if self.level >= 1 {
            let base = packet.ttl_override.unwrap_or(64);
            let delta = self.rng.gen_range(-2i16..=2);
            packet.ttl_override = Some((i16::from(base) + delta).clamp(1, 255) as u8);
        }
        if self.level >= 2 && !packet.payload.is_empty() {
            let slot = self.rng.gen_range(0..packet.payload.len());
            let xor = self.rng.gen::<u8>() | 1;
            packet.payload[slot] ^= xor;
        }
        if self.level >= 3 {
            packet.tcp_flags.urg = true;
            if self.rng.gen::<f32>() < 0.25 {
                packet.tcp_flags.psh = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nosk_common::{Protocol, ScanTechnique};
    use std::net::SocketAddr;

    fn packet() -> OutboundPacket {
        let mut packet = OutboundPacket::new(
            SocketAddr::from(([127, 0, 0, 1], 80)),
            Protocol::Tcp,
            ScanTechnique::Syn,
        );
        packet.payload = vec![1, 2, 3, 4];
        packet
    }

    #[test]
    fn level_zero_is_passthrough() {
        let mut mutator = PayloadMutator::new(0, 1);
        let mut original = packet();
        let before = original.clone();
        mutator.mutate(&mut original);
        assert_eq!(original.payload, before.payload);
        assert_eq!(original.ttl_override, before.ttl_override);
    }

    #[test]
    fn mutation_is_deterministic() {
        let mut first = PayloadMutator::new(3, 42);
        let mut second = PayloadMutator::new(3, 42);
        let mut left = packet();
        let mut right = packet();
        first.mutate(&mut left);
        second.mutate(&mut right);
        assert_eq!(left.payload, right.payload);
        assert_eq!(left.ttl_override, right.ttl_override);
    }

    #[test]
    fn destination_is_preserved() {
        let mut mutator = PayloadMutator::new(3, 9);
        let mut packet = packet();
        let destination = packet.dst;
        mutator.mutate(&mut packet);
        assert_eq!(packet.dst, destination);
    }
}
