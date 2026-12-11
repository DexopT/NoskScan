//! Traffic-shaping mimicry.

use std::time::Duration;

use rand::Rng;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha8Rng;

/// Produces inter-probe delays that resemble a traffic profile.
pub trait TrafficMimic: Send {
    /// Stable profile name.
    fn name(&self) -> &'static str;

    /// Return the delay before the next probe.
    fn next_delay(&mut self) -> Duration;
}

/// No shaping.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoMimicry;

impl TrafficMimic for NoMimicry {
    fn name(&self) -> &'static str {
        "none"
    }

    fn next_delay(&mut self) -> Duration {
        Duration::ZERO
    }
}

/// Short bursts separated by browser-like pauses.
pub struct ChromeLike {
    rng: ChaCha8Rng,
    burst: u8,
}

impl ChromeLike {
    /// Create a profile with a deterministic seed.
    pub fn new(seed: u64) -> Self {
        Self {
            rng: ChaCha8Rng::seed_from_u64(seed),
            burst: 0,
        }
    }
}

impl TrafficMimic for ChromeLike {
    fn name(&self) -> &'static str {
        "chrome"
    }

    fn next_delay(&mut self) -> Duration {
        if self.burst >= 6 {
            self.burst = 0;
            Duration::from_millis(self.rng.gen_range(150..=400))
        } else {
            self.burst += 1;
            Duration::from_millis(self.rng.gen_range(20..=120))
        }
    }
}

/// Sequential curl-like pacing.
pub struct CurlLike;

impl TrafficMimic for CurlLike {
    fn name(&self) -> &'static str {
        "curl"
    }

    fn next_delay(&mut self) -> Duration {
        Duration::from_millis(10)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_mimicry_has_no_delay() {
        assert_eq!(NoMimicry.next_delay(), Duration::ZERO);
    }

    #[test]
    fn chrome_bursts_are_bounded() {
        let mut profile = ChromeLike::new(1);
        for _ in 0..100 {
            let delay = profile.next_delay();
            assert!(delay >= Duration::from_millis(20));
            assert!(delay <= Duration::from_millis(400));
        }
    }
}
