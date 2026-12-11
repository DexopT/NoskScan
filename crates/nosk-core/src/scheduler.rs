//! Rate control and delay sampling.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nosk_common::DelayDistribution;
use rand::Rng;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha8Rng;

/// A token bucket that refills at a configurable packet rate.
pub struct TokenBucket {
    rate: AtomicU64,
    capacity: f64,
    state: Mutex<BucketState>,
}

struct BucketState {
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    /// Create a bucket at `rate` packets per second; zero means unlimited.
    pub fn new(rate: u64) -> Self {
        Self::with_seed(rate, 0)
    }

    /// Create a deterministic bucket for tests.
    pub fn with_seed(rate: u64, _seed: u64) -> Self {
        let capacity = ((rate / 10).max(1)) as f64;
        Self {
            rate: AtomicU64::new(rate),
            capacity,
            state: Mutex::new(BucketState {
                tokens: capacity,
                last: Instant::now(),
            }),
        }
    }

    /// Return the configured rate.
    pub fn rate(&self) -> u64 {
        self.rate.load(Ordering::Relaxed)
    }

    /// Change the refill rate, keeping the bucket's accumulated tokens.
    pub fn set_rate(&self, rate: u64) {
        self.rate.store(rate, Ordering::Relaxed);
    }

    /// Wait until `count` tokens are available.
    pub async fn acquire(&self, count: u64) -> Duration {
        let mut waited = Duration::ZERO;
        loop {
            let rate = self.rate.load(Ordering::Relaxed);
            if rate == 0 {
                return waited;
            }
            let wait = {
                let mut state = match self.state.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                let now = Instant::now();
                let elapsed = now.saturating_duration_since(state.last).as_secs_f64();
                state.tokens = (state.tokens + elapsed * rate as f64).min(self.capacity);
                state.last = now;
                if state.tokens >= count as f64 {
                    state.tokens -= count as f64;
                    return waited;
                }
                Duration::from_secs_f64((count as f64 - state.tokens) / rate as f64)
            };
            waited += wait;
            tokio::time::sleep(wait).await;
        }
    }
}

/// Additive-increase, multiplicative-decrease rate controller.
pub struct AimdController {
    rate: AtomicU64,
    min_pps: u64,
    max_pps: u64,
    ai_step: u64,
    md_factor: f64,
    sent_in_window: AtomicU64,
    retrans_in_window: AtomicU64,
    adaptive: bool,
}

impl AimdController {
    /// Create a controller with the given bounds and initial rate.
    pub fn new(min_pps: u64, max_pps: u64, initial_pps: u64, adaptive: bool) -> Self {
        Self {
            rate: AtomicU64::new(initial_pps.max(min_pps)),
            min_pps,
            max_pps,
            ai_step: (initial_pps / 100).max(1),
            md_factor: 0.7,
            sent_in_window: AtomicU64::new(0),
            retrans_in_window: AtomicU64::new(0),
            adaptive,
        }
    }

    /// Return the current rate in packets per second.
    pub fn rate(&self) -> u64 {
        self.rate.load(Ordering::Relaxed)
    }

    /// Record a sent probe.
    pub fn record_sent(&self, count: u64) {
        self.sent_in_window.fetch_add(count, Ordering::Relaxed);
    }

    /// Record a retransmitted probe.
    pub fn record_retransmit(&self, count: u64) {
        self.retrans_in_window.fetch_add(count, Ordering::Relaxed);
    }

    /// Compute the loss rate observed in the current window.
    pub fn loss_rate(&self) -> f32 {
        let sent = self.sent_in_window.load(Ordering::Relaxed);
        let retrans = self.retrans_in_window.load(Ordering::Relaxed);
        if sent == 0 {
            0.0
        } else {
            retrans as f32 / sent as f32
        }
    }

    /// Apply the AIMD decision for the current window and reset the counters.
    pub fn update_window(&self) -> u64 {
        let sent = self.sent_in_window.swap(0, Ordering::Relaxed);
        let retrans = self.retrans_in_window.swap(0, Ordering::Relaxed);
        let loss = if sent == 0 {
            0.0
        } else {
            retrans as f64 / sent as f64
        };
        let current = self.rate.load(Ordering::Relaxed);
        let next = if !self.adaptive {
            current
        } else if loss > 0.05 {
            ((current as f64 * self.md_factor) as u64).max(self.min_pps)
        } else {
            let ceiling = if self.max_pps == 0 {
                u64::MAX
            } else {
                self.max_pps
            };
            (current + self.ai_step).min(ceiling)
        };
        self.rate.store(next, Ordering::Relaxed);
        next
    }

    /// Return the maximum configured rate; zero means unbounded.
    pub fn max_rate(&self) -> u64 {
        self.max_pps
    }
}

/// Samples inter-probe delays from the configured distribution.
pub struct DelaySampler {
    rng: Mutex<ChaCha8Rng>,
}

impl DelaySampler {
    /// Create a sampler with a deterministic seed.
    pub fn new(seed: u64) -> Self {
        Self {
            rng: Mutex::new(ChaCha8Rng::seed_from_u64(seed)),
        }
    }

    /// Sample one delay from the distribution.
    pub fn sample(&self, distribution: &DelayDistribution) -> Duration {
        let mut rng = match self.rng.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        match distribution {
            DelayDistribution::Fixed { delay } => *delay,
            DelayDistribution::Uniform { min, max } => {
                let low = min.as_secs_f64();
                let high = max.as_secs_f64().max(low);
                if high <= low {
                    *min
                } else {
                    Duration::from_secs_f64(rng.gen_range(low..=high))
                }
            }
            DelayDistribution::Exponential { mean } | DelayDistribution::Poisson { mean } => {
                let lambda = 1.0 / mean.as_secs_f64().max(1e-9);
                let uniform: f64 = rng.gen_range(f64::MIN_POSITIVE..1.0);
                Duration::from_secs_f64(-uniform.ln() / lambda)
            }
        }
    }

    /// Sample a delay and add optional jitter on top.
    pub fn sample_with_jitter(
        &self,
        distribution: &DelayDistribution,
        jitter: Option<Duration>,
    ) -> Duration {
        let base = self.sample(distribution);
        match jitter {
            Some(jitter) if !jitter.is_zero() => {
                let mut rng = match self.rng.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                let extra = Duration::from_secs_f64(rng.gen_range(0.0..=jitter.as_secs_f64()));
                base + extra
            }
            _ => base,
        }
    }
}

/// Decide how many decoy packets to send after a real probe.
pub fn decoy_count(ratio: f32, rng: &mut ChaCha8Rng) -> usize {
    if ratio <= 0.0 {
        return 0;
    }
    if rng.gen::<f32>() < ratio {
        (ratio.ceil() as usize).max(1)
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aimd_increases_additively_and_decreases_multiplicatively() {
        let controller = AimdController::new(100, 10_000, 1000, true);
        controller.record_sent(100);
        assert_eq!(controller.update_window(), 1010);
        controller.record_sent(100);
        controller.record_retransmit(50);
        assert_eq!(controller.update_window(), 707);
    }

    #[test]
    fn aimd_respects_bounds() {
        let controller = AimdController::new(100, 1000, 1000, true);
        for _ in 0..10 {
            controller.record_sent(100);
            controller.record_retransmit(100);
            assert!(controller.update_window() >= 100);
        }
    }

    #[test]
    fn poisson_sampling_is_positive() {
        let sampler = DelaySampler::new(7);
        for _ in 0..100 {
            let delay = sampler.sample(&DelayDistribution::Poisson {
                mean: Duration::from_millis(10),
            });
            assert!(delay > Duration::ZERO);
        }
    }

    #[test]
    fn fixed_delay_is_exact() {
        let sampler = DelaySampler::new(1);
        let delay = Duration::from_millis(25);
        assert_eq!(sampler.sample(&DelayDistribution::Fixed { delay }), delay);
    }

    #[tokio::test]
    async fn unlimited_bucket_does_not_wait() {
        let bucket = TokenBucket::new(0);
        assert_eq!(bucket.acquire(1).await, Duration::ZERO);
    }
}
