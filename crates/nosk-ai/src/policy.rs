//! Probe policy: heuristic baseline and action space.

use std::time::Duration;

/// Coarse target classification used by the policy layer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TargetType {
    /// A server-class host.
    Server,
    /// A client-class host.
    Client,
    /// A firewall or middlebox.
    Firewall,
    /// Classification unavailable.
    Unknown,
}

/// The 12-feature state vector handed to a policy.
#[derive(Clone, Copy, Debug)]
pub struct ScanState {
    /// Fraction of open ports observed.
    pub open_ratio: f32,
    /// Fraction of closed ports observed.
    pub closed_ratio: f32,
    /// Fraction of filtered ports observed.
    pub filtered_ratio: f32,
    /// Fraction of probes answered with RST.
    pub rst_rate: f32,
    /// Mean RTT.
    pub mean_rtt: Duration,
    /// RTT variance.
    pub rtt_variance: Duration,
    /// Current attempt number.
    pub attempt: u8,
    /// Timing template level.
    pub timing_level: u8,
    /// Transport-mode index.
    pub transport_mode: u8,
    /// Observed packet loss rate.
    pub loss_rate: f32,
    /// Target classification.
    pub target_type: TargetType,
    /// Local hour of day in `0..24`.
    pub hour_of_day: u8,
}

impl Default for ScanState {
    fn default() -> Self {
        Self {
            open_ratio: 0.0,
            closed_ratio: 0.0,
            filtered_ratio: 0.0,
            rst_rate: 0.0,
            mean_rtt: Duration::ZERO,
            rtt_variance: Duration::ZERO,
            attempt: 0,
            timing_level: 3,
            transport_mode: 0,
            loss_rate: 0.0,
            target_type: TargetType::Unknown,
            hour_of_day: 0,
        }
    }
}

impl ScanState {
    /// Extract the 12-float feature vector in the documented order.
    pub fn feature_vector(&self) -> [f32; 12] {
        [
            self.open_ratio,
            self.closed_ratio,
            self.filtered_ratio,
            self.rst_rate,
            self.mean_rtt.as_secs_f32(),
            self.rtt_variance.as_secs_f32(),
            f32::from(self.attempt),
            f32::from(self.timing_level),
            f32::from(self.transport_mode),
            self.loss_rate,
            match self.target_type {
                TargetType::Server => 1.0,
                TargetType::Client => -1.0,
                TargetType::Firewall => 2.0,
                TargetType::Unknown => 0.0,
            },
            f32::from(self.hour_of_day),
        ]
    }
}

/// An action the policy can request before the next probe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeAction {
    /// Keep the current technique.
    NoOp,
    /// Switch to TCP SYN.
    SwitchToSyn,
    /// Switch to TCP FIN.
    SwitchToFin,
    /// Switch to UDP.
    SwitchToUdp,
    /// Switch to TCP NULL.
    SwitchToNull,
    /// Reduce the rate.
    SlowDown,
    /// Increase the rate.
    SpeedUp,
    /// Randomise the source port.
    RandomizeSourcePort,
}

/// A policy that chooses an action from the current scan state.
pub trait ProbePolicy: Send + Sync {
    /// Decide the next action.
    fn decide(&self, state: &ScanState) -> ProbeAction;
}

/// The default hardcoded policy.
#[derive(Clone, Copy, Debug, Default)]
pub struct HeuristicPolicy;

impl ProbePolicy for HeuristicPolicy {
    fn decide(&self, state: &ScanState) -> ProbeAction {
        if state.filtered_ratio > 0.5 && state.attempt > 1 {
            return ProbeAction::SwitchToFin;
        }
        if state.rst_rate > 0.3 {
            return ProbeAction::SlowDown;
        }
        if state.loss_rate > 0.05 && state.timing_level < 5 {
            return ProbeAction::SlowDown;
        }
        if state.filtered_ratio < 0.05 && state.loss_rate < 0.01 && state.timing_level < 4 {
            return ProbeAction::SpeedUp;
        }
        if state.open_ratio == 0.0 && state.closed_ratio == 0.0 && state.attempt == 0 {
            return ProbeAction::SwitchToUdp;
        }
        ProbeAction::NoOp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feature_vector_has_documented_length() {
        let vector = ScanState::default().feature_vector();
        assert_eq!(vector.len(), 12);
        assert_eq!(vector[7], 3.0);
    }

    #[test]
    fn heavy_filtering_switches_technique() {
        let state = ScanState {
            filtered_ratio: 0.8,
            attempt: 2,
            ..ScanState::default()
        };
        assert_eq!(HeuristicPolicy.decide(&state), ProbeAction::SwitchToFin);
    }

    #[test]
    fn high_rst_rate_slows_down() {
        let state = ScanState {
            rst_rate: 0.5,
            ..ScanState::default()
        };
        assert_eq!(HeuristicPolicy.decide(&state), ProbeAction::SlowDown);
    }
}
