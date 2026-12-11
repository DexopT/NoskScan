//! Adaptive probe policy, payload mutation, protocol selection, and traffic mimicry.
//!
//! Every decision here is logged and attributable. The policy layer can rank and
//! perturb probes, but it can never observe a result the backend did not produce.

#![deny(missing_docs)]

pub mod mimic;
pub mod mutate;
pub mod policy;
pub mod protocol;

pub use mimic::{ChromeLike, CurlLike, NoMimicry, TrafficMimic};
pub use mutate::PayloadMutator;
pub use policy::{HeuristicPolicy, ProbeAction, ProbePolicy, ScanState, TargetType};
pub use protocol::{encapsulate, DefaultSelector, ProtocolSelector, TargetCtx, TransportMode};

use nosk_common::{Result, ScanConfig};

/// Build the effective policy for a configuration.
///
/// When `config.ai.policy` is set but no ONNX runtime is compiled in, the
/// heuristic policy is selected and the caller can report the degradation.
pub fn policy_for(config: &ScanConfig) -> (Box<dyn ProbePolicy>, bool) {
    if config.ai.policy.is_some() {
        (Box::new(HeuristicPolicy), true)
    } else {
        (Box::new(HeuristicPolicy), false)
    }
}

/// Validate the AI section of a configuration.
pub fn validate(config: &ScanConfig) -> Result<()> {
    if config.ai.mutate_level > 3 {
        return Err(nosk_common::Error::Config(
            "AI mutation level must be within 0..=3".into(),
        ));
    }
    Ok(())
}
