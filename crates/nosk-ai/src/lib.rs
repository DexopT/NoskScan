//! Adaptive probe policy, payload mutation, protocol selection, and traffic mimicry.
//!
//! Every decision here is logged and attributable. The policy layer can rank and
//! perturb probes, but it can never observe a result the backend did not produce.
//!
//! # ONNX policies
//!
//! The optional `onnx` crate feature links ONNX Runtime and enables
//! [`OnnxPolicy`], which loads a model such as
//! `packs/rl-policies/policy.onnx` and maps the 12-feature [`ScanState`] to a
//! deterministic [`Action`]. Without the feature the heuristic baseline
//! ([`HeuristicPolicy`]) remains the only compiled-in implementation; loading an
//! ONNX model then fails with a clear [`nosk_common::Error::Config`] message.

#![deny(missing_docs)]

pub mod mimic;
pub mod mutate;
pub mod policy;
pub mod protocol;

pub use mimic::{ChromeLike, CurlLike, NoMimicry, TrafficMimic};
pub use mutate::PayloadMutator;
pub use policy::{
    action_from_index, heuristic_decide, onnx_available, Action, HeuristicPolicy, OnnxPolicy,
    ProbePolicy, ScanState, TargetType, FEATURE_COUNT, FEATURE_NAMES, ONNX_ACTIONS,
};
pub use protocol::{encapsulate, DefaultSelector, ProtocolSelector, TargetCtx, TransportMode};

use nosk_common::{Result, ScanConfig};

/// Build the effective policy for a configuration.
///
/// When `config.ai.policy` names a model, an [`OnnxPolicy`] is loaded and boxed;
/// otherwise the heuristic baseline is returned. Loading fails with a clear
/// error when the model is invalid or when this build lacks the `onnx` feature,
/// so callers can either surface the error or fall back to
/// [`HeuristicPolicy`] explicitly.
///
/// # Errors
///
/// Propagates [`OnnxPolicy::load`] errors, which are
/// [`nosk_common::Error::Config`] values.
pub fn policy_for(config: &ScanConfig) -> Result<Box<dyn ProbePolicy>> {
    match &config.ai.policy {
        Some(path) => Ok(Box::new(OnnxPolicy::load(path)?)),
        None => Ok(Box::new(HeuristicPolicy)),
    }
}

/// Validate the AI section of a configuration.
///
/// # Errors
///
/// Returns [`nosk_common::Error::Config`] when the mutation level is outside
/// `0..=3`.
pub fn validate(config: &ScanConfig) -> Result<()> {
    if config.ai.mutate_level > 3 {
        return Err(nosk_common::Error::Config(
            "AI mutation level must be within 0..=3".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use nosk_common::{Error, ScanConfig};

    use super::*;

    #[test]
    fn policy_for_without_model_uses_heuristic() {
        let config = ScanConfig::default();
        let policy = policy_for(&config).expect("the heuristic policy needs no model");
        assert_eq!(policy.decide(&ScanState::default()), Action::Retry);
    }

    #[cfg(feature = "onnx")]
    #[test]
    fn policy_for_with_model_loads_onnx() {
        let mut config = ScanConfig::default();
        config.ai.policy = Some(
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packs/rl-policies/policy.onnx"),
        );
        let policy = policy_for(&config).expect("the shipped fixture must load");
        assert!(onnx_available());
        assert_eq!(policy.decide(&ScanState::default()), Action::Retry);
    }

    #[cfg(not(feature = "onnx"))]
    #[test]
    fn policy_for_with_model_without_feature_errors() {
        let mut config = ScanConfig::default();
        config.ai.policy = Some(PathBuf::from("packs/rl-policies/policy.onnx"));
        let error = policy_for(&config).err().expect("load must fail");
        assert!(
            matches!(error, Error::Config(ref message) if message.contains("onnx")),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn validate_rejects_out_of_range_mutation_level() {
        let mut config = ScanConfig::default();
        config.ai.mutate_level = 4;
        assert!(matches!(validate(&config), Err(Error::Config(_))));
        config.ai.mutate_level = 3;
        assert!(validate(&config).is_ok());
    }
}
