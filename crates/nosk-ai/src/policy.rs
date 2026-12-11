//! Probe policy: the 12-feature scan state, the deterministic action space, the
//! hard-coded heuristic baseline, and the optional ONNX Runtime policy.
//!
//! # Model contract
//!
//! A shipped or user-supplied ONNX policy is a plain neural network evaluated
//! once per decision round:
//!
//! ```text
//! input   "state"   float32[1, 12]   -- ScanState::feature_vector() order
//! output  logits    float32[1, N]    -- action logits (or probabilities)
//! ```
//!
//! The parser accepts `N >= 1` and tolerates both matrix-shaped (`[1, N]`) and
//! flat (`[N]`) outputs. The index of the largest logit selects the action
//! through [`action_from_index`] (see [`ONNX_ACTIONS`] for the table). The
//! decisions are deterministic: the same [`ScanState`] always produces the same
//! [`Action`] for a given model.
//!
//! # Feature vector
//!
//! The vector has exactly [`FEATURE_COUNT`] elements, always in the same order.
//! All ratios are in `0.0..=1.0`, durations are floored to seconds, and counts
//! are widened to `f32`:
//!
//! | index | feature | unit / range |
//! |-------|---------|--------------|
//! | 0 | [`open_ratio`](ScanState::open_ratio) | `0.0..=1.0` |
//! | 1 | [`closed_ratio`](ScanState::closed_ratio) | `0.0..=1.0` |
//! | 2 | [`filtered_ratio`](ScanState::filtered_ratio) | `0.0..=1.0` |
//! | 3 | [`rst_rate`](ScanState::rst_rate) | `0.0..=1.0` |
//! | 4 | [`mean_rtt`](ScanState::mean_rtt) | seconds |
//! | 5 | [`rtt_variance`](ScanState::rtt_variance) | seconds |
//! | 6 | [`attempt`](ScanState::attempt) | `0..=255` |
//! | 7 | [`timing_level`](ScanState::timing_level) | `0..=5` |
//! | 8 | [`transport_mode`](ScanState::transport_mode) | `0..=5` |
//! | 9 | [`loss_rate`](ScanState::loss_rate) | `0.0..=1.0` |
//! | 10 | [`target_type`](ScanState::target_type) | code, see below |
//! | 11 | [`hour_of_day`](ScanState::hour_of_day) | `0..=23` |
//!
//! Target-type codes: `Server = 1.0`, `Client = -1.0`, `Firewall = 2.0`,
//! `Unknown = 0.0`.

use std::fmt;
use std::path::Path;
#[cfg(feature = "onnx")]
use std::path::PathBuf;
#[cfg(feature = "onnx")]
use std::sync::Mutex;
use std::time::Duration;

use nosk_common::{Error, Result, ScanTechnique};
use serde::{Deserialize, Serialize};

/// Number of elements in a [`ScanState`] feature vector.
pub const FEATURE_COUNT: usize = 12;

/// Human-readable feature names, ordered exactly like [`ScanState::feature_vector`].
pub const FEATURE_NAMES: [&str; FEATURE_COUNT] = [
    "open_ratio",
    "closed_ratio",
    "filtered_ratio",
    "rst_rate",
    "mean_rtt_secs",
    "rtt_variance_secs",
    "attempt",
    "timing_level",
    "transport_mode",
    "loss_rate",
    "target_type",
    "hour_of_day",
];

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
///
/// The engine recomputes this snapshot at the start of every decision round.
/// These are the only inputs a policy may use; a policy never observes probe
/// results the backend did not produce.
#[derive(Clone, Copy, Debug)]
pub struct ScanState {
    /// Fraction of scanned ports observed open, in `0.0..=1.0`.
    pub open_ratio: f32,
    /// Fraction of scanned ports observed closed, in `0.0..=1.0`.
    pub closed_ratio: f32,
    /// Fraction of scanned ports observed filtered (no response), in `0.0..=1.0`.
    pub filtered_ratio: f32,
    /// Fraction of probes answered with a TCP RST, in `0.0..=1.0`.
    pub rst_rate: f32,
    /// Mean round-trip time across answered probes. Encoded as seconds in the
    /// feature vector.
    pub mean_rtt: Duration,
    /// Variance of the round-trip time. Encoded as seconds in the feature vector.
    pub rtt_variance: Duration,
    /// Zero-based decision round / attempt counter for the current technique,
    /// in `0..=255`.
    pub attempt: u8,
    /// Nmap-compatible timing template level, in `0..=5`.
    pub timing_level: u8,
    /// Transport-mode index matching [`crate::protocol::TransportMode`] order:
    /// `0 = Tcp`, `1 = Udp`, `2 = Quic`, `3 = Dns`, `4 = IcmpTunnel`,
    /// `5 = Ipv6ExtHdr`.
    pub transport_mode: u8,
    /// Observed packet loss rate, in `0.0..=1.0`.
    pub loss_rate: f32,
    /// Target classification, encoded as documented in the module docs.
    pub target_type: TargetType,
    /// Local hour of day in `0..=23`.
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
    ///
    /// This is the exact tensor content fed to an ONNX policy as
    /// `float32[1, 12]`.
    pub fn feature_vector(&self) -> [f32; FEATURE_COUNT] {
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
///
/// Serde uses kebab-free `snake_case` variant names, e.g.
/// `{"switch_technique":"Fin"}` or `{"backoff":{"delay_ms":250}}`.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Keep the current technique and rate; continue scanning.
    Continue,
    /// Resend the current probe, for example after an inconclusive round.
    Retry,
    /// Pause the stream for `delay_ms` milliseconds (rate limiting).
    Backoff {
        /// Delay in milliseconds, in `0..` (no upper bound is imposed).
        delay_ms: u64,
    },
    /// Multiply the current concurrency by `factor`.
    ReduceConcurrency {
        /// Multiplier applied to the concurrency, ideally in `0.0..1.0`.
        factor: f64,
    },
    /// Switch to the given scanning technique.
    SwitchTechnique(ScanTechnique),
    /// Stop scanning the current target or batch.
    Stop,
}

impl Action {
    /// Stable lowercase name, useful for logs and provenance.
    ///
    /// Payload-carrying variants report only their kind (`"backoff"`,
    /// `"reduce_concurrency"`, `"switch_technique"`); the payload is still
    /// serialized by serde.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Continue => "continue",
            Self::Retry => "retry",
            Self::Backoff { .. } => "backoff",
            Self::ReduceConcurrency { .. } => "reduce_concurrency",
            Self::SwitchTechnique(_) => "switch_technique",
            Self::Stop => "stop",
        }
    }
}

impl fmt::Display for Action {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backoff { delay_ms } => write!(formatter, "backoff({delay_ms}ms)"),
            Self::ReduceConcurrency { factor } => write!(formatter, "reduce_concurrency({factor})"),
            Self::SwitchTechnique(technique) => {
                write!(formatter, "switch_technique({})", technique.as_str())
            }
            other => formatter.write_str(other.as_str()),
        }
    }
}

/// Action space used by ONNX models, indexed by output-logit position.
///
/// The first four entries cover the shipped 4-logit fixture
/// (`packs/rl-policies/policy.onnx`); indices 4 and 5 are reserved for larger
/// models. [`action_from_index`] maps an argmax index through this table.
pub const ONNX_ACTIONS: [Action; 6] = [
    Action::Continue,
    Action::Retry,
    Action::Backoff { delay_ms: 250 },
    Action::SwitchTechnique(ScanTechnique::Fin),
    Action::ReduceConcurrency { factor: 0.5 },
    Action::Stop,
];

/// Map an ONNX output-logit index to a deterministic [`Action`].
///
/// Indices outside [`ONNX_ACTIONS`] map to [`Action::Continue`], so a model with
/// more logits than the documented action space degrades gracefully instead of
/// failing.
pub fn action_from_index(index: usize) -> Action {
    ONNX_ACTIONS.get(index).copied().unwrap_or(Action::Continue)
}

/// A policy that chooses an action from the current scan state.
pub trait ProbePolicy: Send + Sync {
    /// Decide the next action.
    fn decide(&self, state: &ScanState) -> Action;
}

/// The hard-coded baseline policy, also used as the ONNX fallback.
///
/// The baseline is a deterministic table:
///
/// 1. no observations yet (all ratios zero, `attempt == 0`) → [`Action::Retry`];
/// 2. `filtered_ratio > 0.5` and `attempt > 1` → switch to
///    [`ScanTechnique::Fin`];
/// 3. `rst_rate > 0.3`, or `loss_rate > 0.05` with a timing level below 5 →
///    [`Action::Backoff`] of 250 ms;
/// 4. `loss_rate > 0.5` with `attempt >= 5` → [`Action::Stop`];
/// 5. otherwise → [`Action::Continue`].
#[derive(Clone, Copy, Debug, Default)]
pub struct HeuristicPolicy;

impl ProbePolicy for HeuristicPolicy {
    fn decide(&self, state: &ScanState) -> Action {
        heuristic_decide(state)
    }
}

/// Evaluate the hard-coded heuristic table.
///
/// This function is pure and deterministic; it backs both [`HeuristicPolicy`]
/// and [`OnnxPolicy::decide_or_heuristic`] when ONNX inference fails.
pub fn heuristic_decide(state: &ScanState) -> Action {
    if state.open_ratio == 0.0
        && state.closed_ratio == 0.0
        && state.filtered_ratio == 0.0
        && state.attempt == 0
    {
        return Action::Retry;
    }
    if state.filtered_ratio > 0.5 && state.attempt > 1 {
        return Action::SwitchTechnique(ScanTechnique::Fin);
    }
    if state.rst_rate > 0.3 || (state.loss_rate > 0.05 && state.timing_level < 5) {
        return Action::Backoff { delay_ms: 250 };
    }
    if state.loss_rate > 0.5 && state.attempt >= 5 {
        return Action::Stop;
    }
    Action::Continue
}

/// `true` when this build links the ONNX Runtime and can load ONNX policies.
pub const fn onnx_available() -> bool {
    cfg!(feature = "onnx")
}

/// An ONNX Runtime policy loaded from a `.onnx` file.
///
/// The session is created once by [`OnnxPolicy::load`] and cached behind a
/// `Mutex`, so a single instance can be shared across worker threads. The type
/// is `Send + Sync`.
///
/// Inference errors are surfaced by [`OnnxPolicy::decide`]; the [`ProbePolicy`]
/// implementation of this type degrades to [`heuristic_decide`] instead of
/// propagating them, so the engine can always make progress.
#[cfg(feature = "onnx")]
pub struct OnnxPolicy {
    session: Mutex<ort::session::Session>,
    input_name: String,
    path: PathBuf,
}

/// An ONNX Runtime policy loaded from a `.onnx` file.
///
/// This build was compiled without the `onnx` crate feature, so
/// [`OnnxPolicy::load`] always returns [`Error::Config`] and the heuristic
/// policy remains the only usable implementation.
#[cfg(not(feature = "onnx"))]
pub struct OnnxPolicy {
    _private: (),
}

#[cfg(feature = "onnx")]
impl OnnxPolicy {
    /// Load and cache an ONNX policy from `path`.
    ///
    /// The first graph input is used as the state tensor input, so the model
    /// must accept a `float32[1, 12]` input (the shipped fixture names it
    /// `state`). The first graph output supplies the action logits.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] when the file is missing or unreadable, when
    /// ONNX Runtime cannot parse the model, or when the model has no inputs or
    /// outputs.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.is_file() {
            return Err(Error::Config(format!(
                "ONNX policy model not found: {}",
                path.display()
            )));
        }
        let session = ort::session::Session::builder()
            .and_then(|builder| builder.with_intra_threads(1))
            .and_then(|builder| builder.commit_from_file(path))
            .map_err(|error| {
                Error::Config(format!(
                    "failed to load ONNX policy '{}': {error}",
                    path.display()
                ))
            })?;
        let input_name = session
            .inputs
            .first()
            .map(|input| input.name.clone())
            .ok_or_else(|| {
                Error::Config(format!(
                    "ONNX policy '{}' has no inputs; expected a float32[1, 12] input",
                    path.display()
                ))
            })?;
        if session.outputs.is_empty() {
            return Err(Error::Config(format!(
                "ONNX policy '{}' has no outputs; expected float32[1, N] logits",
                path.display()
            )));
        }
        Ok(Self {
            session: Mutex::new(session),
            input_name,
            path: path.to_path_buf(),
        })
    }

    /// Run one inference and map the argmax logit to an [`Action`].
    ///
    /// The `[1, N]` and `[N]` output shapes are both accepted; any other shape
    /// is reported as an [`Error::Config`] model-contract violation.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Other`] when the inference itself fails, and
    /// [`Error::Config`] when the model output is not a non-empty `f32` tensor
    /// shaped `[1, N]` or `[N]`.
    pub fn decide(&self, state: &ScanState) -> Result<Action> {
        let features = state.feature_vector();
        let tensor = ort::value::Tensor::from_array((
            [1usize, FEATURE_COUNT],
            features.to_vec().into_boxed_slice(),
        ))
        .map_err(|error| {
            Error::Other(format!(
                "failed to build ONNX policy input for '{}': {error}",
                self.path.display()
            ))
        })?;
        let mut session = self.session.lock().map_err(|_| {
            Error::Other(format!(
                "ONNX policy '{}' session lock poisoned",
                self.path.display()
            ))
        })?;
        let outputs = session
            .run(vec![(self.input_name.as_str(), tensor)])
            .map_err(|error| {
                Error::Other(format!(
                    "ONNX inference failed for '{}': {error}",
                    self.path.display()
                ))
            })?;
        let output = &outputs[0];
        let (shape, logits) = output.try_extract_tensor::<f32>().map_err(|error| {
            Error::Config(format!(
                "ONNX policy '{}' output is not a float32 tensor: {error}",
                self.path.display()
            ))
        })?;
        let shape_ok = match shape.len() {
            1 => true,
            2 => shape[0] == 1,
            _ => false,
        };
        if !shape_ok || logits.is_empty() {
            return Err(Error::Config(format!(
                "ONNX policy '{}' returned an unexpected output shape {shape}; expected [1, N] or [N]",
                self.path.display()
            )));
        }
        let mut best_index = 0usize;
        let mut best_score = logits[0];
        for (index, score) in logits.iter().enumerate().skip(1) {
            if *score > best_score {
                best_index = index;
                best_score = *score;
            }
        }
        Ok(action_from_index(best_index))
    }

    /// Decide, falling back to [`heuristic_decide`] when inference fails.
    ///
    /// This is the method used by the [`ProbePolicy`] implementation, so engine
    /// call sites that only need an action can ignore inference failures while
    /// still logging them at the call site via [`OnnxPolicy::decide`].
    pub fn decide_or_heuristic(&self, state: &ScanState) -> Action {
        self.decide(state)
            .unwrap_or_else(|_| heuristic_decide(state))
    }

    /// Path of the loaded model, for diagnostics.
    pub fn model_path(&self) -> &Path {
        &self.path
    }
}

#[cfg(not(feature = "onnx"))]
impl OnnxPolicy {
    /// Always fails: this build was compiled without the `onnx` crate feature.
    ///
    /// # Errors
    ///
    /// Always returns [`Error::Config`] explaining how to rebuild with ONNX
    /// support.
    pub fn load(_path: impl AsRef<Path>) -> Result<Self> {
        Err(Error::Config(
            "nosk-ai was built without the `onnx` feature; rebuild with `--features onnx`".into(),
        ))
    }

    /// Always fails: this build was compiled without the `onnx` crate feature.
    ///
    /// # Errors
    ///
    /// Always returns [`Error::Config`] explaining how to rebuild with ONNX
    /// support.
    pub fn decide(&self, _state: &ScanState) -> Result<Action> {
        Err(Error::Config(
            "nosk-ai was built without the `onnx` feature; rebuild with `--features onnx`".into(),
        ))
    }

    /// Always falls back to [`heuristic_decide`].
    pub fn decide_or_heuristic(&self, state: &ScanState) -> Action {
        heuristic_decide(state)
    }
}

impl ProbePolicy for OnnxPolicy {
    fn decide(&self, state: &ScanState) -> Action {
        self.decide_or_heuristic(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn feature_vector_has_documented_length() {
        let vector = ScanState::default().feature_vector();
        assert_eq!(vector.len(), FEATURE_COUNT);
        assert_eq!(vector[7], 3.0);
    }

    #[test]
    fn feature_vector_matches_documented_order() {
        let state = ScanState {
            open_ratio: 0.1,
            closed_ratio: 0.2,
            filtered_ratio: 0.3,
            rst_rate: 0.4,
            mean_rtt: Duration::from_millis(500),
            rtt_variance: Duration::from_millis(250),
            attempt: 2,
            timing_level: 4,
            transport_mode: 3,
            loss_rate: 0.05,
            target_type: TargetType::Firewall,
            hour_of_day: 9,
        };
        assert_eq!(
            state.feature_vector(),
            [0.1, 0.2, 0.3, 0.4, 0.5, 0.25, 2.0, 4.0, 3.0, 0.05, 2.0, 9.0]
        );
    }

    #[test]
    fn target_type_codes_are_stable() {
        let codes = [
            (TargetType::Server, 1.0),
            (TargetType::Client, -1.0),
            (TargetType::Firewall, 2.0),
            (TargetType::Unknown, 0.0),
        ];
        for (target_type, expected) in codes {
            let state = ScanState {
                target_type,
                ..ScanState::default()
            };
            assert_eq!(state.feature_vector()[10], expected);
        }
    }

    #[test]
    fn heuristic_retries_before_first_observation() {
        assert_eq!(heuristic_decide(&ScanState::default()), Action::Retry);
    }

    #[test]
    fn heavy_filtering_switches_technique() {
        let state = ScanState {
            filtered_ratio: 0.8,
            attempt: 2,
            ..ScanState::default()
        };
        assert_eq!(
            heuristic_decide(&state),
            Action::SwitchTechnique(ScanTechnique::Fin)
        );
    }

    #[test]
    fn high_rst_rate_backs_off() {
        let state = ScanState {
            rst_rate: 0.5,
            open_ratio: 0.2,
            attempt: 1,
            ..ScanState::default()
        };
        assert_eq!(heuristic_decide(&state), Action::Backoff { delay_ms: 250 });
    }

    #[test]
    fn loss_with_low_timing_backs_off() {
        let state = ScanState {
            loss_rate: 0.2,
            open_ratio: 0.5,
            timing_level: 4,
            attempt: 1,
            ..ScanState::default()
        };
        assert_eq!(heuristic_decide(&state), Action::Backoff { delay_ms: 250 });
    }

    #[test]
    fn sustained_loss_stops() {
        let state = ScanState {
            loss_rate: 0.9,
            open_ratio: 0.1,
            attempt: 5,
            timing_level: 5,
            ..ScanState::default()
        };
        assert_eq!(heuristic_decide(&state), Action::Stop);
    }

    #[test]
    fn clean_scan_continues() {
        let state = ScanState {
            open_ratio: 0.6,
            closed_ratio: 0.4,
            rst_rate: 0.1,
            attempt: 1,
            ..ScanState::default()
        };
        assert_eq!(heuristic_decide(&state), Action::Continue);
    }

    #[test]
    fn heuristic_policy_matches_free_function() {
        let policy = HeuristicPolicy;
        let state = ScanState {
            filtered_ratio: 0.8,
            attempt: 2,
            ..ScanState::default()
        };
        assert_eq!(policy.decide(&state), heuristic_decide(&state));
    }

    #[test]
    fn action_names_are_stable() {
        assert_eq!(Action::Continue.as_str(), "continue");
        assert_eq!(Action::Retry.as_str(), "retry");
        assert_eq!(Action::Backoff { delay_ms: 1 }.as_str(), "backoff");
        assert_eq!(
            Action::ReduceConcurrency { factor: 0.5 }.as_str(),
            "reduce_concurrency"
        );
        assert_eq!(
            Action::SwitchTechnique(ScanTechnique::Fin).as_str(),
            "switch_technique"
        );
        assert_eq!(Action::Stop.as_str(), "stop");
    }

    #[test]
    fn action_serializes_with_stable_names() {
        assert_eq!(
            serde_json::to_string(&Action::Continue).unwrap(),
            "\"continue\""
        );
        assert_eq!(
            serde_json::to_string(&Action::Backoff { delay_ms: 250 }).unwrap(),
            "{\"backoff\":{\"delay_ms\":250}}"
        );
        assert_eq!(
            serde_json::to_string(&Action::SwitchTechnique(ScanTechnique::Fin)).unwrap(),
            "{\"switch_technique\":\"Fin\"}"
        );
    }

    #[test]
    fn action_index_mapping_is_tolerant() {
        assert_eq!(action_from_index(0), Action::Continue);
        assert_eq!(action_from_index(1), Action::Retry);
        assert_eq!(action_from_index(2), Action::Backoff { delay_ms: 250 });
        assert_eq!(
            action_from_index(3),
            Action::SwitchTechnique(ScanTechnique::Fin)
        );
        assert_eq!(
            action_from_index(4),
            Action::ReduceConcurrency { factor: 0.5 }
        );
        assert_eq!(action_from_index(5), Action::Stop);
        assert_eq!(action_from_index(99), Action::Continue);
    }

    #[test]
    fn policies_are_send_and_sync() {
        assert_send_sync::<HeuristicPolicy>();
        assert_send_sync::<OnnxPolicy>();
        assert_send_sync::<Box<dyn ProbePolicy>>();
    }

    #[test]
    fn onnx_available_reports_the_build() {
        assert_eq!(onnx_available(), cfg!(feature = "onnx"));
    }

    #[cfg(not(feature = "onnx"))]
    #[test]
    fn onnx_load_without_feature_reports_config_error() {
        let error = match OnnxPolicy::load("packs/rl-policies/policy.onnx") {
            Ok(_) => panic!("load must fail without the onnx feature"),
            Err(error) => error,
        };
        assert!(
            matches!(error, Error::Config(ref message) if message.contains("onnx")),
            "unexpected error: {error}"
        );
    }
}

#[cfg(all(test, feature = "onnx"))]
mod onnx_tests {
    use std::path::PathBuf;
    use std::time::Instant;

    use super::*;

    fn fixture_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../packs/rl-policies/policy.onnx")
            .canonicalize()
            .expect("shipped policy fixture must exist")
    }

    fn fixture_vec_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../packs/rl-policies/policy_vec.onnx")
            .canonicalize()
            .expect("shipped 1-D policy fixture must exist")
    }

    /// The canonical states the fixture model was generated to agree with the
    /// heuristic on. Order matches [`ONNX_ACTIONS`] indices 0..=3.
    fn fixture_states() -> [(ScanState, Action); 4] {
        [
            (
                ScanState {
                    open_ratio: 0.6,
                    closed_ratio: 0.4,
                    rst_rate: 0.1,
                    mean_rtt: Duration::from_millis(5),
                    rtt_variance: Duration::from_millis(1),
                    attempt: 1,
                    target_type: TargetType::Server,
                    hour_of_day: 12,
                    ..ScanState::default()
                },
                Action::Continue,
            ),
            (
                ScanState {
                    closed_ratio: 0.2,
                    filtered_ratio: 0.8,
                    mean_rtt: Duration::from_millis(20),
                    rtt_variance: Duration::from_millis(5),
                    attempt: 2,
                    target_type: TargetType::Firewall,
                    hour_of_day: 12,
                    ..ScanState::default()
                },
                Action::SwitchTechnique(ScanTechnique::Fin),
            ),
            (
                ScanState {
                    open_ratio: 0.2,
                    closed_ratio: 0.3,
                    filtered_ratio: 0.1,
                    rst_rate: 0.5,
                    mean_rtt: Duration::from_millis(20),
                    attempt: 1,
                    hour_of_day: 12,
                    ..ScanState::default()
                },
                Action::Backoff { delay_ms: 250 },
            ),
            (ScanState::default(), Action::Retry),
        ]
    }

    #[test]
    fn loads_shipped_fixture_model() {
        let policy = OnnxPolicy::load(fixture_path()).expect("fixture model must load");
        assert!(policy.model_path().ends_with("policy.onnx"));
    }

    #[test]
    fn decide_matches_the_documented_fixture_actions() {
        let policy = OnnxPolicy::load(fixture_path()).unwrap();
        for (state, expected) in fixture_states() {
            assert_eq!(policy.decide(&state).unwrap(), expected, "{state:?}");
        }
    }

    #[test]
    fn decide_is_deterministic() {
        let policy = OnnxPolicy::load(fixture_path()).unwrap();
        for (state, expected) in fixture_states() {
            let first = policy.decide(&state).unwrap();
            let second = policy.decide(&state).unwrap();
            assert_eq!(first, expected);
            assert_eq!(first, second);
        }
    }

    #[test]
    fn onnx_and_heuristic_agree_on_fixture_cases() {
        let policy = OnnxPolicy::load(fixture_path()).unwrap();
        for (state, _) in fixture_states() {
            assert_eq!(
                policy.decide(&state).unwrap(),
                heuristic_decide(&state),
                "ONNX and heuristic disagree for {state:?}"
            );
        }
    }

    #[test]
    fn accepts_one_dimensional_logits() {
        let policy = OnnxPolicy::load(fixture_vec_path()).unwrap();
        for (state, expected) in fixture_states() {
            assert_eq!(policy.decide(&state).unwrap(), expected, "{state:?}");
        }
    }

    fn expect_load_error(path: impl AsRef<std::path::Path>) -> Error {
        match OnnxPolicy::load(path) {
            Ok(_) => panic!("expected the model to fail to load"),
            Err(error) => error,
        }
    }

    #[test]
    fn missing_model_reports_config_error() {
        let missing = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("does-not-exist.onnx");
        let error = expect_load_error(&missing);
        assert!(
            matches!(error, Error::Config(ref message) if message.contains("not found")),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn invalid_model_reports_config_error() {
        let path = std::env::temp_dir().join(format!(
            "nosk-ai-invalid-policy-{}.onnx",
            std::process::id()
        ));
        std::fs::write(&path, b"this is not an onnx model").unwrap();
        let error = expect_load_error(&path);
        let _ = std::fs::remove_file(&path);
        assert!(
            matches!(error, Error::Config(ref message) if message.contains("failed to load ONNX policy")),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn decide_or_heuristic_matches_heuristic_for_fixture_states() {
        let policy = OnnxPolicy::load(fixture_path()).unwrap();
        for (state, _) in fixture_states() {
            assert_eq!(policy.decide_or_heuristic(&state), heuristic_decide(&state));
        }
    }

    #[test]
    fn probe_policy_impl_degrades_to_heuristic() {
        let policy = OnnxPolicy::load(fixture_path()).unwrap();
        let state = fixture_states()[1].0;
        assert_eq!(
            ProbePolicy::decide(&policy, &state),
            heuristic_decide(&state)
        );
    }

    #[test]
    fn thousand_inferences_complete_quickly() {
        let policy = OnnxPolicy::load(fixture_path()).unwrap();
        let states = fixture_states();
        let started = Instant::now();
        for round in 0..1_000 {
            let (state, expected) = &states[round % states.len()];
            assert_eq!(policy.decide(state).unwrap(), *expected);
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(120),
            "1000 inferences took {elapsed:?}"
        );
    }
}
