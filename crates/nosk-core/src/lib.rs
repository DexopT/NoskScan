//! Planning, scheduling, correlation, and scan orchestration.
//!
//! The engine is backend-agnostic at the trait boundary. The async engine in
//! [`engine`] drives operating-system sockets; raw and stateless engines build
//! on the same [`correlation::CorrelationStore`] and result types.

#![deny(missing_docs)]

pub mod correlation;
pub mod engine;
pub mod hook;
pub mod idle;
pub mod packet;
pub mod planner;
pub mod promotion;
pub mod result;
pub mod scheduler;

pub use correlation::{
    stateful::StatefulStore, stateless::Permutation, stateless::StatelessStore, CorrelationStore,
    ProbeHandle, ProbeKey, ResponseEvidence, Verdict,
};
pub use engine::{
    discover_hosts, discover_only, raw_available, run, run_raw_with_zombie, run_with_top_ports,
    run_with_top_ports_and_provider, select_backend, BackendInfo, ScanOutcome,
};
pub use hook::{ProbeOverride, ProbeOverrideContext, ProbePayloadProvider};
pub use idle::{discover_zombies, run_idle};
pub use packet::{parse, ParsedPacket};
pub use planner::{expand_ports, TargetSet};
pub use promotion::{PromotionEvent, PromotionPolicy, PromotionRule};
pub use result::{
    DiscoveredHost, HostResult, OsMatch, PassiveObservation, PortResult, Provenance, ScanMeta,
    ScanPhase, ScanSummary, ScanVerdict, ScriptFinding, Service,
};
pub use scheduler::{AimdController, DelaySampler, TokenBucket};
