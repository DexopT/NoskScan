//! Shared configuration, domain types, errors, logging, and metrics for noskscan.
//!
//! This crate deliberately has no knowledge of transports, probes, or reporting.
//! It is the lowest layer of the workspace and may only depend on third-party
//! utility crates.

#![deny(missing_docs)]

pub mod config;
pub mod error;
pub mod logging;
pub mod metrics;
pub mod types;

pub use config::{
    AiConfig, DelayDistribution, DiscoveryConfig, DiscoveryMode, IpIdStrategy, OutputConfig,
    OutputSink, PacksConfig, PortEntry, PortSpec, PromotionMode, ScanConfig, ScriptConfig,
    SourcePortStrategy, StealthProfile, TargetSpec, TgaAlgorithm, TgaConfig, TimingProfile,
    TimingTemplate, TransportChoice,
};
pub use error::{Error, Result};
pub use metrics::{Metrics, MetricsSnapshot};
pub use types::{HostState, Interface, MacAddr, PortState, Protocol, ScanTechnique};
