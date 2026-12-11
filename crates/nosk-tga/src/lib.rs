//! IPv6 target generation: 6Scan, RGen, and the PMAPD pre-filter.

#![deny(missing_docs)]

pub mod pmapd;
pub mod rgen;
pub mod scan6;
pub mod traits;

use nosk_common::{Error, Result};

pub use pmapd::pre_filter;
pub use rgen::RGen;
pub use scan6::Scan6;
pub use traits::{ProbeOutcome, TgaPlugin, TgaSeed};

/// Select a target-generation plugin by name.
pub fn plugin_for(algorithm: &str, seed: u64) -> Result<Box<dyn TgaPlugin>> {
    match algorithm {
        "scan6" | "pmapd+scan6" => Ok(Box::new(Scan6::new(seed))),
        "rgen" => Ok(Box::new(RGen::new(seed))),
        other => Err(Error::Config(format!(
            "unknown TGA algorithm '{other}'; expected scan6, rgen, or pmapd+scan6"
        ))),
    }
}

/// Names of every built-in target generator.
pub const ALGORITHMS: &[&str] = &["scan6", "rgen", "pmapd+scan6"];
