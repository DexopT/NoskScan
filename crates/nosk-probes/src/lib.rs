//! Probe definitions, service/version detection, and OS fingerprint matching.
//!
//! Probe payloads and match rules are never compiled in: they come from signed
//! packs loaded through [`nosk_packs`].

#![deny(missing_docs)]

pub mod os;
pub mod version;

pub use os::match_os;
pub use version::{detect_services, detect_services_where};
