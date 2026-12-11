//! Probe definitions, service/version detection, and OS fingerprint matching.
//!
//! Probe payloads and match rules are never compiled in: they come from signed
//! packs loaded through [`nosk_packs`].
//!
//! The OS fingerprinting surface is exposed here for engine and CLI callers:
//! [`fingerprint_host`] runs the full active probe suite against one IPv4
//! target, [`fingerprint_with_transport`] does the same synchronously through
//! the raw transport, and [`match_os`] applies the pack to pre-collected
//! observations.

#![deny(missing_docs)]

pub mod os;
pub mod version;

pub use os::extract::{
    extract_from_bytes, extract_observations, extract_probe_observations, flags_string,
    parse_tcp_options, TcpOptions, OBSERVATION_KEYS,
};
pub use os::fingerprint::{
    fingerprint_host, fingerprint_over_transport, fingerprint_target, fingerprint_with_transport,
    PROBE_SRC_PORT_BASE,
};
pub use os::match_os;
pub use os::probe_suite::{
    build_suite, encode_options, suite, ProbeFamily, ProbeSpec, TcpOption, PROBE_COUNT,
};
pub use version::{detect_services, detect_services_where};
