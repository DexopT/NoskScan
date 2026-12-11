//! Signed external data packs for services, operating systems, and policies.
//!
//! No fingerprint regex, OS signature, IPv6 seed set, or policy model is
//! compiled into the scanner. Everything is loaded from a signed pack and
//! verified against the public key in `packs/manifest.toml`.

#![deny(missing_docs)]

pub mod format;
pub mod loader;
pub mod sign;

pub use format::{
    OsPack, OsSignature, PackHeader, PortRange, ServiceMatch, ServicePack, ServiceProbe,
};
pub use loader::{decode_container, encode_pack, PackLoader, PackManifest};
pub use sign::{public_key_hex, sha256_hex, sign_body, signing_key_from_seed, verify_body};
