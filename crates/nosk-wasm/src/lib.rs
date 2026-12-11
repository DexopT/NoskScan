//! WASM extension seams.
//!
//! Scripts are loaded as WASM modules through a host runtime when the `wasm`
//! feature is compiled in. This crate defines the stable ABI seam so the rest of
//! the workspace never depends on a particular runtime. When the runtime is not
//! compiled in, loading a module fails with an explicit [`Error::TransportUnavailable`]
//! rather than silently running nothing.

#![deny(missing_docs)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use nosk_common::{Error, Result};
use serde::{Deserialize, Serialize};

/// What a script is allowed to observe from the scanner.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ScriptContext {
    /// Target address.
    pub host: String,
    /// Target port.
    pub port: u16,
    /// Protocol name.
    pub proto: String,
    /// Detected service name.
    pub service: Option<String>,
    /// Captured banner or response bytes.
    pub banner: Option<Vec<u8>>,
    /// Script arguments from the configuration.
    pub args: BTreeMap<String, String>,
}

/// A finding returned by a script.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScriptOutput {
    /// Script name.
    pub script: String,
    /// Finding kind, such as `vuln` or `info`.
    pub kind: String,
    /// Human-readable output.
    pub output: String,
    /// CVE identifier, when applicable.
    pub cve: Option<String>,
    /// Severity label, when applicable.
    pub severity: Option<String>,
}

/// Metadata for a loadable module.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ModuleManifest {
    /// Module name used by `--script`.
    pub name: String,
    /// Module format version.
    pub api_version: u32,
    /// SHA-256 of the module bytes.
    pub sha256: String,
    /// Human-readable description.
    pub description: String,
}

/// The host interface a script module is given.
pub trait ScriptHost: Send + Sync {
    /// Execute one module against one context.
    fn run(&self, module: &ModuleManifest, context: &ScriptContext) -> Result<Vec<ScriptOutput>>;

    /// Return the host runtime name.
    fn runtime(&self) -> &'static str;
}

/// A script registry that resolves names to manifests.
#[derive(Clone, Debug, Default)]
pub struct Registry {
    manifests: BTreeMap<String, (ModuleManifest, PathBuf)>,
}

impl Registry {
    /// Create an empty registry.
    pub const fn new() -> Self {
        Self {
            manifests: BTreeMap::new(),
        }
    }

    /// Register a module by name.
    pub fn register(&mut self, manifest: ModuleManifest, path: PathBuf) {
        self.manifests
            .insert(manifest.name.clone(), (manifest, path));
    }

    /// Look a module up by name.
    pub fn get(&self, name: &str) -> Option<&(ModuleManifest, PathBuf)> {
        self.manifests.get(name)
    }

    /// Return the number of registered modules.
    pub fn len(&self) -> usize {
        self.manifests.len()
    }

    /// Return `true` when no modules are registered.
    pub fn is_empty(&self) -> bool {
        self.manifests.is_empty()
    }
}

/// The runtime seam used by the engine.
///
/// The default build has no runtime; callers receive a descriptive error that
/// names the missing feature instead of a silent success.
pub fn host() -> Result<Box<dyn ScriptHost>> {
    Err(Error::TransportUnavailable(
        "WASM scripting is not compiled into this build (rebuild with --features wasm)".into(),
    ))
}

/// Script API version understood by this seam.
pub const API_VERSION: u32 = 1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_round_trip() {
        let mut registry = Registry::new();
        registry.register(
            ModuleManifest {
                name: "banner".into(),
                api_version: API_VERSION,
                sha256: "00".into(),
                description: "banner grab".into(),
            },
            PathBuf::from("banner.wasm"),
        );
        assert_eq!(registry.len(), 1);
        assert!(registry.get("banner").is_some());
        assert!(registry.get("missing").is_none());
    }

    #[test]
    fn host_is_explicitly_unavailable() {
        let error = match host() {
            Ok(_) => panic!("no runtime should be compiled in"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("WASM"));
    }
}
