//! WASM extension seams: one ABI, three host entry points.
//!
//! NoskScan allows third-party modules to run at three separate seams:
//!
//! * a **probe builder** that can replace the bytes a probe carries,
//! * a **detector** that turns a captured response into findings, and
//! * an **output transformer** that redacts or rewrites a host result before it
//!   is written to a sink.
//!
//! The three seams are deliberately separate types (`ProbeBuilder`,
//! `Detector`, and `Transformer`) over one shared JSON ABI documented in
//! [`abi`]. Modules are `wasm32` files paired with a TOML sidecar manifest; the
//! manifest is the security boundary.
//!
//! # Capabilities are deny-by-default and enforced at instantiation
//!
//! A manifest grants capabilities explicitly:
//!
//! ```toml
//! [module]
//! name = "http-title"
//! kind = "detector"
//! abi_version = 1
//!
//! [capabilities]
//! network = ["tcp"]      # tcp | udp | dns | icmp
//! fs = false
//! max_fuel = 100000000
//! max_memory = 67108864
//! wall_clock_ms = 5000
//! ```
//!
//! Before a module is instantiated the host inspects its imports. A module that
//! imports a host function the manifest did not grant fails **at
//! instantiation** with an error naming the missing capability; the gated
//! function is not even declared to the linker. Missing capability keys mean
//! "not granted".
//!
//! # Budgets
//!
//! Every invocation gets a fresh store with:
//!
//! * a fuel budget (default [`DEFAULT_MAX_FUEL`] = 100M instructions),
//! * a linear-memory budget (default [`DEFAULT_MAX_MEMORY`] = 64 MiB), and
//! * a wall-clock budget (detector 5 s, probe builder 30 s, transformer 5 s by
//!   default, capped at [`MAX_WALL_CLOCK_MS`]), enforced with wasmtime epoch
//!   interruption.
//!
//! The defaults can be overridden per module in the manifest.
//!
//! # Enabling the runtime
//!
//! The wasmtime runtime is an opt-in crate feature so the default scanner
//! binary stays free of the JIT compiler:
//!
//! ```toml
//! # nosk-cli/Cargo.toml
//! wasm = ["dep:nosk-wasm", "nosk-wasm/runtime"]
//! ```
//!
//! Without `runtime`, [`host()`] returns
//! [`Error::TransportUnavailable`] instead of silently running nothing. With
//! it, the `Runtime` type implements [`ScriptHost`] and the typed seam APIs.
//!
//! # Example
//!
//! ```no_run
//! # #[cfg(feature = "runtime")]
//! # fn main() -> nosk_common::Result<()> {
//! use nosk_common::Result;
//! use nosk_wasm::{ProbeContext, Runtime};
//!
//! let runtime = Runtime::new()?;
//! let module = runtime.load_module(std::path::Path::new(
//!     "examples/wasm/syn-payload.wat",
//! ))?;
//! let builder = runtime.probe_builder(&module)?;
//! if let Some(payload) = builder.build(&ProbeContext {
//!     host: "192.0.2.1".into(),
//!     port: 80,
//!     proto: "tcp".into(),
//!     technique: "syn".into(),
//!     ..ProbeContext::default()
//! })? {
//!     assert!(payload.replaces_default());
//!     // `payload.bytes` is what the probe will carry.
//! }
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "runtime"))]
//! # fn main() {}
//! ```

#![deny(missing_docs)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use nosk_common::{Error, Result};
use serde::{Deserialize, Serialize};

pub mod abi;
pub mod manifest;

#[cfg(feature = "runtime")]
pub mod detector;
#[cfg(feature = "runtime")]
pub mod host;
#[cfg(feature = "runtime")]
pub mod probe_builder;
#[cfg(feature = "runtime")]
pub mod transformer;

pub use abi::{
    DetectorInput, DetectorOutput, DetectorService, FieldPatch, FindingRecord, PortPatch,
    ProbeContext, ProbePayload, TransformInput, TransformOutput, TransformPort,
};
pub use manifest::{
    manifest_path_for, Author, Capabilities, NetworkCapability, ScriptManifest, MANIFEST_SUFFIX,
};

#[cfg(feature = "runtime")]
pub use detector::Detector;
#[cfg(feature = "runtime")]
pub use host::{LoadedModule, Runtime, RuntimeConfig};
#[cfg(feature = "runtime")]
pub use probe_builder::ProbeBuilder;
#[cfg(feature = "runtime")]
pub use transformer::Transformer;

/// Script API version understood by this seam.
///
/// The ABI is additive: new host functions may be added, and a module written
/// against an older version keeps working. Manifests must declare this exact
/// version.
pub const API_VERSION: u32 = 1;

/// Probe builders at or above this priority may replace a built-in probe.
///
/// Lower priorities are advisory only: built-in probes win. This is the
/// dispatch rule the planner applies when it consults a module.
pub const PRIORITY_OVERRIDE_THRESHOLD: u16 = 100;

// Re-export the budgets that are part of the documented contract.
pub use abi::{
    DEFAULT_DETECTOR_WALL_CLOCK_MS, DEFAULT_MAX_FUEL, DEFAULT_MAX_MEMORY, DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_PROBE_BUILDER_WALL_CLOCK_MS, DEFAULT_TRANSFORMER_WALL_CLOCK_MS, MAX_WALL_CLOCK_MS,
    MIN_MEMORY_BYTES,
};

/// What a script is allowed to observe from the scanner.
///
/// This is the backwards-compatible context used by [`ScriptHost::run`]. The
/// typed seam APIs take the richer [`ProbeContext`] and scan result types
/// instead.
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
///
/// Detector output maps onto this type, which also matches
/// [`ScriptFinding`](https://docs.rs/nosk-core/latest/nosk_core/result/struct.ScriptFinding.html)
/// so the CLI can append it to a host result.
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

/// The seam a module plugs into.
///
/// The kind is declared by the `[module] kind` key of the sidecar manifest and
/// selects both the guest entry point and the host API that may run it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleKind {
    /// A module that builds probe payload bytes.
    ProbeBuilder,
    /// A module that inspects a `PortResult`-shaped view and emits findings.
    ///
    /// This is the default for legacy manifests that predate the `kind` key;
    /// new manifests always declare the kind explicitly.
    #[default]
    Detector,
    /// A module that rewrites a `HostResult`-shaped view before output.
    Transformer,
}

impl ModuleKind {
    /// Return the manifest and diagnostics label, such as `probe_builder`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProbeBuilder => "probe_builder",
            Self::Detector => "detector",
            Self::Transformer => "transformer",
        }
    }

    /// Return the guest export the host invokes for this kind.
    pub const fn entry_point(self) -> &'static str {
        match self {
            Self::ProbeBuilder => abi::ENTRY_PROBE_BUILDER,
            Self::Detector => abi::ENTRY_DETECTOR,
            Self::Transformer => abi::ENTRY_TRANSFORMER,
        }
    }
}

impl std::fmt::Display for ModuleKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Metadata and capability declaration for a loadable module.
///
/// The host-side form of [`ScriptManifest`]. Existing fields (`name`,
/// `api_version`, `sha256`, `description`) keep their meaning; `kind`,
/// `priority`, `capabilities`, and `author` were added additively, so a legacy
/// manifest that only sets the original keys still loads.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ModuleManifest {
    /// Module name used by `--script`.
    pub name: String,
    /// Module format version. See [`API_VERSION`].
    pub api_version: u32,
    /// SHA-256 of the module bytes, lowercase hex. Empty means "not checked".
    pub sha256: String,
    /// Human-readable description.
    pub description: String,
    /// The seam this module implements.
    #[serde(default)]
    pub kind: ModuleKind,
    /// Probe-builder priority. Above [`PRIORITY_OVERRIDE_THRESHOLD`] wins.
    #[serde(default)]
    pub priority: u16,
    /// Capabilities granted to the module. Default is deny-all.
    #[serde(default)]
    pub capabilities: Capabilities,
    /// Manifest author block, when present.
    #[serde(default)]
    pub author: Option<Author>,
}

impl ModuleManifest {
    /// Validate the manifest against the ABI implemented by this runtime.
    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(Error::Wasm("module manifest name must not be empty".into()));
        }
        if self.api_version != API_VERSION {
            return Err(Error::Wasm(format!(
                "module '{}' targets ABI version {} but this runtime implements {API_VERSION}",
                self.name, self.api_version
            )));
        }
        self.capabilities.validate()
    }
}

/// The host interface a script module is given.
///
/// Implemented by the runtime when the `runtime` crate feature is enabled. The
/// typed seam APIs on the runtime are the preferred interface for new code;
/// this trait keeps the `nosk script run` front end independent of the runtime.
pub trait ScriptHost: Send + Sync {
    /// Execute one module against one context.
    fn run(&self, module: &ModuleManifest, context: &ScriptContext) -> Result<Vec<ScriptOutput>>;

    /// Return the host runtime name.
    fn runtime(&self) -> &'static str;
}

/// A script registry that resolves names to manifests and module paths.
///
/// The registry stores module *paths*; the runtime compiles and caches the
/// bytes on first use. It can be filled manually with [`Registry::register`]
/// or discovered with [`Registry::load_dir`].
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

    /// Register a module from a parsed manifest sidecar.
    ///
    /// Returns an error when the manifest is invalid.
    pub fn register_script(&mut self, manifest: ScriptManifest, path: PathBuf) -> Result<()> {
        manifest.validate()?;
        self.register(manifest.into_module_manifest(), path);
        Ok(())
    }

    /// Load every `*.wasm` module in `dir` with its sidecar manifest.
    ///
    /// Returns the number of modules registered. A `.wasm` file without a
    /// sidecar, an unparsable sidecar, or a duplicate name is an error: module
    /// loading never silently skips a script.
    pub fn load_dir(&mut self, dir: &Path) -> Result<usize> {
        let entries = std::fs::read_dir(dir).map_err(|error| {
            Error::Wasm(format!(
                "cannot read script directory {}: {error}",
                dir.display()
            ))
        })?;
        let mut paths: Vec<PathBuf> = Vec::new();
        for entry in entries {
            let entry = entry.map_err(Error::Io)?;
            let path = entry.path();
            // `.wat` text modules are accepted too; wasmtime compiles them when
            // its `wat` feature is enabled (the default for this crate).
            if matches!(
                path.extension().and_then(|ext| ext.to_str()),
                Some("wasm") | Some("wat")
            ) {
                paths.push(path);
            }
        }
        paths.sort();
        let mut loaded = 0;
        for path in paths {
            let manifest = ScriptManifest::from_sidecar(&path)?;
            self.register_script(manifest, path)?;
            loaded += 1;
        }
        Ok(loaded)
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

    /// Iterate over registered module names in sorted order.
    pub fn names(&self) -> impl Iterator<Item = &str> + '_ {
        self.manifests.keys().map(String::as_str)
    }

    /// Iterate over registered manifests and their module paths.
    pub fn modules(&self) -> impl Iterator<Item = &(ModuleManifest, PathBuf)> + '_ {
        self.manifests.values()
    }
}

/// The runtime seam used by the engine.
///
/// The default build has no runtime; callers receive a descriptive error that
/// names the missing feature instead of a silent success. With the `runtime`
/// feature this returns a runtime with the default script directories
/// (`$NOSK_SCRIPT_DIR`, then `packs/scripts`) loaded.
#[cfg(not(feature = "runtime"))]
pub fn host() -> Result<Box<dyn ScriptHost>> {
    Err(Error::TransportUnavailable(
        "WASM scripting is not compiled into this build (rebuild with \
         --features wasm, which must enable `nosk-wasm/runtime`)"
            .into(),
    ))
}

/// The runtime seam used by the engine.
///
/// With the `runtime` feature this returns a runtime with the default
/// script directories (`$NOSK_SCRIPT_DIR`, then `packs/scripts`) loaded;
/// missing directories are ignored.
#[cfg(feature = "runtime")]
pub fn host() -> Result<Box<dyn ScriptHost>> {
    Ok(Box::new(Runtime::open_default()?))
}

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
                kind: ModuleKind::Detector,
                ..ModuleManifest::default()
            },
            PathBuf::from("banner.wasm"),
        );
        assert_eq!(registry.len(), 1);
        assert!(registry.get("banner").is_some());
        assert!(registry.get("missing").is_none());
        assert_eq!(registry.names().collect::<Vec<_>>(), vec!["banner"]);
        assert_eq!(registry.modules().count(), 1);
    }

    #[test]
    fn module_kind_labels_and_entry_points() {
        assert_eq!(ModuleKind::ProbeBuilder.as_str(), "probe_builder");
        assert_eq!(ModuleKind::Detector.entry_point(), abi::ENTRY_DETECTOR);
        assert_eq!(ModuleKind::Transformer.to_string(), "transformer");
    }

    #[test]
    fn registry_loads_a_directory_of_wat_less_manifests() {
        // Manifests are discovered independently of the runtime, so a listing
        // works in the default (no-wasmtime) build too.
        let dir = std::env::temp_dir().join(format!(
            "nosk-wasm-registry-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        std::fs::write(dir.join("demo.wasm"), b"\0asm").expect("write module");
        std::fs::write(
            dir.join("demo.manifest.toml"),
            r#"
[module]
name = "demo"
kind = "detector"
abi_version = 1
"#,
        )
        .expect("write manifest");
        let mut registry = Registry::new();
        let count = registry.load_dir(&dir).expect("load dir");
        assert_eq!(count, 1);
        let (manifest, path) = registry.get("demo").expect("registered");
        assert_eq!(manifest.kind, ModuleKind::Detector);
        assert_eq!(path, &dir.join("demo.wasm"));
        std::fs::remove_dir_all(&dir).expect("clean temp dir");
    }

    #[test]
    fn load_dir_rejects_a_module_without_a_manifest() {
        let dir = std::env::temp_dir().join(format!(
            "nosk-wasm-registry-missing-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        std::fs::write(dir.join("orphan.wasm"), b"\0asm").expect("write module");
        let mut registry = Registry::new();
        let error = registry.load_dir(&dir).expect_err("must fail");
        assert!(error.to_string().contains("manifest"), "{error}");
        std::fs::remove_dir_all(&dir).expect("clean temp dir");
    }

    #[cfg(not(feature = "runtime"))]
    #[test]
    fn host_is_explicitly_unavailable() {
        let error = match host() {
            Ok(_) => panic!("no runtime should be compiled in"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("WASM"));
    }

    #[test]
    fn manifest_validation_rejects_version_mismatch() {
        let manifest = ModuleManifest {
            name: "old".into(),
            api_version: API_VERSION + 1,
            ..ModuleManifest::default()
        };
        let error = manifest.validate().expect_err("must fail");
        assert!(error.to_string().contains("ABI version"), "{error}");
    }
}
