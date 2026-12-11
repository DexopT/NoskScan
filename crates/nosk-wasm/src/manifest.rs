//! Module manifests: the capability declaration that gates every WASM module.
//!
//! Every `.wasm` module is paired with a TOML sidecar named
//! `<module-stem>.manifest.toml`:
//!
//! ```toml
//! [module]
//! name = "http-title"
//! kind = "detector"          # probe_builder | detector | transformer
//! abi_version = 1
//! description = "Extract the HTML title from an HTTP response"
//! priority = 0               # probe builders: > 100 overrides built-ins
//! sha256 = "..."             # optional: the host refuses a mismatch
//!
//! [capabilities]
//! network = ["tcp"]          # subset of tcp, udp, dns, icmp
//! fs = false                 # alias: filesystem
//! secrets = false
//! intrusive = false
//! max_fuel = 100000000       # optional, instructions
//! max_memory = 67108864      # optional, bytes
//! wall_clock_ms = 5000       # optional, per invocation
//!
//! [author]
//! name = "..."
//! signature = "ed25519:..."  # carried for pack tooling; not verified here
//! ```
//!
//! Capabilities are **deny-by-default**: a missing key means "not granted". A
//! module that imports a host function whose capability it did not declare
//! fails at instantiation with an error naming the capability; it never runs.
//!
//! Unknown keys are rejected (`deny_unknown_fields`) so a typo such as
//! `max_memroy` fails loudly instead of silently keeping the default.

use std::path::{Path, PathBuf};

use nosk_common::{Error, Result};
use serde::{Deserialize, Serialize};

use crate::{
    ModuleKind, ModuleManifest, API_VERSION, DEFAULT_DETECTOR_WALL_CLOCK_MS, DEFAULT_MAX_FUEL,
    DEFAULT_MAX_MEMORY, DEFAULT_PROBE_BUILDER_WALL_CLOCK_MS, DEFAULT_TRANSFORMER_WALL_CLOCK_MS,
    MAX_WALL_CLOCK_MS, MIN_MEMORY_BYTES,
};

/// File suffix of a module manifest sidecar.
pub const MANIFEST_SUFFIX: &str = ".manifest.toml";

/// A network capability a module manifest can grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkCapability {
    /// Outbound TCP connections.
    Tcp,
    /// Outbound UDP datagrams.
    Udp,
    /// DNS resolution.
    Dns,
    /// ICMP probes.
    Icmp,
}

impl NetworkCapability {
    /// Return the lowercase name used in manifests and error messages.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Dns => "dns",
            Self::Icmp => "icmp",
        }
    }
}

/// Capabilities and resource budgets granted to one module.
///
/// The `Default` implementation grants nothing: every boolean is `false` and
/// every list is empty. Budget fields fall back to the crate defaults.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Capabilities {
    /// Network capabilities the module may use.
    pub network: Vec<NetworkCapability>,
    /// Whether the module may read files. `filesystem` is accepted as an alias.
    #[serde(alias = "filesystem")]
    pub fs: bool,
    /// Whether the module may read pack secrets. Reserved for a later release.
    pub secrets: bool,
    /// Whether the module performs intrusive actions. Declarative only.
    pub intrusive: bool,
    /// Per-invocation instruction budget, in wasmtime fuel units.
    pub max_fuel: Option<u64>,
    /// Per-invocation linear-memory budget, in bytes.
    pub max_memory: Option<u64>,
    /// Per-invocation wall-clock budget, in milliseconds.
    pub wall_clock_ms: Option<u64>,
}

impl Capabilities {
    /// Return `true` when `capability` is declared.
    pub fn allows_network(&self, capability: NetworkCapability) -> bool {
        self.network.contains(&capability)
    }

    /// Effective fuel budget for an invocation.
    pub fn fuel_limit(&self) -> u64 {
        self.max_fuel.unwrap_or(DEFAULT_MAX_FUEL).max(1)
    }

    /// Effective linear-memory budget for an invocation.
    pub fn memory_limit(&self) -> u64 {
        self.max_memory
            .unwrap_or(DEFAULT_MAX_MEMORY)
            .clamp(MIN_MEMORY_BYTES, u64::from(u32::MAX))
    }

    /// Effective wall-clock budget for a module of `kind`.
    pub fn wall_clock_limit(&self, kind: ModuleKind) -> std::time::Duration {
        let default_ms = match kind {
            ModuleKind::ProbeBuilder => DEFAULT_PROBE_BUILDER_WALL_CLOCK_MS,
            ModuleKind::Detector => DEFAULT_DETECTOR_WALL_CLOCK_MS,
            ModuleKind::Transformer => DEFAULT_TRANSFORMER_WALL_CLOCK_MS,
        };
        let millis = self
            .wall_clock_ms
            .unwrap_or(default_ms)
            .clamp(1, MAX_WALL_CLOCK_MS);
        std::time::Duration::from_millis(millis)
    }

    /// Validate that the declared budgets are inside the supported bounds.
    pub fn validate(&self) -> Result<()> {
        if let Some(fuel) = self.max_fuel {
            if fuel == 0 {
                return Err(Error::Wasm(
                    "manifest capability `max_fuel` must be greater than zero".into(),
                ));
            }
        }
        if let Some(memory) = self.max_memory {
            if memory < MIN_MEMORY_BYTES {
                return Err(Error::Wasm(format!(
                    "manifest capability `max_memory` must be at least {MIN_MEMORY_BYTES} bytes (one wasm page)"
                )));
            }
        }
        if let Some(wall_clock) = self.wall_clock_ms {
            if wall_clock == 0 || wall_clock > MAX_WALL_CLOCK_MS {
                return Err(Error::Wasm(format!(
                    "manifest capability `wall_clock_ms` must be in 1..={MAX_WALL_CLOCK_MS}"
                )));
            }
        }
        Ok(())
    }
}

/// The `[module]` table of a manifest.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleSection {
    /// Module name used by `--script` and the registry.
    pub name: String,
    /// Module kind, which selects the entry point and the seam.
    pub kind: ModuleKind,
    /// ABI version the module was built against. Defaults to [`API_VERSION`].
    #[serde(default = "current_api_version")]
    pub abi_version: u32,
    /// Human-readable description.
    #[serde(default)]
    pub description: String,
    /// Probe-builder priority. Values above `100` override built-in probes.
    #[serde(default)]
    pub priority: u16,
    /// Optional SHA-256 of the module bytes, lowercase hex. Verified when set.
    #[serde(default)]
    pub sha256: Option<String>,
}

const fn current_api_version() -> u32 {
    API_VERSION
}

/// The `[author]` table of a manifest.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Author {
    /// Author name.
    pub name: String,
    /// Pack signature, such as `ed25519:...`. Carried, not verified here.
    pub signature: String,
}

/// A parsed module manifest sidecar.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptManifest {
    /// The `[module]` table.
    pub module: ModuleSection,
    /// The `[capabilities]` table. Missing means no capabilities.
    #[serde(default)]
    pub capabilities: Capabilities,
    /// The `[author]` table, when present.
    #[serde(default)]
    pub author: Option<Author>,
}

impl ScriptManifest {
    /// Parse a manifest from TOML text.
    pub fn from_toml_str(text: &str) -> Result<Self> {
        let manifest: Self = toml::from_str(text)
            .map_err(|error| Error::Wasm(format!("cannot parse module manifest: {error}")))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Read and parse a manifest file.
    pub fn from_path(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|error| {
            Error::Wasm(format!(
                "cannot read module manifest {}: {error}",
                path.display()
            ))
        })?;
        let manifest = Self::from_toml_str(&text)
            .map_err(|error| Error::Wasm(format!("{}: {error}", path.display())))?;
        Ok(manifest)
    }

    /// Read the sidecar manifest belonging to `module_path`.
    pub fn from_sidecar(module_path: &Path) -> Result<Self> {
        let path = manifest_path_for(module_path);
        Self::from_path(&path)
    }

    /// Validate ABI version, name, kind-specific fields, and budgets.
    pub fn validate(&self) -> Result<()> {
        if self.module.name.trim().is_empty() {
            return Err(Error::Wasm(
                "manifest [module] name must not be empty".into(),
            ));
        }
        if self.module.abi_version != API_VERSION {
            return Err(Error::Wasm(format!(
                "module '{}' targets ABI version {} but this runtime implements {API_VERSION}",
                self.module.name, self.module.abi_version
            )));
        }
        self.capabilities.validate()?;
        Ok(())
    }

    /// Convert the parsed sidecar into the host-side [`ModuleManifest`].
    pub fn to_module_manifest(&self) -> ModuleManifest {
        ModuleManifest {
            name: self.module.name.clone(),
            api_version: self.module.abi_version,
            sha256: self.module.sha256.clone().unwrap_or_default(),
            description: self.module.description.clone(),
            kind: self.module.kind,
            priority: self.module.priority,
            capabilities: self.capabilities.clone(),
            author: self.author.clone(),
        }
    }

    /// Convert the parsed sidecar into the host-side [`ModuleManifest`].
    pub fn into_module_manifest(self) -> ModuleManifest {
        ModuleManifest {
            name: self.module.name,
            api_version: self.module.abi_version,
            sha256: self.module.sha256.unwrap_or_default(),
            description: self.module.description,
            kind: self.module.kind,
            priority: self.module.priority,
            capabilities: self.capabilities,
            author: self.author,
        }
    }
}

/// Return the sidecar manifest path belonging to `module_path`.
///
/// `packs/scripts/http-title.wasm` maps to
/// `packs/scripts/http-title.manifest.toml`.
pub fn manifest_path_for(module_path: &Path) -> PathBuf {
    let stem = module_path
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| "module".to_string());
    module_path.with_file_name(format!("{stem}{MANIFEST_SUFFIX}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DETECTOR: &str = r#"
[module]
name = "http-title"
kind = "detector"
abi_version = 1
description = "extract title"

[capabilities]
network = ["tcp"]
fs = false
max_fuel = 1000
max_memory = 131072
wall_clock_ms = 250

[author]
name = "Nosk"
signature = "ed25519:00"
"#;

    #[test]
    fn parses_a_detector_manifest() {
        let manifest = ScriptManifest::from_toml_str(DETECTOR).expect("parse");
        assert_eq!(manifest.module.name, "http-title");
        assert_eq!(manifest.module.kind, ModuleKind::Detector);
        assert_eq!(manifest.module.abi_version, API_VERSION);
        assert!(manifest.capabilities.allows_network(NetworkCapability::Tcp));
        assert!(!manifest.capabilities.fs);
        assert_eq!(manifest.capabilities.fuel_limit(), 1000);
        assert_eq!(manifest.capabilities.memory_limit(), 131_072);
        assert_eq!(
            manifest.capabilities.wall_clock_limit(ModuleKind::Detector),
            std::time::Duration::from_millis(250)
        );
        let summary = manifest.to_module_manifest();
        assert_eq!(summary.name, "http-title");
        assert_eq!(summary.kind, ModuleKind::Detector);
        assert_eq!(summary.priority, 0);
    }

    #[test]
    fn capabilities_are_deny_by_default() {
        let manifest = ScriptManifest::from_toml_str(
            r#"
[module]
name = "empty"
kind = "detector"
abi_version = 1
"#,
        )
        .expect("parse");
        assert!(manifest.capabilities.network.is_empty());
        assert!(!manifest.capabilities.fs);
        assert!(!manifest.capabilities.secrets);
        assert_eq!(manifest.capabilities.fuel_limit(), DEFAULT_MAX_FUEL);
        assert_eq!(manifest.capabilities.memory_limit(), DEFAULT_MAX_MEMORY);
    }

    #[test]
    fn filesystem_alias_is_accepted() {
        let manifest = ScriptManifest::from_toml_str(
            r#"
[module]
name = "fs"
kind = "transformer"
abi_version = 1

[capabilities]
filesystem = true
"#,
        )
        .expect("parse");
        assert!(manifest.capabilities.fs);
    }

    #[test]
    fn rejects_wrong_abi_version() {
        let error = ScriptManifest::from_toml_str(
            r#"
[module]
name = "old"
kind = "detector"
abi_version = 99
"#,
        )
        .expect_err("must reject");
        let text = error.to_string();
        assert!(text.contains("ABI version"), "{text}");
    }

    #[test]
    fn rejects_unknown_keys() {
        let error = ScriptManifest::from_toml_str(
            r#"
[module]
name = "typo"
kind = "detector"
abi_version = 1

[capabilities]
max_memroy = 1
"#,
        )
        .expect_err("must reject");
        assert!(error.to_string().contains("parse"), "{error}");
    }

    #[test]
    fn rejects_out_of_range_budgets() {
        let error = ScriptManifest::from_toml_str(
            r#"
[module]
name = "big"
kind = "detector"
abi_version = 1

[capabilities]
wall_clock_ms = 120000
"#,
        )
        .expect_err("must reject");
        assert!(error.to_string().contains("wall_clock_ms"), "{error}");

        let error = ScriptManifest::from_toml_str(
            r#"
[module]
name = "small"
kind = "detector"
abi_version = 1

[capabilities]
max_memory = 1024
"#,
        )
        .expect_err("must reject");
        assert!(error.to_string().contains("max_memory"), "{error}");
    }

    #[test]
    fn sidecar_path_uses_the_stem() {
        assert_eq!(
            manifest_path_for(Path::new("packs/scripts/http-title.wasm")),
            PathBuf::from("packs/scripts/http-title.manifest.toml")
        );
        assert_eq!(
            manifest_path_for(Path::new("examples/wasm/syn-payload.wat")),
            PathBuf::from("examples/wasm/syn-payload.manifest.toml")
        );
    }
}
