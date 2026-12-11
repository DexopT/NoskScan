//! Probe-builder seam: a module may replace the bytes a probe carries.
//!
//! The planner consults builders in priority order. Built-in probes always win
//! unless the manifest declares [`priority`](crate::ModuleManifest::priority)
//! above [`PRIORITY_OVERRIDE_THRESHOLD`]; that dispatch rule is exposed as
//! [`ProbeBuilder::overrides_builtins`]. The builder itself is pure: it returns
//! bytes and flags, and the engine decides where they go.
//!
//! Wire format: the input document is a serialized [`ProbeContext`] and the
//! output document is either `null` (decline) or a serialized
//! [`ProbePayload`]:
//!
//! ```json
//! {"bytes":[71,69,84,32,47,32,72,84,84,80,47,49,46,48,13,10,13,10],"flags":1}
//! ```
//!
//! `flags` bit 0 ([`PROBE_FLAG_REPLACE_DEFAULT`](crate::abi::PROBE_FLAG_REPLACE_DEFAULT))
//! replaces the built-in payload; bit 1 appends to it.

use nosk_common::{Error, Result};

use crate::abi;
use crate::host::{LoadedModule, Runtime};
use crate::{ProbeContext, ProbePayload, PRIORITY_OVERRIDE_THRESHOLD};

/// A probe-builder module bound to the runtime that will execute it.
///
/// Create one with [`Runtime::probe_builder`], which refuses a module whose
/// manifest kind is not `probe_builder`.
pub struct ProbeBuilder<'a> {
    runtime: &'a Runtime,
    module: &'a LoadedModule,
}

impl std::fmt::Debug for ProbeBuilder<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProbeBuilder")
            .field("module", &self.name())
            .finish_non_exhaustive()
    }
}

impl<'a> ProbeBuilder<'a> {
    pub(crate) fn new(runtime: &'a Runtime, module: &'a LoadedModule) -> Self {
        Self { runtime, module }
    }

    /// Return the module name.
    pub fn name(&self) -> &str {
        self.module.name()
    }

    /// Return the declared priority.
    pub fn priority(&self) -> u16 {
        self.module.priority()
    }

    /// Return `true` when the module may override built-in probes.
    pub fn overrides_builtins(&self) -> bool {
        self.priority() > PRIORITY_OVERRIDE_THRESHOLD
    }

    /// Return the compiled module backing this seam.
    pub fn module(&self) -> &LoadedModule {
        self.module
    }

    /// Ask the module to build a payload for `context`.
    ///
    /// Returns `Ok(None)` when the module declines (no output or `null`),
    /// meaning the built-in payload should be used.
    pub fn build(&self, context: &ProbeContext) -> Result<Option<ProbePayload>> {
        let input = serde_json::to_vec(context)
            .map_err(|error| Error::Wasm(format!("cannot encode probe input: {error}")))?;
        let output =
            self.runtime
                .invoke(self.module, abi::ENTRY_PROBE_BUILDER, input, Vec::new())?;
        let Some(bytes) = output else {
            return Ok(None);
        };
        if bytes.is_empty() {
            return Ok(None);
        }
        let payload: Option<ProbePayload> = serde_json::from_slice(&bytes).map_err(|error| {
            Error::Wasm(format!(
                "module '{}' emitted an invalid probe payload: {error}",
                self.name()
            ))
        })?;
        Ok(payload.filter(|payload| !payload.bytes.is_empty()))
    }
}
