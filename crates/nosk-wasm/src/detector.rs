//! Detector seam: a module inspects one port result and emits findings.
//!
//! Wire format: the input document is a serialized
//! [`DetectorInput`] built from the real
//! [`PortResult`]; the raw response bytes are
//! also available through `nosk_banner` so a module can scan them without
//! parsing JSON. The output document is a serialized
//! [`DetectorOutput`]:
//!
//! ```json
//! {"findings":[{"kind":"info","name":"http-title","output":"Hello","cve":null,"severity":null}]}
//! ```
//!
//! The host maps every record onto
//! [`ScriptFinding`].

use std::collections::BTreeMap;
use std::net::IpAddr;

use nosk_common::{Error, Result};
use nosk_core::result::{PortResult, ScriptFinding};

use crate::abi;
use crate::host::{LoadedModule, Runtime};
use crate::{DetectorInput, DetectorOutput, DetectorService, FindingRecord};

/// A detector module bound to the runtime that will execute it.
///
/// Create one with [`Runtime::detector`], which refuses a module whose manifest
/// kind is not `detector`.
pub struct Detector<'a> {
    runtime: &'a Runtime,
    module: &'a LoadedModule,
}

impl std::fmt::Debug for Detector<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Detector")
            .field("module", &self.name())
            .finish_non_exhaustive()
    }
}

impl<'a> Detector<'a> {
    pub(crate) fn new(runtime: &'a Runtime, module: &'a LoadedModule) -> Self {
        Self { runtime, module }
    }

    /// Return the module name.
    pub fn name(&self) -> &str {
        self.module.name()
    }

    /// Return the compiled module backing this seam.
    pub fn module(&self) -> &LoadedModule {
        self.module
    }

    /// Run the detector against one port and return its findings.
    pub fn detect(&self, host: IpAddr, port: &PortResult) -> Result<Vec<ScriptFinding>> {
        Ok(self
            .detect_records(host, port)?
            .into_iter()
            .map(ScriptFinding::from)
            .collect())
    }

    /// Run the detector against one port and return raw ABI finding records.
    pub fn detect_records(&self, host: IpAddr, port: &PortResult) -> Result<Vec<FindingRecord>> {
        let input = DetectorInput::from_port(host, port);
        let encoded = serde_json::to_vec(&input)
            .map_err(|error| Error::Wasm(format!("cannot encode detector input: {error}")))?;
        let banner = banner_bytes(port);
        let output = self
            .runtime
            .invoke(self.module, abi::ENTRY_DETECTOR, encoded, banner)?;
        let Some(bytes) = output else {
            return Ok(Vec::new());
        };
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        let output: DetectorOutput = serde_json::from_slice(&bytes).map_err(|error| {
            Error::Wasm(format!(
                "module '{}' emitted an invalid detector document: {error}",
                self.name()
            ))
        })?;
        Ok(output.findings)
    }
}

impl DetectorInput {
    /// Build the ABI detector input from a real port result.
    pub fn from_port(host: IpAddr, port: &PortResult) -> Self {
        Self {
            host: host.to_string(),
            port: port.port,
            proto: port.proto.name().to_string(),
            state: port.state.as_str().to_string(),
            service: port.service.as_ref().map(|service| DetectorService {
                name: service.name.clone(),
                product: service.product.clone(),
                version: service.version.clone(),
                banner: service.banner.clone(),
                confidence: service.confidence,
            }),
            banner: banner_string(port),
            args: BTreeMap::new(),
        }
    }
}

fn banner_bytes(port: &PortResult) -> Vec<u8> {
    if !port.evidence.raw.is_empty() {
        return port.evidence.raw.clone();
    }
    port.service
        .as_ref()
        .and_then(|service| service.banner.as_ref())
        .map(|banner| banner.as_bytes().to_vec())
        .unwrap_or_default()
}

fn banner_string(port: &PortResult) -> Option<String> {
    let bytes = banner_bytes(port);
    if bytes.is_empty() {
        None
    } else {
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }
}
