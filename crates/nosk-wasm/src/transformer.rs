//! Output-transformer seam: a module rewrites a host result before reporting.
//!
//! Transformers run after merge and before the output sinks, which makes them
//! the right place to redact private addresses, anonymise banners, or attach
//! normalised service names. A transformer never receives the mutable scan
//! state: it sees a read-only [`HostResult`] view and returns a field-level
//! patch that the host applies.
//!
//! Wire format: the input document is a serialized
//! [`TransformInput`]; the output document is a
//! serialized [`TransformOutput`]:
//!
//! ```json
//! {"fields":{"addr":"0.0.0.0","hostname":"redacted"}}
//! ```
//!
//! Only the named fields change; everything else is preserved.

use nosk_common::MacAddr;
use nosk_common::{Error, Result};
use nosk_core::result::{HostResult, Service};

use crate::abi;
use crate::host::{LoadedModule, Runtime};
use crate::{FieldPatch, TransformInput, TransformOutput, TransformPort};

/// A transformer module bound to the runtime that will execute it.
///
/// Create one with [`Runtime::transformer`], which refuses a module whose
/// manifest kind is not `transformer`.
pub struct Transformer<'a> {
    runtime: &'a Runtime,
    module: &'a LoadedModule,
}

impl std::fmt::Debug for Transformer<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transformer")
            .field("module", &self.name())
            .finish_non_exhaustive()
    }
}

impl<'a> Transformer<'a> {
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

    /// Run the transformer and return the patched host result.
    ///
    /// The input is cloned, so a module can never mutate scan state in place; a
    /// malformed patch is an error rather than a partially applied result.
    pub fn transform(&self, host: &HostResult) -> Result<HostResult> {
        let input = TransformInput::from_host(host);
        let encoded = serde_json::to_vec(&input)
            .map_err(|error| Error::Wasm(format!("cannot encode transformer input: {error}")))?;
        let output =
            self.runtime
                .invoke(self.module, abi::ENTRY_TRANSFORMER, encoded, Vec::new())?;
        let mut transformed = host.clone();
        let Some(bytes) = output else {
            return Ok(transformed);
        };
        if bytes.is_empty() {
            return Ok(transformed);
        }
        let output: TransformOutput = serde_json::from_slice(&bytes).map_err(|error| {
            Error::Wasm(format!(
                "module '{}' emitted an invalid transformer document: {error}",
                self.name()
            ))
        })?;
        apply_patch(&mut transformed, output.fields)
            .map_err(|error| Error::Wasm(format!("module '{}': {error}", self.name())))?;
        Ok(transformed)
    }
}

impl TransformInput {
    /// Build the ABI transformer input from a real host result.
    pub fn from_host(host: &HostResult) -> Self {
        Self {
            addr: host.addr.to_string(),
            mac: host.mac.map(|mac| mac.to_string()),
            state: host.state.as_str().to_string(),
            hostname: host.hostname.clone(),
            os: host.os.as_ref().map(|os| os.name.clone()),
            ports: host
                .ports
                .iter()
                .map(|port| TransformPort {
                    port: port.port,
                    proto: port.proto.name().to_string(),
                    state: port.state.as_str().to_string(),
                    service: port.service.as_ref().map(|service| service.name.clone()),
                    banner: port
                        .service
                        .as_ref()
                        .and_then(|service| service.banner.clone()),
                })
                .collect(),
            findings: host
                .scripts
                .iter()
                .map(|finding| crate::FindingRecord {
                    kind: finding.kind.clone(),
                    name: finding.name.clone(),
                    output: finding.output.clone(),
                    cve: finding.cve.clone(),
                    severity: finding.severity.clone(),
                })
                .collect(),
            args: std::collections::BTreeMap::new(),
        }
    }
}

fn apply_patch(host: &mut HostResult, patch: FieldPatch) -> Result<(), String> {
    if let Some(addr) = patch.addr {
        host.addr = addr
            .parse()
            .map_err(|_| format!("transformer returned an invalid host address '{addr}'"))?;
    }
    if let Some(mac) = patch.mac {
        host.mac = Some(parse_mac(&mac)?);
    }
    if let Some(hostname) = patch.hostname {
        host.hostname = Some(hostname);
    }
    for port_patch in patch.ports {
        apply_port_patch(host, &port_patch);
    }
    Ok(())
}

fn apply_port_patch(host: &mut HostResult, patch: &crate::PortPatch) {
    let Some(port) = host
        .ports
        .iter_mut()
        .find(|port| port.port == patch.port && port.proto.name() == patch.proto)
    else {
        return;
    };
    let service = port.service.get_or_insert_with(Service::default);
    if let Some(name) = &patch.service {
        service.name = name.clone();
    }
    if let Some(banner) = &patch.banner {
        service.banner = Some(banner.clone());
    }
}

fn parse_mac(text: &str) -> Result<MacAddr, String> {
    let octets: Vec<&str> = text.split([':', '-']).collect();
    if octets.len() != 6 {
        return Err(format!(
            "transformer returned an invalid MAC address '{text}'"
        ));
    }
    let mut bytes = [0u8; 6];
    for (index, octet) in octets.iter().enumerate() {
        bytes[index] = u8::from_str_radix(octet, 16)
            .map_err(|_| format!("transformer returned an invalid MAC address '{text}'"))?;
    }
    Ok(MacAddr(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nosk_common::{HostState, PortState, Protocol};

    #[test]
    fn transform_input_mirrors_a_host_result() {
        let mut host = HostResult::new("192.0.2.10".parse().expect("address"), HostState::Up);
        host.hostname = Some("example.test".to_string());
        let input = TransformInput::from_host(&host);
        assert_eq!(input.addr, "192.0.2.10");
        assert_eq!(input.state, "up");
        assert_eq!(input.hostname.as_deref(), Some("example.test"));
        assert!(input.ports.is_empty());
    }

    #[test]
    fn applies_field_and_port_patches() {
        let mut host = HostResult::new("192.0.2.10".parse().expect("address"), HostState::Up);
        let mut port = nosk_core::result::PortResult {
            port: 80,
            proto: Protocol::Tcp,
            state: PortState::Open,
            service: Some(Service {
                name: "http".into(),
                ..Service::default()
            }),
            rtt: None,
            evidence: nosk_core::ResponseEvidence::timeout("test", std::time::Duration::ZERO),
            provenance: nosk_core::result::Provenance::Enriched {
                provider: "test".into(),
            },
        };
        host.upsert_port(port.clone());
        port.port = 443;
        host.upsert_port(port);

        apply_patch(
            &mut host,
            FieldPatch {
                addr: Some("0.0.0.0".into()),
                mac: Some("02:00:5a:1b:2c:3d".into()),
                hostname: Some("redacted".into()),
                ports: vec![crate::PortPatch {
                    port: 80,
                    proto: "tcp".into(),
                    service: Some("web".into()),
                    banner: Some("[redacted]".into()),
                }],
            },
        )
        .expect("patch applies");

        assert_eq!(host.addr.to_string(), "0.0.0.0");
        assert!(host.mac.is_some());
        assert_eq!(host.hostname.as_deref(), Some("redacted"));
        let patched = host
            .ports
            .iter()
            .find(|port| port.port == 80)
            .expect("port");
        assert_eq!(
            patched.service.as_ref().map(|s| s.name.as_str()),
            Some("web")
        );
        assert_eq!(
            patched.service.as_ref().and_then(|s| s.banner.as_deref()),
            Some("[redacted]")
        );
    }

    #[test]
    fn rejects_an_invalid_address_patch() {
        let mut host = HostResult::new("192.0.2.10".parse().expect("address"), HostState::Up);
        let error = apply_patch(
            &mut host,
            FieldPatch {
                addr: Some("not-an-address".into()),
                ..FieldPatch::default()
            },
        )
        .expect_err("must reject");
        assert!(error.contains("invalid host address"), "{error}");
    }
}
