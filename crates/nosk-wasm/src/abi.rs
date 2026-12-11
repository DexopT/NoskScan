//! Wire-level ABI shared by the host and guest WASM modules.
//!
//! Guest modules are plain `wasm32` modules with a single exported `memory`
//! plus one exported entry point whose name depends on the module kind:
//!
//! | kind | entry point | guest signature |
//! |------|-------------|-----------------|
//! | [`ModuleKind::ProbeBuilder`](crate::ModuleKind::ProbeBuilder) | [`ENTRY_PROBE_BUILDER`] | `() -> i32` |
//! | [`ModuleKind::Detector`](crate::ModuleKind::Detector) | [`ENTRY_DETECTOR`] | `() -> i32` |
//! | [`ModuleKind::Transformer`](crate::ModuleKind::Transformer) | [`ENTRY_TRANSFORMER`] | `() -> i32` |
//!
//! The entry point returns `0` on success or a negative status. Input and
//! output are JSON documents exchanged through the host functions below. The
//! host writes the invocation input into guest memory at a guest-provided
//! pointer, and the guest publishes its result with [`HOST_EMIT`]; the encoder
//! for each document is defined by the `*Input` / `*Output` types in this
//! module.
//!
//! # Host functions
//!
//! Always available (no capability required):
//!
//! | import | signature | behaviour |
//! |--------|-----------|-----------|
//! | [`HOST_ABI_VERSION`] | `() -> i32` | returns [`API_VERSION`](crate::API_VERSION) |
//! | [`HOST_INPUT_LEN`] | `() -> i32` | byte length of the current input document |
//! | [`HOST_INPUT`] | `(ptr: i32) -> i32` | copies the input document to `ptr`, returns bytes copied |
//! | [`HOST_BANNER_LEN`] | `() -> i32` | byte length of the captured banner (detectors) |
//! | [`HOST_BANNER`] | `(ptr: i32) -> i32` | copies the raw banner bytes to `ptr`, returns bytes copied |
//! | [`HOST_EMIT`] | `(ptr: i32, len: i32) -> i32` | publishes the JSON result document |
//! | [`HOST_LOG`] | `(level: i32, ptr: i32, len: i32)` | emits a host log line |
//!
//! Capability-gated: the function is only declared to the linker when the
//! module manifest grants the matching capability, so importing it without the
//! grant fails at instantiation with an error naming the capability.
//!
//! | import | signature | required capability |
//! |--------|-----------|---------------------|
//! | [`HOST_TCP_CONNECT`] | `(host_ptr, host_len, port, tls) -> i32` | `network = ["tcp"]` |
//! | [`HOST_UDP_SEND`] | `(host_ptr, host_len, port, data_ptr, data_len) -> i32` | `network = ["udp"]` |
//! | [`HOST_DNS_LOOKUP`] | `(name_ptr, name_len) -> i32` | `network = ["dns"]` |
//! | [`HOST_FS_READ`] | `(path_ptr, path_len, buf_ptr, buf_len) -> i32` | `fs = true` |
//!
//! The capability-gated functions reserve the ABI for engine-owned network and
//! filesystem access. They are audited and return
//! [`NOSK_ERR_UNSUPPORTED`] in this release: the scanner engine, not a script,
//! owns transport I/O and filesystem access. Capability enforcement (the part
//! that safety depends on) is real and happens at instantiation.
//!
//! # Errors and limits
//!
//! A guest that returns a non-zero status, emits malformed JSON, exceeds the
//! output budget, runs out of fuel, hits the wall-clock deadline, or grows
//! memory past the manifest budget fails the invocation with a descriptive
//! [`Error::Wasm`](nosk_common::Error::Wasm) error. Defaults are
//! [`DEFAULT_MAX_FUEL`], [`DEFAULT_MAX_MEMORY`],
//! [`DEFAULT_DETECTOR_WALL_CLOCK_MS`] and
//! [`DEFAULT_PROBE_BUILDER_WALL_CLOCK_MS`].

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Host import module name for every function in this ABI.
pub const HOST_MODULE: &str = "nosk";

/// Guest export name of a probe-builder entry point.
pub const ENTRY_PROBE_BUILDER: &str = "build";

/// Guest export name of a detector entry point.
pub const ENTRY_DETECTOR: &str = "detect";

/// Guest export name of a transformer entry point.
pub const ENTRY_TRANSFORMER: &str = "transform";

/// Host function returning the ABI version implemented by the host.
pub const HOST_ABI_VERSION: &str = "nosk_abi_version";
/// Host function returning the length of the JSON input document.
pub const HOST_INPUT_LEN: &str = "nosk_input_len";
/// Host function copying the JSON input document into guest memory.
pub const HOST_INPUT: &str = "nosk_input";
/// Host function returning the length of the captured banner bytes.
pub const HOST_BANNER_LEN: &str = "nosk_banner_len";
/// Host function copying the captured banner bytes into guest memory.
pub const HOST_BANNER: &str = "nosk_banner";
/// Host function publishing the JSON result document.
pub const HOST_EMIT: &str = "nosk_emit";
/// Host function emitting a log line.
pub const HOST_LOG: &str = "nosk_log";
/// Host function opening a TCP connection. Requires `network = ["tcp"]`.
pub const HOST_TCP_CONNECT: &str = "nosk_tcp_connect";
/// Host function sending a UDP datagram. Requires `network = ["udp"]`.
pub const HOST_UDP_SEND: &str = "nosk_udp_send";
/// Host function resolving a DNS name. Requires `network = ["dns"]`.
pub const HOST_DNS_LOOKUP: &str = "nosk_dns_lookup";
/// Host function reading a file. Requires `fs = true`.
pub const HOST_FS_READ: &str = "nosk_fs_read";

/// Success status returned by a guest entry point or host function.
pub const NOSK_OK: i32 = 0;
/// Generic failure status returned by a host function.
pub const NOSK_ERR: i32 = -1;
/// The guest requested an operation its manifest does not grant.
///
/// Correctly enforced runtimes never return this from a gated import: the
/// module fails at instantiation instead.
pub const NOSK_ERR_DENIED: i32 = -2;
/// The requested operation is reserved but not implemented by this runtime.
pub const NOSK_ERR_UNSUPPORTED: i32 = -3;

/// Probe payload flag: the returned bytes replace the built-in payload.
pub const PROBE_FLAG_REPLACE_DEFAULT: u16 = 1 << 0;
/// Probe payload flag: the returned bytes are appended to the built-in payload.
pub const PROBE_FLAG_APPEND: u16 = 1 << 1;

/// Default per-invocation instruction budget (100 million fuel units).
pub const DEFAULT_MAX_FUEL: u64 = 100_000_000;
/// Default per-invocation linear-memory budget (64 MiB).
pub const DEFAULT_MAX_MEMORY: u64 = 64 * 1024 * 1024;
/// Default detector wall-clock budget (5 seconds).
pub const DEFAULT_DETECTOR_WALL_CLOCK_MS: u64 = 5_000;
/// Default probe-builder wall-clock budget (30 seconds).
pub const DEFAULT_PROBE_BUILDER_WALL_CLOCK_MS: u64 = 30_000;
/// Default transformer wall-clock budget (5 seconds).
pub const DEFAULT_TRANSFORMER_WALL_CLOCK_MS: u64 = 5_000;
/// Upper bound a manifest may request for any wall-clock budget (60 seconds).
pub const MAX_WALL_CLOCK_MS: u64 = 60_000;
/// Smallest linear-memory budget a manifest may request (one wasm page).
pub const MIN_MEMORY_BYTES: u64 = 64 * 1024;
/// Largest JSON document a guest may publish in one invocation (4 MiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// Context handed to a probe builder before a probe is sent.
///
/// This is the JSON input document for [`ENTRY_PROBE_BUILDER`]. It is
/// intentionally transport-agnostic: the script produces bytes and flags, and
/// the engine decides where they go.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProbeContext {
    /// Target address in canonical text form.
    pub host: String,
    /// Target port.
    pub port: u16,
    /// Protocol name: `tcp`, `udp`, `sctp`, `icmp`, or `ip`.
    pub proto: String,
    /// Scan technique name, such as `syn` or `udp`.
    pub technique: String,
    /// 1-based attempt number for this target and port.
    pub attempt: u8,
    /// Script arguments supplied on the command line.
    pub args: BTreeMap<String, String>,
}

/// Bytes and flags returned by a probe builder.
///
/// This is the JSON output document for [`ENTRY_PROBE_BUILDER`]. An empty
/// document or literal `null` means "decline"; the built-in probe wins.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProbePayload {
    /// Raw payload bytes. Serialized as a JSON array of integers so a
    /// hand-written module can emit it without a JSON encoder.
    pub bytes: Vec<u8>,
    /// Bit set from the `PROBE_FLAG_*` constants.
    pub flags: u16,
}

impl ProbePayload {
    /// Build a payload from bytes and flags.
    pub fn new(bytes: impl Into<Vec<u8>>, flags: u16) -> Self {
        Self {
            bytes: bytes.into(),
            flags,
        }
    }

    /// Return `true` when the payload replaces the built-in one.
    pub const fn replaces_default(&self) -> bool {
        self.flags & PROBE_FLAG_REPLACE_DEFAULT != 0
    }

    /// Return `true` when the payload is appended to the built-in one.
    pub const fn appends(&self) -> bool {
        self.flags & PROBE_FLAG_APPEND != 0
    }
}

/// One finding emitted by a detector.
///
/// The field set matches
/// [`ScriptFinding`](https://docs.rs/nosk-core/latest/nosk_core/result/struct.ScriptFinding.html)
/// so the host can map detector output directly onto scan results.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FindingRecord {
    /// Finding category, such as `info` or `vuln`.
    pub kind: String,
    /// Detector or script name.
    pub name: String,
    /// Human-readable finding text.
    pub output: String,
    /// Associated CVE identifier, when applicable.
    pub cve: Option<String>,
    /// Severity label, when applicable.
    pub severity: Option<String>,
}

impl FindingRecord {
    /// Build a finding record.
    pub fn new(
        kind: impl Into<String>,
        name: impl Into<String>,
        output: impl Into<String>,
    ) -> Self {
        Self {
            kind: kind.into(),
            name: name.into(),
            output: output.into(),
            cve: None,
            severity: None,
        }
    }
}

/// Detector output document for [`ENTRY_DETECTOR`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DetectorOutput {
    /// Findings produced for the inspected port.
    pub findings: Vec<FindingRecord>,
}

/// Service identification view handed to a detector.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DetectorService {
    /// Canonical service name.
    pub name: String,
    /// Product name, when known.
    pub product: Option<String>,
    /// Product version, when known.
    pub version: Option<String>,
    /// Service banner as lossy UTF-8, when one was captured.
    pub banner: Option<String>,
    /// Confidence in `0..=100`.
    pub confidence: u8,
}

/// Port view handed to a detector.
///
/// This is the JSON input document for [`ENTRY_DETECTOR`]. The raw response
/// bytes are additionally available through [`HOST_BANNER`], which avoids
/// forcing modules to parse a JSON byte array.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DetectorInput {
    /// Host the port belongs to.
    pub host: String,
    /// Port number.
    pub port: u16,
    /// Protocol name.
    pub proto: String,
    /// Port state name, such as `open`.
    pub state: String,
    /// Service identification, when available.
    pub service: Option<DetectorService>,
    /// Captured banner as lossy UTF-8, when available.
    pub banner: Option<String>,
    /// Script arguments supplied on the command line.
    pub args: BTreeMap<String, String>,
}

/// One port entry of a [`TransformInput`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TransformPort {
    /// Port number.
    pub port: u16,
    /// Protocol name.
    pub proto: String,
    /// Port state name.
    pub state: String,
    /// Service name, when identified.
    pub service: Option<String>,
    /// Service banner as lossy UTF-8, when captured.
    pub banner: Option<String>,
}

/// Host view handed to an output transformer.
///
/// This is the JSON input document for [`ENTRY_TRANSFORMER`]. A transformer
/// does not have to reproduce the whole document: it returns a [`FieldPatch`]
/// and the host applies it to the real
/// [`HostResult`](https://docs.rs/nosk-core/latest/nosk_core/result/struct.HostResult.html).
/// The first field is always `addr`, so a hand-written module can inspect
/// private address ranges at a fixed offset.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TransformInput {
    /// Host address.
    pub addr: String,
    /// Hardware address, when known.
    pub mac: Option<String>,
    /// Host state name, such as `up`.
    pub state: String,
    /// Reverse or discovered hostname.
    pub hostname: Option<String>,
    /// Operating-system match name, when known.
    pub os: Option<String>,
    /// Scanned ports.
    pub ports: Vec<TransformPort>,
    /// Script findings attached to the host.
    pub findings: Vec<FindingRecord>,
    /// Script arguments supplied on the command line.
    pub args: BTreeMap<String, String>,
}

/// Field-level replacement returned by a transformer.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FieldPatch {
    /// Replacement host address, if the transformer redacts it.
    pub addr: Option<String>,
    /// Replacement hardware address, if any.
    pub mac: Option<String>,
    /// Replacement hostname, if any.
    pub hostname: Option<String>,
    /// Per-port patches.
    pub ports: Vec<PortPatch>,
}

impl FieldPatch {
    /// Return `true` when the patch changes nothing.
    pub fn is_empty(&self) -> bool {
        self.addr.is_none()
            && self.mac.is_none()
            && self.hostname.is_none()
            && self.ports.is_empty()
    }
}

/// Patch for one already-scanned port.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PortPatch {
    /// Port number the patch applies to.
    pub port: u16,
    /// Protocol name the patch applies to.
    pub proto: String,
    /// Replacement service name, if any.
    pub service: Option<String>,
    /// Replacement banner, if any.
    pub banner: Option<String>,
}

/// Transformer output document for [`ENTRY_TRANSFORMER`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TransformOutput {
    /// Field-level replacement applied to the host result.
    pub fields: FieldPatch,
}

#[cfg(feature = "runtime")]
impl From<FindingRecord> for nosk_core::result::ScriptFinding {
    fn from(record: FindingRecord) -> Self {
        Self {
            kind: record.kind,
            name: record.name,
            output: record.output,
            cve: record.cve,
            severity: record.severity,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_payload_flags() {
        let payload = ProbePayload::new(
            b"GET / HTTP/1.0\r\n\r\n".to_vec(),
            PROBE_FLAG_REPLACE_DEFAULT,
        );
        assert!(payload.replaces_default());
        assert!(!payload.appends());
        assert_eq!(payload.bytes.len(), 18);
    }

    #[test]
    fn detector_output_round_trips() {
        let output = DetectorOutput {
            findings: vec![FindingRecord::new("info", "http-title", "Hello")],
        };
        let json = serde_json::to_string(&output).expect("serialize");
        let parsed: DetectorOutput = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.findings[0].name, "http-title");
        assert_eq!(parsed.findings[0].output, "Hello");
        assert!(parsed.findings[0].cve.is_none());
    }

    #[test]
    fn transformer_accepts_empty_patch() {
        let parsed: TransformOutput = serde_json::from_str(r#"{"fields":{}}"#).expect("parse");
        assert!(parsed.fields.is_empty());
        let parsed: TransformOutput = serde_json::from_str("{}").expect("parse default");
        assert!(parsed.fields.is_empty());
    }

    #[test]
    fn defaults_are_documented_values() {
        assert_eq!(DEFAULT_MAX_FUEL, 100_000_000);
        assert_eq!(DEFAULT_MAX_MEMORY, 64 * 1024 * 1024);
        assert_eq!(DEFAULT_DETECTOR_WALL_CLOCK_MS, 5_000);
        assert_eq!(DEFAULT_PROBE_BUILDER_WALL_CLOCK_MS, 30_000);
    }
}
