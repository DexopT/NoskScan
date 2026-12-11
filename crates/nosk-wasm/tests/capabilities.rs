//! Capability, budget, and ABI integration tests.
//!
//! Every test runs hand-written WAT modules in-process with wasmtime; nothing
//! here touches the network. The tests are the executable form of the
//! deny-by-default capability contract: a module that imports an ungranted
//! function must fail before it executes one instruction.

#![cfg(feature = "runtime")]

use std::net::IpAddr;
use std::time::Duration;

use nosk_common::{Error, HostState, PortState, Protocol};
use nosk_core::result::{HostResult, PortResult, Provenance, Service};
use nosk_core::ResponseEvidence;
use nosk_wasm::{
    Capabilities, LoadedModule, ModuleKind, ModuleManifest, NetworkCapability, ProbeContext,
    Runtime, RuntimeConfig, ScriptManifest, API_VERSION,
};

fn runtime() -> Runtime {
    Runtime::new().expect("create runtime")
}

fn manifest(name: &str, kind: ModuleKind) -> ModuleManifest {
    ModuleManifest {
        name: name.to_string(),
        api_version: API_VERSION,
        kind,
        ..ModuleManifest::default()
    }
}

fn load(runtime: &Runtime, wat: &str, manifest: ModuleManifest) -> LoadedModule {
    runtime
        .load_module_wat(wat, manifest)
        .expect("compile WAT module")
}

fn open_port(banner: &[u8]) -> PortResult {
    let mut evidence = ResponseEvidence::timeout("wasm_test", Duration::ZERO);
    evidence.raw = banner.to_vec();
    PortResult {
        port: 80,
        proto: Protocol::Tcp,
        state: PortState::Open,
        service: Some(Service {
            name: "http".to_string(),
            banner: None,
            confidence: 80,
            ..Service::default()
        }),
        rtt: Some(Duration::from_millis(1)),
        evidence,
        provenance: Provenance::Active {
            backend: "test".to_string(),
            technique: "syn".to_string(),
            shard: 0,
        },
    }
}

fn address() -> IpAddr {
    "192.0.2.10".parse().expect("address")
}

/// A detector that does nothing and imports nothing.
const EMPTY_DETECTOR: &str = r#"(module
  (memory (export "memory") 1)
  (func (export "detect") (result i32) (i32.const 0))
)"#;

/// A detector that imports the TCP capability gate but never calls it.
const TCP_IMPORTING_DETECTOR: &str = r#"(module
  (import "nosk" "nosk_tcp_connect" (func $tcp (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "detect") (result i32) (i32.const 0))
)"#;

/// A detector that imports and calls the TCP capability gate.
const TCP_CALLING_DETECTOR: &str = r#"(module
  (import "nosk" "nosk_tcp_connect" (func $tcp (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "detect") (result i32)
    (drop (call $tcp (i32.const 0) (i32.const 0) (i32.const 80) (i32.const 0)))
    (i32.const 0))
)"#;

/// A detector that imports the filesystem gate.
const FS_IMPORTING_DETECTOR: &str = r#"(module
  (import "nosk" "nosk_fs_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "detect") (result i32) (i32.const 0))
)"#;

/// A guest that calls two always-available host functions.
fn abi_probe_detector() -> String {
    format!(
        r#"(module
  (import "nosk" "nosk_abi_version" (func $abi (result i32)))
  (import "nosk" "nosk_input_len" (func $input_len (result i32)))
  (memory (export "memory") 1)
  (func (export "detect") (result i32)
    (if (i32.ne (call $abi) (i32.const {api})) (then (return (i32.const -1))))
    (if (i32.eqz (call $input_len)) (then (return (i32.const -2))))
    (i32.const 0))
)"#,
        api = API_VERSION
    )
}

#[test]
fn empty_module_instantiates_and_runs() {
    let runtime = runtime();
    let module = load(
        &runtime,
        EMPTY_DETECTOR,
        manifest("empty", ModuleKind::Detector),
    );
    let detector = runtime.detector(&module).expect("bind detector");
    let findings = detector
        .detect(address(), &open_port(b"HTTP/1.1 200 OK"))
        .expect("run detector");
    assert!(findings.is_empty());
}

#[test]
fn always_available_host_functions_work() {
    let runtime = runtime();
    let wat = abi_probe_detector();
    let module = load(&runtime, &wat, manifest("abi", ModuleKind::Detector));
    let detector = runtime.detector(&module).expect("bind detector");
    let findings = detector
        .detect(address(), &open_port(b"banner"))
        .expect("abi functions are available");
    assert!(findings.is_empty());
}

#[test]
fn disallowed_import_fails_at_instantiation_with_a_capability_error() {
    let runtime = runtime();
    let module = load(
        &runtime,
        TCP_IMPORTING_DETECTOR,
        manifest("tcp-denied", ModuleKind::Detector),
    );
    let detector = runtime.detector(&module).expect("bind detector");
    let error = detector
        .detect(address(), &open_port(b"banner"))
        .expect_err("must be denied");
    let text = error.to_string();
    match error {
        Error::Wasm(_) => {}
        other => panic!("expected Error::Wasm, got {other:?}"),
    }
    assert!(text.contains("capability denied"), "{text}");
    assert!(text.contains("nosk_tcp_connect"), "{text}");
    assert!(text.contains("tcp"), "{text}");
}

#[test]
fn filesystem_import_is_denied_by_default() {
    let runtime = runtime();
    let module = load(
        &runtime,
        FS_IMPORTING_DETECTOR,
        manifest("fs-denied", ModuleKind::Detector),
    );
    let detector = runtime.detector(&module).expect("bind detector");
    let error = detector
        .detect(address(), &open_port(b"banner"))
        .expect_err("must be denied");
    let text = error.to_string();
    assert!(text.contains("capability denied"), "{text}");
    assert!(text.contains("fs = true"), "{text}");
}

#[test]
fn granted_capability_instantiates_and_runs() {
    let runtime = runtime();
    let mut manifest = manifest("tcp-granted", ModuleKind::Detector);
    manifest.capabilities.network = vec![NetworkCapability::Tcp];
    let module = load(&runtime, TCP_CALLING_DETECTOR, manifest);
    let detector = runtime.detector(&module).expect("bind detector");
    let findings = detector
        .detect(address(), &open_port(b"banner"))
        .expect("granted import resolves and the module runs");
    assert!(findings.is_empty());
}

#[test]
fn infinite_loop_hits_the_fuel_limit() {
    let runtime = runtime();
    let wat = r#"(module
      (memory (export "memory") 1)
      (func (export "detect") (result i32)
        (loop $spin (br $spin))
        (unreachable))
    )"#;
    let mut manifest = manifest("spin-fuel", ModuleKind::Detector);
    manifest.capabilities.max_fuel = Some(100_000);
    let module = load(&runtime, wat, manifest);
    let detector = runtime.detector(&module).expect("bind detector");
    let error = detector
        .detect(address(), &open_port(b"banner"))
        .expect_err("must run out of fuel");
    let text = error.to_string();
    assert!(text.contains("fuel budget"), "{text}");
}

#[test]
fn infinite_loop_hits_the_wall_clock_limit() {
    let runtime = runtime();
    let wat = r#"(module
      (memory (export "memory") 1)
      (func (export "detect") (result i32)
        (loop $spin (br $spin))
        (unreachable))
    )"#;
    let mut manifest = manifest("spin-clock", ModuleKind::Detector);
    // Practically never reached, so the epoch deadline wins the race.
    manifest.capabilities.max_fuel = Some(100_000_000_000);
    manifest.capabilities.wall_clock_ms = Some(50);
    let module = load(&runtime, wat, manifest);
    let detector = runtime.detector(&module).expect("bind detector");
    let error = detector
        .detect(address(), &open_port(b"banner"))
        .expect_err("must hit the wall-clock deadline");
    let text = error.to_string();
    assert!(text.contains("wall-clock budget"), "{text}");
}

#[test]
fn oversized_initial_memory_is_rejected() {
    let runtime = runtime();
    let wat = r#"(module
      (memory (export "memory") 2)
      (func (export "detect") (result i32) (i32.const 0))
    )"#;
    let mut manifest = manifest("big-memory", ModuleKind::Detector);
    manifest.capabilities.max_memory = Some(64 * 1024);
    let module = load(&runtime, wat, manifest);
    let detector = runtime.detector(&module).expect("bind detector");
    let error = detector
        .detect(address(), &open_port(b"banner"))
        .expect_err("2 pages must exceed the 1-page budget");
    let text = error.to_string();
    assert!(text.contains("memory"), "{text}");
}

#[test]
fn memory_growth_beyond_the_budget_is_denied() {
    let runtime = runtime();
    let wat = r#"(module
      (memory (export "memory") 1)
      (func (export "detect") (result i32)
        (if (i32.eq (memory.grow (i32.const 100)) (i32.const -1))
          (then (return (i32.const 0)))
          (else (return (i32.const -1))))
        (i32.const 0))
    )"#;
    let mut manifest = manifest("grow", ModuleKind::Detector);
    manifest.capabilities.max_memory = Some(64 * 1024);
    let module = load(&runtime, wat, manifest);
    let detector = runtime.detector(&module).expect("bind detector");
    let findings = detector
        .detect(address(), &open_port(b"banner"))
        .expect("memory.grow must report failure, not trap");
    assert!(findings.is_empty());
}

#[test]
fn output_budget_is_enforced() {
    let runtime = Runtime::with_config(RuntimeConfig {
        max_output_bytes: 8,
        ..RuntimeConfig::default()
    })
    .expect("runtime");
    let json = r#"{"findings":[]}"#;
    let wat = format!(
        r#"(module
          (import "nosk" "nosk_emit" (func $emit (param i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) {json:?})
          (func (export "detect") (result i32)
            (call $emit (i32.const 0) (i32.const {len})))
        )"#,
        json = json,
        len = json.len()
    );
    let module = load(&runtime, &wat, manifest("loud", ModuleKind::Detector));
    let detector = runtime.detector(&module).expect("bind detector");
    let error = detector
        .detect(address(), &open_port(b"banner"))
        .expect_err("oversized output must be refused");
    assert!(error.to_string().contains("status -1"), "{error}");
}

#[test]
fn detector_output_maps_to_script_findings() {
    let runtime = runtime();
    let json = r#"{"findings":[{"kind":"info","name":"banner-test","output":"hello","cve":null,"severity":null}]}"#;
    let wat = format!(
        r#"(module
          (import "nosk" "nosk_emit" (func $emit (param i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) {json:?})
          (func (export "detect") (result i32)
            (drop (call $emit (i32.const 0) (i32.const {len})))
            (i32.const 0))
        )"#,
        json = json,
        len = json.len()
    );
    let module = load(&runtime, &wat, manifest("finding", ModuleKind::Detector));
    let detector = runtime.detector(&module).expect("bind detector");
    let findings = detector
        .detect(address(), &open_port(b"banner"))
        .expect("detector runs");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, "info");
    assert_eq!(findings[0].name, "banner-test");
    assert_eq!(findings[0].output, "hello");
    assert!(findings[0].cve.is_none());
}

#[test]
fn probe_builder_returns_bytes_and_flags() {
    let runtime = runtime();
    let payload = [0xde, 0xad, 0xbe, 0xef];
    let json = format!(r#"{{"bytes":{payload:?},"flags":1}}"#);
    let wat = format!(
        r#"(module
          (import "nosk" "nosk_emit" (func $emit (param i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) {json:?})
          (func (export "build") (result i32)
            (drop (call $emit (i32.const 0) (i32.const {len})))
            (i32.const 0))
        )"#,
        json = json,
        len = json.len()
    );
    let mut manifest = manifest("payload", ModuleKind::ProbeBuilder);
    manifest.priority = 150;
    let module = load(&runtime, &wat, manifest);
    let builder = runtime.probe_builder(&module).expect("bind builder");
    assert!(builder.overrides_builtins());
    let built = builder
        .build(&ProbeContext {
            host: "192.0.2.1".to_string(),
            port: 80,
            proto: "tcp".to_string(),
            technique: "syn".to_string(),
            ..ProbeContext::default()
        })
        .expect("builder runs")
        .expect("payload returned");
    assert_eq!(built.bytes, payload);
    assert!(built.replaces_default());
}

#[test]
fn probe_builder_can_decline() {
    let runtime = runtime();
    let wat = r#"(module
      (memory (export "memory") 1)
      (func (export "build") (result i32) (i32.const 0))
    )"#;
    let module = load(&runtime, wat, manifest("decline", ModuleKind::ProbeBuilder));
    let builder = runtime.probe_builder(&module).expect("bind builder");
    assert!(!builder.overrides_builtins());
    let built = builder
        .build(&ProbeContext::default())
        .expect("builder runs");
    assert!(built.is_none());
}

#[test]
fn transformer_redacts_a_host_field() {
    let runtime = runtime();
    let json = r#"{"fields":{"addr":"0.0.0.0","hostname":"redacted"}}"#;
    let wat = format!(
        r#"(module
          (import "nosk" "nosk_emit" (func $emit (param i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) {json:?})
          (func (export "transform") (result i32)
            (drop (call $emit (i32.const 0) (i32.const {len})))
            (i32.const 0))
        )"#,
        json = json,
        len = json.len()
    );
    let module = load(&runtime, &wat, manifest("redact", ModuleKind::Transformer));
    let transformer = runtime.transformer(&module).expect("bind transformer");
    let mut host = HostResult::new("192.168.1.10".parse().expect("address"), HostState::Up);
    host.hostname = Some("internal.example".to_string());
    let transformed = transformer.transform(&host).expect("transformer runs");
    assert_eq!(transformed.addr.to_string(), "0.0.0.0");
    assert_eq!(transformed.hostname.as_deref(), Some("redacted"));
    assert_eq!(transformed.state, host.state);
}

#[test]
fn transformer_with_no_patch_preserves_the_host() {
    let runtime = runtime();
    let wat = r#"(module
      (memory (export "memory") 1)
      (func (export "transform") (result i32) (i32.const 0))
    )"#;
    let module = load(&runtime, wat, manifest("identity", ModuleKind::Transformer));
    let transformer = runtime.transformer(&module).expect("bind transformer");
    let host = HostResult::new("192.0.2.10".parse().expect("address"), HostState::Up);
    let transformed = transformer.transform(&host).expect("transformer runs");
    assert_eq!(transformed.addr, host.addr);
    assert!(transformed.hostname.is_none());
}

#[test]
fn wrong_seam_is_rejected() {
    let runtime = runtime();
    let module = load(
        &runtime,
        EMPTY_DETECTOR,
        manifest("detector", ModuleKind::Detector),
    );
    let error = runtime
        .probe_builder(&module)
        .expect_err("detector cannot be a probe builder");
    let text = error.to_string();
    assert!(text.contains("not a probe_builder"), "{text}");
}

#[test]
fn missing_entry_point_is_an_error() {
    let runtime = runtime();
    let wat = r#"(module
      (memory (export "memory") 1)
      (func (export "build") (result i32) (i32.const 0))
    )"#;
    let module = load(&runtime, wat, manifest("no-entry", ModuleKind::Detector));
    let detector = runtime.detector(&module).expect("bind detector");
    let error = detector
        .detect(address(), &open_port(b"banner"))
        .expect_err("missing detect export must fail");
    assert!(error.to_string().contains("entry point"), "{error}");
}

#[test]
fn sha256_mismatch_is_rejected() {
    let runtime = runtime();
    let mut manifest = manifest("tampered", ModuleKind::Detector);
    manifest.sha256 = "00".repeat(32);
    let error = runtime
        .load_module_wat(EMPTY_DETECTOR, manifest)
        .expect_err("hash mismatch must fail");
    let text = error.to_string();
    assert!(text.contains("sha256 mismatch"), "{text}");
}

#[test]
fn manifest_sidecar_is_required_for_path_loading() {
    let runtime = runtime();
    let dir = std::env::temp_dir().join(format!(
        "nosk-wasm-sidecar-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or_default()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("orphan.wasm");
    std::fs::write(&path, b"\0asm").expect("write module");
    let error = runtime
        .load_module(&path)
        .expect_err("missing sidecar must fail");
    assert!(error.to_string().contains("manifest"), "{error}");
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[test]
fn script_manifest_grants_capabilities_to_the_module() {
    let manifest = ScriptManifest::from_toml_str(
        r#"
[module]
name = "granted"
kind = "detector"
abi_version = 1

[capabilities]
network = ["udp", "dns"]
"#,
    )
    .expect("parse manifest");
    let parsed: ModuleManifest = manifest.to_module_manifest();
    let capabilities = Capabilities {
        network: vec![NetworkCapability::Udp, NetworkCapability::Dns],
        ..Capabilities::default()
    };
    assert_eq!(parsed.capabilities.network, capabilities.network);
    assert!(parsed.capabilities.allows_network(NetworkCapability::Udp));
    assert!(!parsed.capabilities.allows_network(NetworkCapability::Tcp));
}

#[test]
fn host_returns_a_wasmtime_runtime() {
    let host = nosk_wasm::host().expect("runtime feature is enabled");
    assert_eq!(host.runtime(), "wasmtime");
}

#[test]
fn open_default_tolerates_missing_script_directories() {
    let runtime = Runtime::open_default().expect("default runtime");
    assert_eq!(runtime.runtime_name(), "wasmtime");
}

#[test]
fn unknown_module_lookup_is_a_clear_error() {
    let runtime = runtime();
    let error = runtime.get("does-not-exist").expect_err("unknown module");
    let text = error.to_string();
    assert!(text.contains("unknown script module"), "{text}");
}

#[test]
fn directory_discovery_loads_and_runs_a_module() {
    let dir = std::env::temp_dir().join(format!(
        "nosk-wasm-discovery-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or_default()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    // The runtime compiles WAT text passed through a .wasm path, which keeps
    // this test independent of the WAT-to-wasm tooling.
    std::fs::write(dir.join("demo.wasm"), EMPTY_DETECTOR).expect("module");
    std::fs::write(
        dir.join("demo.manifest.toml"),
        r#"
[module]
name = "demo"
kind = "detector"
abi_version = 1
description = "discovery test"
"#,
    )
    .expect("manifest");

    let mut runtime = runtime();
    assert_eq!(runtime.load_dir(&dir).expect("discover"), 1);
    let module = runtime.get("demo").expect("load discovered module");
    assert_eq!(module.name(), "demo");
    let detector = runtime.detector(&module).expect("bind detector");
    let findings = detector
        .detect(address(), &open_port(b"banner"))
        .expect("run discovered module");
    assert!(findings.is_empty());
    std::fs::remove_dir_all(&dir).expect("cleanup");
}
