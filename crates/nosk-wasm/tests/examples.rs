//! Host-side tests for the shipped example modules in `examples/wasm/`.
//!
//! These exercise the same ABI a third-party module would use, so the examples
//! cannot rot: every `.wat` file here is compiled and run through the real
//! runtime.

#![cfg(feature = "runtime")]

use std::path::{Path, PathBuf};
use std::time::Duration;

use nosk_common::{HostState, PortState, Protocol};
use nosk_core::result::{HostResult, PortResult, Provenance, Service};
use nosk_core::ResponseEvidence;
use nosk_wasm::{ProbeContext, Runtime, ScriptContext, ScriptHost, ScriptManifest};

fn examples_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/wasm")
}

fn runtime() -> Runtime {
    Runtime::new().expect("create runtime")
}

fn load(runtime: &Runtime, name: &str) -> nosk_wasm::LoadedModule {
    runtime
        .load_module(&examples_dir().join(name))
        .unwrap_or_else(|error| panic!("load {name}: {error}"))
}

fn http_port(banner: &[u8]) -> PortResult {
    let mut evidence = ResponseEvidence::timeout("examples_test", Duration::ZERO);
    evidence.raw = banner.to_vec();
    PortResult {
        port: 80,
        proto: Protocol::Tcp,
        state: PortState::Open,
        service: Some(Service {
            name: "http".to_string(),
            banner: None,
            confidence: 90,
            ..Service::default()
        }),
        rtt: Some(Duration::from_millis(2)),
        evidence,
        provenance: Provenance::Active {
            backend: "test".to_string(),
            technique: "syn".to_string(),
            shard: 0,
        },
    }
}

#[test]
fn syn_payload_example_builds_a_replacement_payload() {
    let runtime = runtime();
    let module = load(&runtime, "syn-payload.wat");
    assert_eq!(module.priority(), 150);
    let builder = runtime.probe_builder(&module).expect("bind builder");
    assert!(builder.overrides_builtins());
    let payload = builder
        .build(&ProbeContext {
            host: "192.0.2.1".to_string(),
            port: 80,
            proto: "tcp".to_string(),
            technique: "syn".to_string(),
            attempt: 1,
            ..ProbeContext::default()
        })
        .expect("builder runs")
        .expect("payload returned");
    assert!(payload.replaces_default());
    assert!(
        payload.bytes.starts_with(b"GET / HTTP/1.0\r\n\r\n"),
        "unexpected payload: {:?}",
        payload.bytes
    );
}

#[test]
fn http_title_example_extracts_a_title() {
    let runtime = runtime();
    let module = load(&runtime, "http-title.wat");
    let detector = runtime.detector(&module).expect("bind detector");
    let banner = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><head><title>Example Domain</title></head></html>";
    let findings = detector
        .detect("192.0.2.10".parse().expect("address"), &http_port(banner))
        .expect("detector runs");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].name, "http-title");
    assert_eq!(findings[0].kind, "info");
    assert_eq!(findings[0].output, "Example Domain");
    assert!(findings[0].severity.is_none());
}

#[test]
fn http_title_example_emits_no_finding_without_a_title() {
    let runtime = runtime();
    let module = load(&runtime, "http-title.wat");
    let detector = runtime.detector(&module).expect("bind detector");
    let findings = detector
        .detect(
            "192.0.2.10".parse().expect("address"),
            &http_port(b"HTTP/1.1 204 No Content\r\n\r\n"),
        )
        .expect("detector runs");
    assert!(findings.is_empty());
}

#[test]
fn redact_example_redacts_private_hosts() {
    let runtime = runtime();
    let module = load(&runtime, "redact-rfc1918.wat");
    let transformer = runtime.transformer(&module).expect("bind transformer");
    let mut host = HostResult::new("10.12.13.14".parse().expect("address"), HostState::Up);
    host.hostname = Some("internal.example".to_string());
    let transformed = transformer.transform(&host).expect("transformer runs");
    assert_eq!(transformed.addr.to_string(), "0.0.0.0");
    assert_eq!(transformed.hostname.as_deref(), Some("redacted"));
}

#[test]
fn redact_example_redacts_192_168_hosts() {
    let runtime = runtime();
    let module = load(&runtime, "redact-rfc1918.wat");
    let transformer = runtime.transformer(&module).expect("bind transformer");
    let host = HostResult::new("192.168.1.10".parse().expect("address"), HostState::Up);
    let transformed = transformer.transform(&host).expect("transformer runs");
    assert_eq!(transformed.addr.to_string(), "0.0.0.0");
}

#[test]
fn redact_example_leaves_public_hosts_alone() {
    let runtime = runtime();
    let module = load(&runtime, "redact-rfc1918.wat");
    let transformer = runtime.transformer(&module).expect("bind transformer");
    let mut host = HostResult::new("192.0.2.10".parse().expect("address"), HostState::Up);
    host.hostname = Some("public.example".to_string());
    let transformed = transformer.transform(&host).expect("transformer runs");
    assert_eq!(transformed.addr.to_string(), "192.0.2.10");
    assert_eq!(transformed.hostname.as_deref(), Some("public.example"));
}

#[test]
fn script_host_run_dispatches_to_each_seam() {
    let mut runtime = runtime();
    for name in ["syn-payload", "http-title", "redact-rfc1918"] {
        let path = examples_dir().join(format!("{name}.wat"));
        let manifest = ScriptManifest::from_sidecar(&path)
            .expect("sidecar parses")
            .into_module_manifest();
        runtime.register(manifest, path);
    }
    assert_eq!(runtime.registry().len(), 3);

    let detector_manifest = ScriptManifest::from_sidecar(&examples_dir().join("http-title.wat"))
        .expect("sidecar")
        .into_module_manifest();
    let outputs = runtime
        .run(
            &detector_manifest,
            &ScriptContext {
                host: "192.0.2.10".to_string(),
                port: 80,
                proto: "tcp".to_string(),
                service: Some("http".to_string()),
                banner: Some(b"<title>Legacy Context</title>".to_vec()),
                ..ScriptContext::default()
            },
        )
        .expect("detector dispatch");
    assert_eq!(outputs.len(), 1);
    assert_eq!(outputs[0].script, "http-title");
    assert_eq!(outputs[0].output, "Legacy Context");

    let builder_manifest = ScriptManifest::from_sidecar(&examples_dir().join("syn-payload.wat"))
        .expect("sidecar")
        .into_module_manifest();
    let outputs = runtime
        .run(
            &builder_manifest,
            &ScriptContext {
                host: "192.0.2.10".to_string(),
                port: 443,
                proto: "tcp".to_string(),
                ..ScriptContext::default()
            },
        )
        .expect("builder dispatch");
    assert_eq!(outputs.len(), 1);
    assert_eq!(outputs[0].kind, "probe_payload");

    let transformer_manifest =
        ScriptManifest::from_sidecar(&examples_dir().join("redact-rfc1918.wat"))
            .expect("sidecar")
            .into_module_manifest();
    let outputs = runtime
        .run(
            &transformer_manifest,
            &ScriptContext {
                host: "172.16.5.5".to_string(),
                port: 80,
                proto: "tcp".to_string(),
                ..ScriptContext::default()
            },
        )
        .expect("transformer dispatch");
    assert_eq!(outputs.len(), 1);
    assert_eq!(outputs[0].kind, "transform");
    assert!(
        outputs[0].output.contains("0.0.0.0"),
        "{}",
        outputs[0].output
    );
}
