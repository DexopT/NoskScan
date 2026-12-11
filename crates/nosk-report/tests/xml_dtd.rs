//! Validate the XML sink against the bundled Nmap DTD.
//!
//! Requires `xmllint` (libxml2-utils) on PATH. CI installs it on Linux; macOS
//! ships it with the system libxml2. When it is unavailable the test skips
//! with a clear message instead of failing on developer machines.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, SystemTime};

use nosk_common::{HostState, OutputSink, PortState, Protocol};
use nosk_core::{
    HostResult, OsMatch, ParsedPacket, PortResult, Provenance, ResponseEvidence, ScanMeta,
    ScanSummary, ScriptFinding, Service,
};
use nosk_report::{render, Report};

fn dtd_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/nmap.dtd")
}

fn sample_report() -> (ScanMeta, ScanSummary, Vec<HostResult>) {
    let started = SystemTime::now();
    let evidence = || {
        ResponseEvidence::new(
            &ParsedPacket::default(),
            "tcp_connect.accepted",
            Duration::from_millis(2),
        )
    };
    let mut host = HostResult::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), HostState::Up);
    host.hostname = Some("localhost".into());
    host.os = Some(OsMatch {
        name: "Linux 6.x".into(),
        accuracy: 92,
        cpe: vec!["cpe:/o:linux:linux_kernel:6".into()],
        classes: Vec::new(),
    });
    host.scripts.push(ScriptFinding {
        kind: "info".into(),
        name: "http-title".into(),
        output: "Example".into(),
        cve: None,
        severity: None,
    });
    host.ports.push(PortResult {
        port: 80,
        proto: Protocol::Tcp,
        state: PortState::Open,
        service: Some(Service {
            name: "http".into(),
            product: Some("nginx".into()),
            version: Some("1.24.0".into()),
            cpe: vec!["cpe:/a:nginx:nginx:1.24.0".into()],
            banner: Some("HTTP/1.1 200 OK".into()),
            confidence: 100,
        }),
        rtt: Some(Duration::from_millis(2)),
        evidence: evidence(),
        provenance: Provenance::Active {
            backend: "async".into(),
            technique: "connect".into(),
            shard: 0,
        },
    });
    host.ports.push(PortResult {
        port: 443,
        proto: Protocol::Tcp,
        state: PortState::Closed,
        service: None,
        rtt: Some(Duration::from_millis(1)),
        evidence: evidence(),
        provenance: Provenance::Active {
            backend: "async".into(),
            technique: "connect".into(),
            shard: 0,
        },
    });
    let meta = ScanMeta {
        version: "noskscan 0.2.0".into(),
        args: "scan 127.0.0.1 -p 80,443 --show-all-ports".into(),
        backend: "async".into(),
        interface: Some("lo0".into()),
        started,
    };
    let summary = ScanSummary {
        hosts_up: 1,
        hosts_down: 0,
        open_ports: 1,
        elapsed: Duration::from_millis(5),
        exit_code: 0,
    };
    (meta, summary, vec![host])
}

#[test]
fn xml_output_validates_against_nmap_dtd() {
    let dtd = dtd_path();
    assert!(dtd.exists(), "bundled Nmap DTD missing at {dtd:?}");
    let (meta, summary, hosts) = sample_report();
    let xml = render(
        &Report {
            meta: &meta,
            summary: &summary,
            hosts: &hosts,
            explain: false,
        },
        OutputSink::Xml,
    )
    .expect("render XML");

    let Ok(status) = Command::new("xmllint").arg("--version").output() else {
        eprintln!("xmllint not installed; skipping Nmap DTD validation");
        return;
    };
    if !status.status.success() {
        eprintln!("xmllint is not usable; skipping Nmap DTD validation");
        return;
    }

    let file = tempfile();
    std::fs::write(file.path(), &xml).expect("write xml");
    let output = Command::new("xmllint")
        .args(["--noout", "--dtdvalid"])
        .arg(&dtd)
        .arg(file.path())
        .output()
        .expect("run xmllint");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "XML failed Nmap DTD validation:\n{stderr}\n--- document ---\n{xml}"
    );
    assert!(
        !stderr.contains("validity error"),
        "DTD validity errors:\n{stderr}"
    );
}

/// A small temp file that removes itself on drop.
struct TempFile {
    path: PathBuf,
}

impl TempFile {
    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn tempfile() -> TempFile {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "nosk-dtd-{}-{}.xml",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or_default()
    ));
    TempFile { path }
}
