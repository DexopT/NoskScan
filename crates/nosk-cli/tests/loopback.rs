//! Loopback integration tests for the async engine and report pipeline.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use nosk_common::{
    DiscoveryConfig, DiscoveryMode, HostState, OutputSink, PortState, ScanConfig, ScanTechnique,
    TimingProfile, TimingTemplate, TransportChoice,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

async fn spawn_http_listener() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let response =
                b"HTTP/1.1 200 OK\r\nServer: nosk-loopback/1.0\r\nContent-Length: 0\r\n\r\n";
            let _ = stream.write_all(response).await;
        }
    });
    port
}

async fn spawn_silent_listener() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    tokio::spawn(async move {
        loop {
            let Ok((_stream, _)) = listener.accept().await else {
                break;
            };
            // Keep the accepted stream open without writing, so the engine
            // observes an open port and not a closed one.
            std::mem::forget(_stream);
        }
    });
    port
}

fn scan_config(port: u16) -> ScanConfig {
    ScanConfig {
        targets: vec!["127.0.0.1".parse().expect("target")],
        ports: format!("{port}").parse().expect("ports"),
        techniques: vec![ScanTechnique::Connect],
        discovery: DiscoveryConfig {
            mode: DiscoveryMode::None,
            tcp_ports: Vec::new(),
        },
        timing: TimingProfile::for_template(TimingTemplate::T4),
        transport: TransportChoice::Async,
        ..ScanConfig::default()
    }
}

#[tokio::test]
async fn connect_scan_finds_open_loopback_port() {
    let port = spawn_http_listener().await;
    let outcome = nosk_cli::scan_with(scan_config(port)).await.expect("scan");
    assert_eq!(outcome.summary.hosts_up, 1);
    assert_eq!(outcome.summary.open_ports, 1);
    let host = outcome.hosts.first().expect("host");
    assert_eq!(host.addr, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(host.state, HostState::Up);
    let scanned = host
        .ports
        .iter()
        .find(|result| result.port == port)
        .expect("port result");
    assert_eq!(scanned.state, PortState::Open);
    assert!(scanned.rtt.is_some());
}

#[tokio::test]
async fn closed_loopback_port_is_reported_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind probe");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);
    let outcome = nosk_cli::scan_with(scan_config(port)).await.expect("scan");
    let host = outcome.hosts.first().expect("host");
    let scanned = host
        .ports
        .iter()
        .find(|result| result.port == port)
        .expect("port result");
    // Windows loopback can surface a dropped listener as a timeout (the
    // SYN is retransmitted before the refusal arrives) depending on the
    // runner/firewall state; both states are valid for a freshly closed port.
    if cfg!(windows) {
        assert!(
            matches!(scanned.state, PortState::Closed | PortState::Filtered),
            "unexpected state on Windows: {:?}",
            scanned.state
        );
    } else {
        assert_eq!(scanned.state, PortState::Closed);
    }
}

#[tokio::test]
async fn open_loopback_port_renders_in_every_sink() {
    let port = spawn_silent_listener().await;
    let outcome = nosk_cli::scan_with(scan_config(port)).await.expect("scan");
    let report = nosk_report::Report {
        meta: &outcome.meta,
        summary: &outcome.summary,
        hosts: &outcome.hosts,
        explain: true,
    };
    for sink in [
        OutputSink::Normal,
        OutputSink::Xml,
        OutputSink::Json,
        OutputSink::Csv,
        OutputSink::Sarif,
        OutputSink::Grep,
    ] {
        let rendered = nosk_report::render(&report, sink).expect("render");
        assert!(!rendered.is_empty(), "sink {sink:?} produced empty output");
        if sink == OutputSink::Csv {
            continue;
        }
        assert!(
            rendered.contains(&port.to_string()),
            "sink {sink:?} omitted the open port"
        );
    }
}

#[tokio::test]
async fn scans_complete_within_a_reasonable_budget() {
    let port = spawn_http_listener().await;
    let started = std::time::Instant::now();
    let _ = nosk_cli::scan_with(scan_config(port)).await.expect("scan");
    assert!(started.elapsed() < Duration::from_secs(10));
}
