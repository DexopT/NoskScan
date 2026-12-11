//! Throughput benchmark for report sinks (100k hosts).
//!
//! Harness-free so the workspace needs no extra benchmarking dependency; run
//! with `cargo bench -p nosk-report`.

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant, SystemTime};

use nosk_common::{HostState, OutputSink, PortState, Protocol};
use nosk_core::{
    HostResult, ParsedPacket, PortResult, Provenance, ResponseEvidence, ScanMeta, ScanSummary,
};
use nosk_report::{render, write_streaming, Report};

const HOSTS: usize = 100_000;

fn hosts() -> Vec<HostResult> {
    let evidence = ResponseEvidence::new(&ParsedPacket::default(), "bench", Duration::ZERO);
    let mut hosts = Vec::with_capacity(HOSTS);
    for index in 0..HOSTS {
        let octets = (index as u32).to_be_bytes();
        let mut host = HostResult::new(
            IpAddr::V4(Ipv4Addr::new(10, octets[1], octets[2], octets[3])),
            HostState::Up,
        );
        host.ports.push(PortResult {
            port: 80,
            proto: Protocol::Tcp,
            state: PortState::Open,
            service: None,
            rtt: Some(Duration::from_millis(1)),
            evidence: evidence.clone(),
            provenance: Provenance::Active {
                backend: "bench".into(),
                technique: "connect".into(),
                shard: 0,
            },
        });
        hosts.push(host);
    }
    hosts
}

fn main() {
    let hosts = hosts();
    let meta = ScanMeta {
        version: "noskscan bench".into(),
        args: "bench".into(),
        backend: "async".into(),
        interface: None,
        started: SystemTime::now(),
    };
    let summary = ScanSummary {
        hosts_up: HOSTS,
        hosts_down: 0,
        open_ports: HOSTS,
        elapsed: Duration::from_millis(1),
        exit_code: 0,
    };
    let report = Report {
        meta: &meta,
        summary: &summary,
        hosts: &hosts,
        explain: false,
    };
    for sink in [OutputSink::Json, OutputSink::Csv, OutputSink::Xml] {
        let started = Instant::now();
        let rendered = render(&report, sink).expect("render");
        let batch = started.elapsed();
        let started = Instant::now();
        let mut streamed = Vec::with_capacity(rendered.len() + 1024);
        write_streaming(&report, &[sink], &mut streamed).expect("stream");
        let stream = started.elapsed();
        println!(
            "{sink:?}: {} hosts, batch {:.0} hosts/s, streaming {:.0} hosts/s",
            HOSTS,
            HOSTS as f64 / batch.as_secs_f64(),
            HOSTS as f64 / stream.as_secs_f64()
        );
    }
}
