//! Shodan InternetDB provider.
//!
//! `https://internetdb.shodan.io/<ip>` is free and keyless. It reports ports,
//! CPEs, hostnames, and known CVEs for an address. InternetDB never changes
//! active scan results: ports become [`PassiveObservation`] entries attributed
//! to `shodan`, hostnames only fill an empty [`HostResult::hostname`], and CPEs
//! and CVEs become informational or vulnerability [`ScriptFinding`] entries.

use std::time::SystemTime;

use nosk_common::Protocol;
use nosk_core::{HostResult, PassiveObservation, ScriptFinding};
use serde_json::Value;

use super::http::{self, HttpClient};

/// Source name recorded on observations and findings produced by this module.
const SOURCE: &str = "shodan";

/// Enrich every host with Shodan InternetDB data.
///
/// A `404` means InternetDB has no record for the address and is not an error.
/// Any other failure is appended to `errors` and processing continues.
pub(crate) fn enrich(
    hosts: &mut [HostResult],
    base_url: &str,
    client: &mut HttpClient,
    errors: &mut Vec<String>,
) {
    for host in hosts.iter_mut() {
        let url = http::join_url(base_url, &host.addr.to_string());
        match client.get_json(&url) {
            Ok(value) => merge(host, &value),
            Err(error) if error.status == Some(404) => {}
            Err(error) => errors.push(format!("shodan: {}: {error}", host.addr)),
        }
    }
}

/// Merge one InternetDB JSON document into a host result.
fn merge(host: &mut HostResult, value: &Value) {
    let mut ports = integer_list(value, "ports");
    ports.sort_unstable();
    ports.dedup();
    for port in ports {
        push_passive_port(host, port);
    }

    let mut hostnames = string_list(value, "hostnames");
    hostnames.sort();
    hostnames.dedup();
    if let Some(first) = hostnames.first() {
        http::fill_hostname(host, first);
    }
    if !hostnames.is_empty() {
        http::push_finding(
            host,
            ScriptFinding {
                kind: "info".to_string(),
                name: SOURCE.to_string(),
                output: format!("hostnames: {}", hostnames.join(", ")),
                cve: None,
                severity: None,
            },
        );
    }

    let mut cpes = string_list(value, "cpes");
    cpes.sort();
    cpes.dedup();
    if !cpes.is_empty() {
        http::push_finding(
            host,
            ScriptFinding {
                kind: "info".to_string(),
                name: SOURCE.to_string(),
                output: format!("cpes: {}", cpes.join(", ")),
                cve: None,
                severity: None,
            },
        );
    }

    let mut vulns = string_list(value, "vulns");
    vulns.sort();
    vulns.dedup();
    for cve in vulns {
        http::push_finding(
            host,
            ScriptFinding {
                kind: "vuln".to_string(),
                name: SOURCE.to_string(),
                output: format!("Shodan InternetDB lists {cve}"),
                cve: Some(cve),
                severity: None,
            },
        );
    }
}

/// Append a TCP passive observation for `port` unless an identical one exists.
fn push_passive_port(host: &mut HostResult, port: u16) -> bool {
    let duplicate = host.passive.iter().any(|observation| {
        observation.ip == host.addr
            && observation.port == Some(port)
            && observation.proto == Some(Protocol::Tcp)
            && observation.source == SOURCE
    });
    if duplicate {
        return false;
    }
    host.passive.push(PassiveObservation {
        ip: host.addr,
        mac: None,
        port: Some(port),
        proto: Some(Protocol::Tcp),
        source: SOURCE.to_string(),
        observed_at: SystemTime::now(),
    });
    true
}

/// Extract an array of strings, ignoring non-string entries.
fn string_list(value: &Value, field: &str) -> Vec<String> {
    value
        .get(field)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Extract an array of port numbers that fit in `u16`.
fn integer_list(value: &Value, field: &str) -> Vec<u16> {
    value
        .get(field)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_u64)
                .filter_map(|port| u16::try_from(port).ok())
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{self as runner, BaseUrls, KeySource};
    use crate::test_server::{TestResponse, TestServer};
    use crate::{EnrichOptions, Provider};
    use nosk_common::{HostState, PortState};
    use nosk_core::correlation::ResponseEvidence;
    use nosk_core::{PortResult, Provenance, Service};
    use std::net::IpAddr;
    use std::time::Duration;

    fn host(raw: &str) -> HostResult {
        let address: IpAddr = raw.parse().expect("ip");
        HostResult::new(address, HostState::Up)
    }

    fn options() -> EnrichOptions {
        EnrichOptions {
            providers: vec![Provider::Shodan],
            rate_limit: 1000.0,
            timeout: Duration::from_secs(5),
        }
    }

    fn urls(server: &TestServer) -> BaseUrls {
        BaseUrls {
            shodan: server.base_url(),
            ..BaseUrls::default()
        }
    }

    const FIXTURE: &str = r#"{
        "ip": "192.0.2.20",
        "ports": [443, 80, 80],
        "cpes": ["cpe:/a:vendor:product:1.0", "cpe:/a:vendor:product:1.0"],
        "hostnames": ["web.example", "www.example"],
        "tags": ["cloud"],
        "vulns": ["CVE-2020-1234", "CVE-2020-1234"]
    }"#;

    #[test]
    fn shodan_merges_ports_hostnames_and_cpes_idempotently() {
        let server = TestServer::start(|_| TestResponse::json(200, FIXTURE));
        let mut hosts = vec![host("192.0.2.20")];
        let options = options();

        runner::run_with(
            &mut hosts,
            &options,
            &urls(&server),
            &KeySource::Explicit(None),
        )
        .expect("first run");

        assert_eq!(
            hosts[0]
                .passive
                .iter()
                .filter(|observation| observation.source == "shodan")
                .count(),
            2,
            "two unique ports"
        );
        assert_eq!(hosts[0].hostname.as_deref(), Some("web.example"));
        let info: Vec<&str> = hosts[0]
            .scripts
            .iter()
            .filter(|finding| finding.kind == "info")
            .map(|finding| finding.output.as_str())
            .collect();
        assert!(info
            .iter()
            .any(|output| output.contains("cpe:/a:vendor:product:1.0")));
        assert!(info.iter().any(|output| output.contains("www.example")));
        let vulns: Vec<&str> = hosts[0]
            .scripts
            .iter()
            .filter(|finding| finding.kind == "vuln")
            .filter_map(|finding| finding.cve.as_deref())
            .collect();
        assert_eq!(vulns, vec!["CVE-2020-1234"]);

        let scripts_after_first = hosts[0].scripts.len();
        runner::run_with(
            &mut hosts,
            &options,
            &urls(&server),
            &KeySource::Explicit(None),
        )
        .expect("second run");

        assert_eq!(
            hosts[0]
                .passive
                .iter()
                .filter(|observation| observation.source == "shodan")
                .count(),
            2,
            "ports must not be duplicated"
        );
        assert_eq!(hosts[0].hostname.as_deref(), Some("web.example"));
        assert_eq!(
            hosts[0].scripts.len(),
            scripts_after_first,
            "findings must not be duplicated"
        );
        assert_eq!(server.requests().len(), 2);
    }

    #[test]
    fn shodan_does_not_overwrite_active_results() {
        let server = TestServer::start(|_| {
            TestResponse::json(
                200,
                r#"{"ports":[80],"cpes":["cpe:/a:vendor:product:9"],"hostnames":["shodan.example"],"vulns":[]}"#,
            )
        });
        let mut host = host("192.0.2.30");
        host.hostname = Some("active.example".to_string());
        host.ports.push(PortResult {
            port: 80,
            proto: Protocol::Tcp,
            state: PortState::Open,
            service: Some(Service {
                name: "http".to_string(),
                cpe: vec!["cpe:/a:active:server:2.0".to_string()],
                ..Service::default()
            }),
            rtt: None,
            evidence: ResponseEvidence::timeout("test", Duration::ZERO),
            provenance: Provenance::Active {
                backend: "test".to_string(),
                technique: "syn".to_string(),
                shard: 0,
            },
        });
        let mut hosts = vec![host];
        runner::run_with(
            &mut hosts,
            &options(),
            &urls(&server),
            &KeySource::Explicit(None),
        )
        .expect("run");

        assert_eq!(hosts[0].hostname.as_deref(), Some("active.example"));
        assert_eq!(hosts[0].ports.len(), 1);
        let service = hosts[0].ports[0].service.as_ref().expect("service");
        assert_eq!(service.name, "http");
        assert_eq!(service.cpe, vec!["cpe:/a:active:server:2.0"]);
        // The Shodan port is still recorded separately as passive data.
        assert_eq!(hosts[0].passive.len(), 1);
    }

    #[test]
    fn shodan_404_is_not_an_error() {
        let server = TestServer::start(|_| TestResponse::json(404, r#"{"detail":"Not Found"}"#));
        let mut hosts = vec![host("192.0.2.40")];
        let report = runner::run_with(
            &mut hosts,
            &options(),
            &urls(&server),
            &KeySource::Explicit(None),
        )
        .expect("run");
        assert!(
            report.errors.is_empty(),
            "unexpected errors: {:?}",
            report.errors
        );
        assert_eq!(report.requests, 1);
        assert!(hosts[0].passive.is_empty());
    }

    #[test]
    fn shodan_http_500_is_reported_and_batch_continues() {
        let server = TestServer::start(|_| TestResponse::json(500, "server error"));
        let mut hosts = vec![host("192.0.2.41"), host("192.0.2.42")];
        let report = runner::run_with(
            &mut hosts,
            &options(),
            &urls(&server),
            &KeySource::Explicit(None),
        )
        .expect("run");
        assert_eq!(report.errors.len(), 2, "one error per host");
        assert_eq!(report.requests, 2, "the batch must continue");
        assert_eq!(hosts.len(), 2, "hosts remain usable");
    }

    #[test]
    fn shodan_invalid_json_is_reported() {
        let server = TestServer::start(|_| TestResponse::json(200, "not json at all"));
        let mut hosts = vec![host("192.0.2.43")];
        let report = runner::run_with(
            &mut hosts,
            &options(),
            &urls(&server),
            &KeySource::Explicit(None),
        )
        .expect("run");
        assert_eq!(report.errors.len(), 1);
        assert!(
            report.errors[0].contains("invalid JSON"),
            "unexpected error: {:?}",
            report.errors
        );
        assert!(hosts[0].passive.is_empty());
    }

    #[test]
    fn shodan_timeout_is_reported() {
        let server = TestServer::start(|_| TestResponse {
            status: 200,
            body: "{}".to_string(),
            delay: Duration::from_millis(500),
        });
        let mut hosts = vec![host("192.0.2.44")];
        let options = EnrichOptions {
            providers: vec![Provider::Shodan],
            rate_limit: 1000.0,
            timeout: Duration::from_millis(100),
        };
        let started = std::time::Instant::now();
        let report = runner::run_with(
            &mut hosts,
            &options,
            &urls(&server),
            &KeySource::Explicit(None),
        )
        .expect("run");
        assert!(started.elapsed() < Duration::from_millis(400));
        assert_eq!(report.errors.len(), 1);
        assert_eq!(report.requests, 1);
    }
}
