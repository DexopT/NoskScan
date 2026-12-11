//! OSV provider.
//!
//! OSV (`https://api.osv.dev`) is free and keyless. For every CPE identified by
//! active scanning that carries a concrete version, the product component is
//! queried as an OSV package with that version. Matches are appended to
//! [`HostResult::scripts`] as `vuln` findings named `osv`.

use nosk_core::{HostResult, ScriptFinding};
use serde_json::{json, Value};

use super::http::{self, HttpClient, ParsedCpe};

/// Source name recorded on findings produced by this module.
const SOURCE: &str = "osv";

/// Enrich hosts that have at least one versioned service CPE.
///
/// Hosts without CPEs issue no request. Each request failure is appended to
/// `errors` and the batch continues with the next CPE or host.
pub(crate) fn enrich(
    hosts: &mut [HostResult],
    base_url: &str,
    client: &mut HttpClient,
    errors: &mut Vec<String>,
) {
    let url = http::join_url(base_url, "v1/query");
    for host in hosts.iter_mut() {
        let address = host.addr;
        let cpes = http::service_cpes(host);
        for cpe in cpes {
            let body = json!({
                "package": { "name": cpe.name },
                "version": cpe.version,
            });
            match client.post_json(&url, &body) {
                Ok(value) => merge(host, &cpe, &value),
                Err(error) => {
                    errors.push(format!("{SOURCE}: {address}: {}: {error}", cpe.id));
                }
            }
        }
    }
}

/// Append one OSV query response to the host.
fn merge(host: &mut HostResult, cpe: &ParsedCpe, value: &Value) {
    let Some(vulns) = value.get("vulns").and_then(Value::as_array) else {
        return;
    };
    for vuln in vulns {
        let Some(id) = vuln.get("id").and_then(Value::as_str) else {
            continue;
        };
        let summary = vuln
            .get("summary")
            .and_then(Value::as_str)
            .or_else(|| vuln.get("details").and_then(Value::as_str))
            .unwrap_or("no summary provided");
        http::push_finding(
            host,
            ScriptFinding {
                kind: "vuln".to_string(),
                name: SOURCE.to_string(),
                output: format!("{}: {id}: {}", cpe.id, truncate(summary, 240)),
                cve: cve_of(vuln, id),
                severity: severity_of(vuln),
            },
        );
    }
}

/// Pick the first CVE alias, falling back to the OSV identifier itself.
fn cve_of(vuln: &Value, id: &str) -> Option<String> {
    if let Some(aliases) = vuln.get("aliases").and_then(Value::as_array) {
        for alias in aliases {
            if let Some(alias) = alias.as_str() {
                if alias.starts_with("CVE-") {
                    return Some(alias.to_string());
                }
            }
        }
    }
    if id.starts_with("CVE-") {
        return Some(id.to_string());
    }
    None
}

/// Derive a severity label from the advisory or its CVSS score.
fn severity_of(vuln: &Value) -> Option<String> {
    if let Some(raw) = vuln
        .get("database_specific")
        .and_then(|specific| specific.get("severity"))
        .and_then(Value::as_str)
    {
        if let Some(severity) = http::normalize_severity(raw) {
            return Some(severity);
        }
    }
    vuln.get("severity")
        .and_then(Value::as_array)
        .and_then(|entries| {
            entries.iter().find_map(|entry| {
                let raw = entry.get("score").and_then(Value::as_str)?;
                let score = raw.trim().parse::<f64>().ok()?;
                http::severity_from_score(score)
            })
        })
}

/// Shorten long advisory text for a single-line finding.
fn truncate(text: &str, limit: usize) -> String {
    let single_line: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if single_line.chars().count() <= limit {
        return single_line;
    }
    let mut shortened: String = single_line.chars().take(limit.saturating_sub(3)).collect();
    shortened.push_str("...");
    shortened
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

    const FIXTURE: &str = r#"{
        "vulns": [
            {
                "id": "OSV-2023-0001",
                "summary": "Buffer overflow in product",
                "aliases": ["CVE-2023-1234"],
                "database_specific": { "severity": "HIGH" }
            },
            {
                "id": "CVE-2023-9999",
                "summary": "Remote code execution in product",
                "aliases": [],
                "severity": [ { "type": "CVSS_V3", "score": "9.8" } ]
            },
            { "summary": "missing id is skipped" }
        ]
    }"#;

    fn host_with_cpe(address: &str, cpe: &str) -> HostResult {
        let address: IpAddr = address.parse().expect("ip");
        let mut host = HostResult::new(address, HostState::Up);
        host.ports.push(PortResult {
            port: 443,
            proto: nosk_common::Protocol::Tcp,
            state: PortState::Open,
            service: Some(Service {
                name: "https".to_string(),
                cpe: vec![cpe.to_string()],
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
        host
    }

    fn options() -> EnrichOptions {
        EnrichOptions {
            providers: vec![Provider::Osv],
            rate_limit: 1000.0,
            timeout: Duration::from_secs(5),
        }
    }

    fn urls(server: &TestServer) -> BaseUrls {
        BaseUrls {
            osv: server.base_url(),
            ..BaseUrls::default()
        }
    }

    #[test]
    fn osv_maps_response_to_findings_with_cve_and_severity() {
        let server = TestServer::start(|_| TestResponse::json(200, FIXTURE));
        let mut hosts = vec![host_with_cpe(
            "192.0.2.50",
            "cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*",
        )];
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
        assert_eq!(
            hosts[0].scripts.len(),
            2,
            "advisories without ids are skipped"
        );
        let findings = &hosts[0].scripts;
        assert!(findings.iter().all(|finding| finding.kind == "vuln"));
        assert!(findings.iter().all(|finding| finding.name == "osv"));
        assert_eq!(findings[0].cve.as_deref(), Some("CVE-2023-1234"));
        assert_eq!(findings[0].severity.as_deref(), Some("high"));
        assert_eq!(findings[1].cve.as_deref(), Some("CVE-2023-9999"));
        assert_eq!(findings[1].severity.as_deref(), Some("critical"));

        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "POST");
        assert_eq!(requests[0].path, "/v1/query");
        let body: Value = serde_json::from_str(&requests[0].body).expect("request json");
        assert_eq!(body["package"]["name"], "product");
        assert_eq!(body["version"], "1.2.3");
    }

    #[test]
    fn osv_skips_hosts_without_cpes() {
        let server = TestServer::start(|_| TestResponse::json(200, FIXTURE));
        let mut bare = HostResult::new("192.0.2.51".parse().expect("ip"), HostState::Up);
        bare.ports.push(PortResult {
            port: 22,
            proto: nosk_common::Protocol::Tcp,
            state: PortState::Open,
            service: Some(Service {
                name: "ssh".to_string(),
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
        let mut hosts = vec![bare];
        let report = runner::run_with(
            &mut hosts,
            &options(),
            &urls(&server),
            &KeySource::Explicit(None),
        )
        .expect("run");
        assert!(server.requests().is_empty());
        assert_eq!(report.requests, 0);
        assert!(report.errors.is_empty());
        assert!(hosts[0].scripts.is_empty());
    }

    #[test]
    fn osv_findings_are_idempotent() {
        let server = TestServer::start(|_| TestResponse::json(200, FIXTURE));
        let mut hosts = vec![host_with_cpe("192.0.2.52", "cpe:/a:vendor:product:1.2.3")];
        let options = options();
        runner::run_with(
            &mut hosts,
            &options,
            &urls(&server),
            &KeySource::Explicit(None),
        )
        .expect("first run");
        let count = hosts[0].scripts.len();
        runner::run_with(
            &mut hosts,
            &options,
            &urls(&server),
            &KeySource::Explicit(None),
        )
        .expect("second run");
        assert_eq!(hosts[0].scripts.len(), count);
    }

    #[test]
    fn osv_failure_is_reported_and_hosts_stay_usable() {
        let server = TestServer::start(|_| TestResponse::json(500, "boom"));
        let mut hosts = vec![host_with_cpe("192.0.2.53", "cpe:/a:vendor:product:1.2.3")];
        let report = runner::run_with(
            &mut hosts,
            &options(),
            &urls(&server),
            &KeySource::Explicit(None),
        )
        .expect("run");
        assert_eq!(report.errors.len(), 1);
        assert!(report.errors[0].starts_with("osv:"), "{:?}", report.errors);
        assert_eq!(report.requests, 1);
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].ports.len(), 1);
    }
}
