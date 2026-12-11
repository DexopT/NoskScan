//! Vulners provider.
//!
//! Vulners requires an API key in `NOSK_VULNERS_API_KEY`. Versioned service
//! CPEs are posted to the documented `api/v3/search/id/` endpoint, and matches
//! are appended to [`HostResult::scripts`] as `vuln` findings named `vulners`.
//!
//! Selecting this provider without a key is a configuration error: the API key
//! is validated before any request is issued.

use nosk_core::{HostResult, ScriptFinding};
use serde_json::{json, Value};

use super::http::{self, HttpClient, ParsedCpe};

/// Source name recorded on findings produced by this module.
const SOURCE: &str = "vulners";

/// Enrich hosts that have at least one versioned service CPE.
///
/// Each request failure is appended to `errors`; the batch continues.
pub(crate) fn enrich(
    hosts: &mut [HostResult],
    base_url: &str,
    api_key: &str,
    client: &mut HttpClient,
    errors: &mut Vec<String>,
) {
    let url = http::join_url(base_url, "api/v3/search/id/");
    for host in hosts.iter_mut() {
        let address = host.addr;
        let cpes = http::service_cpes(host);
        for cpe in cpes {
            let body = json!({ "id": cpe.id, "apiKey": api_key });
            match client.post_json(&url, &body) {
                Ok(value) => {
                    if let Err(error) = merge(host, &cpe, &value) {
                        errors.push(format!("{SOURCE}: {address}: {}: {error}", cpe.id));
                    }
                }
                Err(error) => {
                    errors.push(format!("{SOURCE}: {address}: {}: {error}", cpe.id));
                }
            }
        }
    }
}

/// Append one Vulners search response to the host.
///
/// Returns an error when the service reports a failure in the response body.
fn merge(host: &mut HostResult, cpe: &ParsedCpe, value: &Value) -> Result<usize, String> {
    let status = value.get("result").and_then(Value::as_str).unwrap_or("");
    if status != "OK" {
        let detail = value
            .get("data")
            .and_then(|data| data.get("error"))
            .and_then(Value::as_str)
            .unwrap_or("unknown error");
        return Err(format!("Vulners returned {status}: {detail}"));
    }

    let Some(vulnerabilities) = value.get("data").and_then(|data| data.get("vulners")) else {
        return Ok(0);
    };

    let mut added = 0;
    match vulnerabilities {
        Value::Object(entries) => {
            for (id, entry) in entries {
                if push_vulnerability(host, cpe, id, entry) {
                    added += 1;
                }
            }
        }
        Value::Array(entries) => {
            for entry in entries {
                let id = entry.get("id").and_then(Value::as_str).unwrap_or("unknown");
                if push_vulnerability(host, cpe, id, entry) {
                    added += 1;
                }
            }
        }
        _ => {}
    }
    Ok(added)
}

/// Append a single vulnerability entry unless an identical finding exists.
fn push_vulnerability(host: &mut HostResult, cpe: &ParsedCpe, id: &str, entry: &Value) -> bool {
    let title = entry
        .get("title")
        .and_then(Value::as_str)
        .or_else(|| entry.get("description").and_then(Value::as_str))
        .unwrap_or("no title provided");
    let cve = if id.starts_with("CVE-") {
        Some(id.to_string())
    } else {
        None
    };
    http::push_finding(
        host,
        ScriptFinding {
            kind: "vuln".to_string(),
            name: SOURCE.to_string(),
            output: format!("{}: {id}: {}", cpe.id, truncate(title, 240)),
            cve,
            severity: severity_of(entry),
        },
    )
}

/// Derive a severity label from the CVSS block of a Vulners entry.
fn severity_of(entry: &Value) -> Option<String> {
    let cvss = entry.get("cvss");
    if let Some(raw) = cvss
        .and_then(|cvss| cvss.get("severity"))
        .and_then(Value::as_str)
    {
        if let Some(severity) = http::normalize_severity(raw) {
            return Some(severity);
        }
    }
    let score = cvss.and_then(|cvss| {
        cvss.get("score").and_then(Value::as_f64).or_else(|| {
            cvss.get("score")
                .and_then(Value::as_str)
                .and_then(|raw| raw.trim().parse::<f64>().ok())
        })
    });
    score.and_then(http::severity_from_score)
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
    use crate::http::{BaseUrls, KeySource};
    use crate::test_server::{TestResponse, TestServer};
    use crate::{http as runner, EnrichOptions, Provider};
    use nosk_common::{HostState, PortState};
    use nosk_core::correlation::ResponseEvidence;
    use nosk_core::{PortResult, Provenance, Service};
    use std::net::IpAddr;
    use std::time::Duration;

    const FIXTURE: &str = r#"{
        "result": "OK",
        "data": {
            "reference": ["cpe:/a:vendor:product:1.2.3"],
            "vulners": {
                "CVE-2020-1111": {
                    "id": "CVE-2020-1111",
                    "type": "cve",
                    "title": "Example remote code execution",
                    "cvss": { "score": 9.8, "severity": "critical" }
                },
                "OSV-2020-2": {
                    "id": "OSV-2020-2",
                    "type": "osv",
                    "title": "Non-CVE advisory",
                    "cvss": { "score": 5.0 }
                }
            }
        }
    }"#;

    fn host_with_cpe(address: &str) -> HostResult {
        let address: IpAddr = address.parse().expect("ip");
        let mut host = HostResult::new(address, HostState::Up);
        host.ports.push(PortResult {
            port: 443,
            proto: nosk_common::Protocol::Tcp,
            state: PortState::Open,
            service: Some(Service {
                name: "https".to_string(),
                cpe: vec!["cpe:/a:vendor:product:1.2.3".to_string()],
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
            providers: vec![Provider::Vulners],
            rate_limit: 1000.0,
            timeout: Duration::from_secs(5),
        }
    }

    #[test]
    fn vulners_requires_an_api_key() {
        let server = TestServer::start(|_| TestResponse::json(200, "{}"));
        let urls = BaseUrls {
            vulners: server.base_url(),
            ..BaseUrls::default()
        };
        let mut hosts = vec![host_with_cpe("192.0.2.60")];
        let error = runner::run_with(&mut hosts, &options(), &urls, &KeySource::Explicit(None))
            .expect_err("missing key must fail");
        assert!(
            error.to_string().contains("NOSK_VULNERS_API_KEY"),
            "unexpected error: {error}"
        );
        assert!(
            server.requests().is_empty(),
            "configuration must be validated before any request"
        );
        assert!(hosts[0].scripts.is_empty());
    }

    #[test]
    fn vulners_parses_fixture_into_findings() {
        let server = TestServer::start(|_| TestResponse::json(200, FIXTURE));
        let urls = BaseUrls {
            vulners: server.base_url(),
            ..BaseUrls::default()
        };
        let mut hosts = vec![host_with_cpe("192.0.2.61")];
        let report = runner::run_with(
            &mut hosts,
            &options(),
            &urls,
            &KeySource::Explicit(Some("test-key".to_string())),
        )
        .expect("run");

        assert!(
            report.errors.is_empty(),
            "unexpected errors: {:?}",
            report.errors
        );
        assert_eq!(report.requests, 1);
        assert_eq!(hosts[0].scripts.len(), 2);
        let cve = hosts[0]
            .scripts
            .iter()
            .find(|finding| finding.cve.as_deref() == Some("CVE-2020-1111"))
            .expect("CVE finding");
        assert_eq!(cve.severity.as_deref(), Some("critical"));
        assert_eq!(cve.kind, "vuln");
        assert_eq!(cve.name, "vulners");
        assert!(cve.output.contains("Example remote code execution"));
        let non_cve = hosts[0]
            .scripts
            .iter()
            .find(|finding| finding.output.contains("OSV-2020-2"))
            .expect("non-CVE finding");
        assert_eq!(non_cve.cve, None);
        assert_eq!(non_cve.severity.as_deref(), Some("medium"));

        let requests = server.requests();
        assert_eq!(requests[0].method, "POST");
        assert_eq!(requests[0].path, "/api/v3/search/id/");
        let body: Value = serde_json::from_str(&requests[0].body).expect("request json");
        assert_eq!(body["id"], "cpe:/a:vendor:product:1.2.3");
        assert_eq!(body["apiKey"], "test-key");
    }

    #[test]
    fn vulners_error_response_is_reported() {
        let server = TestServer::start(|_| {
            TestResponse::json(200, r#"{"result":"ERROR","data":{"error":"bad api key"}}"#)
        });
        let urls = BaseUrls {
            vulners: server.base_url(),
            ..BaseUrls::default()
        };
        let mut hosts = vec![host_with_cpe("192.0.2.62")];
        let report = runner::run_with(
            &mut hosts,
            &options(),
            &urls,
            &KeySource::Explicit(Some("test-key".to_string())),
        )
        .expect("run");
        assert_eq!(report.errors.len(), 1);
        assert!(
            report.errors[0].contains("bad api key"),
            "unexpected error: {:?}",
            report.errors
        );
        assert!(hosts[0].scripts.is_empty());
    }

    #[test]
    fn vulners_skips_hosts_without_cpes() {
        let server = TestServer::start(|_| TestResponse::json(200, FIXTURE));
        let urls = BaseUrls {
            vulners: server.base_url(),
            ..BaseUrls::default()
        };
        let mut hosts = vec![HostResult::new(
            "192.0.2.63".parse().expect("ip"),
            HostState::Up,
        )];
        let report = runner::run_with(
            &mut hosts,
            &options(),
            &urls,
            &KeySource::Explicit(Some("test-key".to_string())),
        )
        .expect("run");
        assert_eq!(report.requests, 0);
        assert!(server.requests().is_empty());
        assert!(report.errors.is_empty());
    }
}
