//! Blocking HTTP transport, shared rate limiting, and the batch runner for the
//! external enrichment providers.
//!
//! Everything in this module is compiled only with the crate's `http` feature.

use std::time::{Duration, Instant};

use nosk_common::{Error, Result};
use nosk_core::{HostResult, ScriptFinding};
use serde_json::Value;

use crate::{osv, shodan, vulners, EnrichOptions, EnrichmentReport, Provider};

pub(crate) const VULNERS_KEY_ENV: &str = "NOSK_VULNERS_API_KEY";

/// Base URLs of the external services.
///
/// The defaults point at the real services. Tests replace individual entries
/// with a local server so no test needs network access.
#[derive(Clone, Debug)]
pub(crate) struct BaseUrls {
    pub(crate) shodan: String,
    pub(crate) osv: String,
    pub(crate) vulners: String,
}

impl Default for BaseUrls {
    fn default() -> Self {
        Self {
            shodan: "https://internetdb.shodan.io".to_string(),
            osv: "https://api.osv.dev".to_string(),
            vulners: "https://vulners.com".to_string(),
        }
    }
}

/// Where the Vulners API key comes from.
#[derive(Clone, Debug)]
pub(crate) enum KeySource {
    /// Read `NOSK_VULNERS_API_KEY` from the process environment.
    Env,
    /// Use an explicit key, or treat `None` as definitely absent.
    ///
    /// Only the tests construct this variant; production reads the environment.
    #[allow(dead_code)]
    Explicit(Option<String>),
}

/// Run the selected providers with the real service endpoints and environment
/// API key.
pub(crate) fn run(hosts: &mut [HostResult], options: &EnrichOptions) -> Result<EnrichmentReport> {
    run_with(hosts, options, &BaseUrls::default(), &KeySource::Env)
}

/// Run the selected providers with injectable endpoints and key source.
pub(crate) fn run_with(
    hosts: &mut [HostResult],
    options: &EnrichOptions,
    urls: &BaseUrls,
    keys: &KeySource,
) -> Result<EnrichmentReport> {
    let providers = dedupe_providers(&options.providers);
    // Validate configuration before issuing any request so a missing key cannot
    // leave a partially enriched batch behind.
    let vulners_key = if providers.contains(&Provider::Vulners) {
        Some(resolve_vulners_key(keys)?)
    } else {
        None
    };

    let mut client = HttpClient::new(options.rate_limit, options.timeout);
    let mut report = EnrichmentReport::default();
    let before: Vec<HostFingerprint> = hosts.iter().map(fingerprint).collect();

    for provider in providers {
        match provider {
            Provider::Shodan => {
                shodan::enrich(hosts, &urls.shodan, &mut client, &mut report.errors);
            }
            Provider::Osv => {
                osv::enrich(hosts, &urls.osv, &mut client, &mut report.errors);
            }
            Provider::Vulners => {
                if let Some(key) = vulners_key.as_deref() {
                    vulners::enrich(hosts, &urls.vulners, key, &mut client, &mut report.errors);
                }
            }
        }
    }

    report.requests = client.requests();
    report.enriched_hosts = hosts
        .iter()
        .zip(before.iter())
        .filter(|(host, old)| fingerprint(host) != **old)
        .count();
    Ok(report)
}

/// Remove duplicate providers while preserving first-seen order.
fn dedupe_providers(providers: &[Provider]) -> Vec<Provider> {
    let mut unique = Vec::with_capacity(providers.len());
    for provider in providers {
        if !unique.contains(provider) {
            unique.push(*provider);
        }
    }
    unique
}

/// Resolve the Vulners API key or return a configuration error.
fn resolve_vulners_key(source: &KeySource) -> Result<String> {
    let key = match source {
        KeySource::Explicit(key) => key.clone(),
        KeySource::Env => std::env::var(VULNERS_KEY_ENV).ok(),
    };
    match key {
        Some(key) if !key.trim().is_empty() => Ok(key),
        _ => Err(Error::config(format!(
            "vulners: {VULNERS_KEY_ENV} is not set; export it or drop the vulners provider"
        ))),
    }
}

/// Snapshot of the fields enrichment may change, used to count enriched hosts.
#[derive(PartialEq, Eq)]
struct HostFingerprint {
    hostname: Option<String>,
    passive: usize,
    scripts: usize,
}

fn fingerprint(host: &HostResult) -> HostFingerprint {
    HostFingerprint {
        hostname: host.hostname.clone(),
        passive: host.passive.len(),
        scripts: host.scripts.len(),
    }
}

/// Join a base URL and a path without producing double slashes.
pub(crate) fn join_url(base: &str, path: &str) -> String {
    format!(
        "{}/{}",
        base.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

/// A per-request failure. `status` is `Some` when a response was received.
#[derive(Debug)]
pub(crate) struct HttpError {
    pub(crate) status: Option<u16>,
    pub(crate) message: String,
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.message)
    }
}

impl HttpError {
    fn transport(error: ureq::Error) -> Self {
        let status = match &error {
            ureq::Error::StatusCode(code) => Some(*code),
            _ => None,
        };
        Self {
            status,
            message: error.to_string(),
        }
    }

    fn body(status: u16, error: ureq::Error) -> Self {
        Self {
            status: Some(status),
            message: format!("could not read response body: {error}"),
        }
    }
}

/// Blocking JSON HTTP client with shared rate limiting and a request counter.
pub(crate) struct HttpClient {
    agent: ureq::Agent,
    limiter: RateLimiter,
    requests: usize,
}

impl HttpClient {
    pub(crate) fn new(rate_limit: f64, timeout: Duration) -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .http_status_as_error(false)
            .build();
        Self {
            agent: ureq::Agent::new_with_config(config),
            limiter: RateLimiter::new(rate_limit),
            requests: 0,
        }
    }

    pub(crate) fn requests(&self) -> usize {
        self.requests
    }

    pub(crate) fn get_json(&mut self, url: &str) -> std::result::Result<Value, HttpError> {
        self.limiter.wait();
        self.requests += 1;
        let response = self.agent.get(url).call().map_err(HttpError::transport)?;
        decode_json(response)
    }

    pub(crate) fn post_json(
        &mut self,
        url: &str,
        body: &Value,
    ) -> std::result::Result<Value, HttpError> {
        let payload = serde_json::to_vec(body).map_err(|error| HttpError {
            status: None,
            message: format!("could not encode request body: {error}"),
        })?;
        self.limiter.wait();
        self.requests += 1;
        let response = self
            .agent
            .post(url)
            .header("content-type", "application/json")
            .send(payload)
            .map_err(HttpError::transport)?;
        decode_json(response)
    }
}

fn decode_json(
    mut response: ureq::http::Response<ureq::Body>,
) -> std::result::Result<Value, HttpError> {
    let status = response.status().as_u16();
    let body = response
        .body_mut()
        .read_to_string()
        .map_err(|error| HttpError::body(status, error))?;
    if !(200..300).contains(&status) {
        return Err(HttpError {
            status: Some(status),
            message: format!("HTTP {status}"),
        });
    }
    serde_json::from_str(&body).map_err(|error| HttpError {
        status: Some(status),
        message: format!("invalid JSON response: {error}"),
    })
}

/// Sleeper that spaces requests at a fixed maximum rate.
pub(crate) struct RateLimiter {
    interval: Duration,
    next: Instant,
}

impl RateLimiter {
    pub(crate) fn new(rate_limit: f64) -> Self {
        let interval = if rate_limit.is_finite() && rate_limit > 0.0 {
            // Cap the interval so absurdly small rates cannot overflow
            // `Duration::from_secs_f64`.
            let seconds = (1.0 / rate_limit).min(86_400.0);
            Duration::from_secs_f64(seconds)
        } else {
            Duration::ZERO
        };
        Self {
            interval,
            next: Instant::now(),
        }
    }

    /// Sleep until the next request slot is available.
    pub(crate) fn wait(&mut self) {
        if self.interval.is_zero() {
            return;
        }
        let now = Instant::now();
        if self.next > now {
            std::thread::sleep(self.next - now);
        }
        self.next = Instant::now() + self.interval;
    }
}

/// Append a finding unless an identical one is already present.
pub(crate) fn push_finding(host: &mut HostResult, finding: ScriptFinding) -> bool {
    let duplicate = host.scripts.iter().any(|existing| {
        existing.kind == finding.kind
            && existing.name == finding.name
            && existing.output == finding.output
            && existing.cve == finding.cve
    });
    if duplicate {
        return false;
    }
    host.scripts.push(finding);
    true
}

/// Fill a hostname only when the host does not already have one.
pub(crate) fn fill_hostname(host: &mut HostResult, name: &str) -> bool {
    if host.hostname.is_some() {
        return false;
    }
    let trimmed = name.trim().trim_end_matches('.').trim();
    if trimmed.is_empty() {
        return false;
    }
    host.hostname = Some(trimmed.to_string());
    true
}

/// A CPE identifier split into the parts the providers need.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ParsedCpe {
    /// Normalized `cpe:/part:vendor:product:version` identifier.
    pub(crate) id: String,
    /// Product component, used as the OSV package name.
    pub(crate) name: String,
    /// Concrete version component.
    pub(crate) version: String,
}

/// Collect concrete, versioned CPEs from the services found by active scanning.
///
/// CPEs without a concrete version, and CPEs on hosts without identified
/// services, are skipped because neither provider can produce a vetted match.
pub(crate) fn service_cpes(host: &HostResult) -> Vec<ParsedCpe> {
    let mut cpes = Vec::new();
    for service in host.ports.iter().filter_map(|port| port.service.as_ref()) {
        for raw in &service.cpe {
            if let Some(cpe) = parse_cpe(raw) {
                if !cpes.contains(&cpe) {
                    cpes.push(cpe);
                }
            }
        }
    }
    cpes
}

/// Parse a CPE 2.2 (`cpe:/...`) or CPE 2.3 (`cpe:2.3:...`) identifier.
///
/// Returns `None` for malformed identifiers and for wildcard/unknown versions.
pub(crate) fn parse_cpe(raw: &str) -> Option<ParsedCpe> {
    let trimmed = raw.trim();
    let rest = if let Some(rest) = trimmed.strip_prefix("cpe:2.3:") {
        rest
    } else {
        trimmed.strip_prefix("cpe:/")?
    };
    let fields = split_cpe_fields(rest);
    let part = decode_cpe_component(fields.first()?);
    let vendor = decode_cpe_component(fields.get(1)?);
    let product = decode_cpe_component(fields.get(2)?);
    let version = decode_cpe_component(fields.get(3)?);
    if product.is_empty()
        || product == "*"
        || version.is_empty()
        || version == "*"
        || version == "-"
    {
        return None;
    }
    Some(ParsedCpe {
        id: format!("cpe:/{part}:{vendor}:{product}:{version}"),
        name: product,
        version,
    })
}

/// Split CPE components on `:` while keeping escaped `\:` sequences intact.
fn split_cpe_fields(raw: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                current.push(ch);
                if let Some(escaped) = chars.next() {
                    current.push(escaped);
                }
            }
            ':' => fields.push(std::mem::take(&mut current)),
            _ => current.push(ch),
        }
    }
    fields.push(current);
    fields
}

/// Decode the backslash escapes used inside CPE components.
fn decode_cpe_component(raw: &str) -> String {
    let mut decoded = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(escaped) = chars.next() {
                decoded.push(escaped);
            }
        } else {
            decoded.push(ch);
        }
    }
    decoded.trim().to_string()
}

/// Normalize a severity label reported by a provider.
pub(crate) fn normalize_severity(raw: &str) -> Option<String> {
    let value = raw.trim().to_ascii_lowercase();
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

/// Classify a CVSS base score into a coarse severity label.
pub(crate) fn severity_from_score(score: f64) -> Option<String> {
    let label = if score >= 9.0 {
        "critical"
    } else if score >= 7.0 {
        "high"
    } else if score >= 4.0 {
        "medium"
    } else if score > 0.0 {
        "low"
    } else {
        return None;
    };
    Some(label.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_server::{TestResponse, TestServer};
    use crate::{EnrichOptions, Provider};
    use nosk_common::HostState;
    use std::net::IpAddr;

    #[test]
    fn cpe_23_parses_product_and_version() {
        let cpe = parse_cpe("cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*").expect("valid cpe 2.3");
        assert_eq!(cpe.name, "product");
        assert_eq!(cpe.version, "1.2.3");
        assert_eq!(cpe.id, "cpe:/a:vendor:product:1.2.3");
    }

    #[test]
    fn cpe_22_parses_and_decodes_escapes() {
        let cpe = parse_cpe("cpe:/a:vendor:pro\\:duct:2.0").expect("valid cpe 2.2");
        assert_eq!(cpe.name, "pro:duct");
        assert_eq!(cpe.version, "2.0");
    }

    #[test]
    fn cpe_without_version_is_rejected() {
        assert!(parse_cpe("cpe:/a:vendor:product:*").is_none());
        assert!(parse_cpe("cpe:/a:vendor:product").is_none());
        assert!(parse_cpe("not-a-cpe").is_none());
    }

    #[test]
    fn rate_limit_spaces_requests() {
        let server = TestServer::start(|_| {
            TestResponse::json(200, r#"{"ports":[],"cpes":[],"hostnames":[]}"#)
        });
        let urls = BaseUrls {
            shodan: server.base_url(),
            ..BaseUrls::default()
        };
        let addresses: Vec<IpAddr> = ["192.0.2.20", "192.0.2.21"]
            .iter()
            .map(|raw| raw.parse().expect("ip"))
            .collect();
        let mut hosts: Vec<HostResult> = addresses
            .iter()
            .map(|address| HostResult::new(*address, HostState::Up))
            .collect();
        let options = EnrichOptions {
            providers: vec![Provider::Shodan],
            rate_limit: 2.0,
            timeout: Duration::from_secs(5),
        };
        let report = run_with(&mut hosts, &options, &urls, &KeySource::Explicit(None))
            .expect("run enrichment");

        let requests = server.requests();
        assert_eq!(requests.len(), 2, "one request per host");
        assert_eq!(report.requests, 2);
        let gap = requests[1]
            .at
            .duration_since(requests[0].at)
            .max(Duration::ZERO);
        assert!(
            gap >= Duration::from_millis(400),
            "requests were not rate limited: gap {gap:?}"
        );
    }

    #[test]
    fn duplicate_providers_run_once() {
        let providers = dedupe_providers(&[
            Provider::Shodan,
            Provider::Osv,
            Provider::Shodan,
            Provider::Osv,
        ]);
        assert_eq!(providers, vec![Provider::Shodan, Provider::Osv]);
    }

    #[test]
    fn non_positive_rate_limit_disables_waiting() {
        let mut limiter = RateLimiter::new(0.0);
        let started = Instant::now();
        limiter.wait();
        limiter.wait();
        assert!(started.elapsed() < Duration::from_millis(50));
    }
}
