//! Enrichment providers for hostnames, geolocation, and service metadata.
//!
//! Providers run after the scan and before reporting. Each provider records its
//! name on the result so an enriched field is always attributable.
//!
//! Two kinds of enrichment are available:
//!
//! * [`ReverseDns`] and [`StaticLabels`] are always compiled in. They are local
//!   or system-resolver based and add no third-party runtime dependencies.
//! * The external, network-backed providers ([`Provider::Shodan`],
//!   [`Provider::Osv`], and [`Provider::Vulners`]) used by [`enrich_hosts`] are
//!   gated behind the crate's `http` feature so the default build and release
//!   packaging stay dependency-light. A binary that wants them must enable
//!   `nosk-enrich/http` (the CLI does this from its own `enrich` feature).
//!
//! # Precedence
//!
//! Enrichment never overwrites data learned by active scanning:
//!
//! * [`HostResult::hostname`] is only filled when it is currently empty.
//! * [`HostResult::ports`], [`HostResult::os`], and service details are never
//!   modified. External port data is appended to
//!   [`HostResult::passive`] as [`PassiveObservation`] values attributable to
//!   their source.
//! * External vulnerability and CPE data is appended to [`HostResult::scripts`]
//!   as [`ScriptFinding`] values; values already present are not duplicated.

#![deny(missing_docs)]

use std::net::IpAddr;
use std::time::Duration;

#[cfg(not(feature = "http"))]
use nosk_common::Error;
use nosk_common::Result;
use nosk_core::HostResult;

#[cfg(feature = "http")]
mod http;
#[cfg(feature = "http")]
mod osv;
#[cfg(feature = "http")]
mod shodan;
#[cfg(all(test, feature = "http"))]
mod test_server;
#[cfg(feature = "http")]
mod vulners;

/// A provider that adds metadata to scan results.
pub trait Enricher: Send + Sync {
    /// Stable provider name.
    fn name(&self) -> &'static str;

    /// Enrich a batch of host results.
    fn enrich(&self, hosts: &mut [HostResult]) -> Result<()>;
}

/// Function used to resolve an address back to a hostname.
///
/// Tests inject a deterministic resolver; production builds use the system
/// resolver through [`dns_lookup`].
type Resolver = fn(IpAddr) -> Option<String>;

/// Reverse-DNS lookups for hosts without a hostname.
///
/// The lookup uses a real PTR query (`getnameinfo` through the `dns-lookup`
/// crate). A configured timeout is best-effort: the blocking resolver runs on a
/// helper thread and is abandoned when the deadline passes.
#[derive(Clone, Copy, Debug)]
pub struct ReverseDns {
    timeout: Option<Duration>,
    resolver: Resolver,
}

impl ReverseDns {
    /// Create a provider with an explicit lookup timeout.
    pub const fn with_timeout(timeout: Duration) -> Self {
        Self {
            timeout: Some(timeout),
            resolver: system_lookup,
        }
    }
}

impl Default for ReverseDns {
    fn default() -> Self {
        Self {
            timeout: None,
            resolver: system_lookup,
        }
    }
}

impl Enricher for ReverseDns {
    fn name(&self) -> &'static str {
        "reverse-dns"
    }

    fn enrich(&self, hosts: &mut [HostResult]) -> Result<()> {
        for host in hosts.iter_mut() {
            // A hostname discovered by the scan is authoritative.
            if host.hostname.is_some() {
                continue;
            }
            if let Some(name) = lookup_with_timeout(self.resolver, host.addr, self.timeout) {
                host.hostname = Some(name);
            }
        }
        Ok(())
    }
}

/// Perform a real PTR lookup through the operating system resolver.
fn system_lookup(address: IpAddr) -> Option<String> {
    dns_lookup::lookup_addr(&address).ok()
}

/// Run `resolver` with an optional deadline.
///
/// With a timeout the blocking lookup runs on a detached helper thread; if the
/// resolver does not answer in time the host is simply left without a hostname.
fn lookup_with_timeout(
    resolver: Resolver,
    address: IpAddr,
    timeout: Option<Duration>,
) -> Option<String> {
    let Some(timeout) = timeout else {
        return resolver(address).as_deref().and_then(normalize_hostname);
    };
    if timeout.is_zero() {
        return None;
    }
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(resolver(address));
    });
    match receiver.recv_timeout(timeout) {
        Ok(name) => name.as_deref().and_then(normalize_hostname),
        Err(_) => None,
    }
}

/// Normalize a PTR answer, rejecting empty names and literal addresses.
fn normalize_hostname(name: &str) -> Option<String> {
    let trimmed = name.trim().trim_end_matches('.').trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(trimmed.to_string())
}

/// Static label provider used by tests and offline scans.
#[derive(Clone, Debug, Default)]
pub struct StaticLabels {
    labels: Vec<(IpAddr, String)>,
}

impl StaticLabels {
    /// Create a label provider from explicit address and name pairs.
    pub fn new(labels: Vec<(IpAddr, String)>) -> Self {
        Self { labels }
    }
}

impl Enricher for StaticLabels {
    fn name(&self) -> &'static str {
        "static-labels"
    }

    fn enrich(&self, hosts: &mut [HostResult]) -> Result<()> {
        for host in hosts.iter_mut() {
            if let Some((_, label)) = self
                .labels
                .iter()
                .find(|(address, _)| *address == host.addr)
            {
                host.hostname = Some(label.clone());
            }
        }
        Ok(())
    }
}

/// Run every provider in order.
pub fn enrich_all(hosts: &mut [HostResult], providers: &[&dyn Enricher]) -> Result<()> {
    for provider in providers {
        provider.enrich(hosts)?;
    }
    Ok(())
}

/// An external enrichment provider.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Provider {
    /// Shodan InternetDB: ports, CPEs, hostnames, and known CVEs per address.
    ///
    /// Uses `https://internetdb.shodan.io/<ip>` and requires no API key.
    Shodan,
    /// OSV: vulnerability lookups for CPEs identified by active scanning.
    ///
    /// Uses `https://api.osv.dev/v1/query` and requires no API key.
    Osv,
    /// Vulners: vulnerability lookups for CPEs identified by active scanning.
    ///
    /// Requires the `NOSK_VULNERS_API_KEY` environment variable.
    Vulners,
}

impl Provider {
    /// Parse a provider name as used by CLI selection (`shodan`, `osv`,
    /// `vulners`). Matching is ASCII case-insensitive; `all` is not a provider
    /// and returns `None`.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "shodan" => Some(Self::Shodan),
            "osv" => Some(Self::Osv),
            "vulners" => Some(Self::Vulners),
            _ => None,
        }
    }
}

/// Configuration for [`enrich_hosts`].
#[derive(Clone, Debug)]
pub struct EnrichOptions {
    /// Providers to run, in order. Duplicates are ignored.
    pub providers: Vec<Provider>,
    /// Maximum number of HTTP requests per second across all selected
    /// providers. Defaults to `1.0`, Shodan's documented limit. A non-positive
    /// or non-finite value disables rate limiting.
    pub rate_limit: f64,
    /// Per-request timeout. Defaults to ten seconds.
    pub timeout: Duration,
}

impl Default for EnrichOptions {
    fn default() -> Self {
        Self {
            providers: Vec::new(),
            rate_limit: 1.0,
            timeout: Duration::from_secs(10),
        }
    }
}

impl EnrichOptions {
    /// Create options that run the given providers with the default rate limit
    /// and timeout.
    pub fn new(providers: Vec<Provider>) -> Self {
        Self {
            providers,
            ..Self::default()
        }
    }
}

/// Outcome of one [`enrich_hosts`] call.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EnrichmentReport {
    /// Number of HTTP requests attempted, including failed requests.
    pub requests: usize,
    /// Number of hosts that gained at least one field, observation, or finding.
    pub enriched_hosts: usize,
    /// Per-host and per-provider failures. A failure never aborts the batch.
    pub errors: Vec<String>,
}

/// Enrich a batch of hosts using the selected external providers.
///
/// The call is blocking. Every provider failure is recorded in
/// [`EnrichmentReport::errors`] and the remaining hosts and providers continue;
/// only configuration errors, such as selecting [`Provider::Vulners`] without
/// an API key, return an [`Err`].
///
/// When the crate is built without the `http` feature, selecting any provider
/// returns a configuration error.
pub fn enrich_hosts(hosts: &mut [HostResult], options: &EnrichOptions) -> Result<EnrichmentReport> {
    if options.providers.is_empty() {
        return Ok(EnrichmentReport::default());
    }
    #[cfg(feature = "http")]
    {
        http::run(hosts, options)
    }
    #[cfg(not(feature = "http"))]
    {
        let _ = (hosts, options);
        Err(Error::config(
            "nosk-enrich was built without the `http` feature; \
             enable it to use external enrichment providers",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nosk_common::HostState;

    #[test]
    fn static_labels_apply() {
        let address: IpAddr = "192.0.2.10".parse().expect("ip");
        let provider = StaticLabels::new(vec![(address, "web-01".into())]);
        let mut hosts = vec![HostResult::new(address, HostState::Up)];
        provider.enrich(&mut hosts).expect("enrich");
        assert_eq!(hosts[0].hostname.as_deref(), Some("web-01"));
    }

    #[test]
    fn existing_hostnames_are_preserved() {
        let address: IpAddr = "192.0.2.11".parse().expect("ip");
        let mut host = HostResult::new(address, HostState::Up);
        host.hostname = Some("known".into());
        let mut hosts = vec![host];
        ReverseDns::default().enrich(&mut hosts).expect("enrich");
        assert_eq!(hosts[0].hostname.as_deref(), Some("known"));
    }

    #[test]
    fn reverse_dns_uses_injected_resolver() {
        fn resolver(_: IpAddr) -> Option<String> {
            Some("ptr.example.com.".into())
        }
        let provider = ReverseDns {
            timeout: None,
            resolver,
        };
        let address: IpAddr = "192.0.2.12".parse().expect("ip");
        let mut hosts = vec![HostResult::new(address, HostState::Up)];
        provider.enrich(&mut hosts).expect("enrich");
        assert_eq!(hosts[0].hostname.as_deref(), Some("ptr.example.com"));
    }

    #[test]
    fn reverse_dns_rejects_literal_addresses() {
        fn resolver(address: IpAddr) -> Option<String> {
            Some(address.to_string())
        }
        let provider = ReverseDns {
            timeout: None,
            resolver,
        };
        let address: IpAddr = "192.0.2.13".parse().expect("ip");
        let mut hosts = vec![HostResult::new(address, HostState::Up)];
        provider.enrich(&mut hosts).expect("enrich");
        assert_eq!(hosts[0].hostname, None);
    }

    #[test]
    fn reverse_dns_honours_timeout() {
        fn slow_resolver(_: IpAddr) -> Option<String> {
            std::thread::sleep(Duration::from_millis(200));
            Some("slow.example.com".into())
        }
        let provider = ReverseDns {
            timeout: Some(Duration::from_millis(20)),
            resolver: slow_resolver,
        };
        let address: IpAddr = "192.0.2.14".parse().expect("ip");
        let mut hosts = vec![HostResult::new(address, HostState::Up)];
        let started = std::time::Instant::now();
        provider.enrich(&mut hosts).expect("enrich");
        assert!(
            started.elapsed() < Duration::from_millis(150),
            "timeout must not wait for the resolver"
        );
        assert_eq!(hosts[0].hostname, None);
    }

    #[test]
    fn normalize_hostname_trims_root_dot() {
        assert_eq!(
            normalize_hostname(" host.example.com. ").as_deref(),
            Some("host.example.com")
        );
        assert_eq!(normalize_hostname("."), None);
        assert_eq!(normalize_hostname("2001:db8::1"), None);
    }

    #[test]
    fn provider_names_parse_case_insensitively() {
        assert_eq!(Provider::from_name("Shodan"), Some(Provider::Shodan));
        assert_eq!(Provider::from_name(" osv "), Some(Provider::Osv));
        assert_eq!(Provider::from_name("VULNERS"), Some(Provider::Vulners));
        assert_eq!(Provider::from_name("all"), None);
        assert_eq!(Provider::from_name("nope"), None);
    }

    #[test]
    fn default_options_are_conservative() {
        let options = EnrichOptions::default();
        assert!(options.providers.is_empty());
        assert!((options.rate_limit - 1.0).abs() < f64::EPSILON);
        assert_eq!(options.timeout, Duration::from_secs(10));
    }

    #[test]
    fn empty_provider_selection_is_a_no_op() {
        let address: IpAddr = "192.0.2.15".parse().expect("ip");
        let mut hosts = vec![HostResult::new(address, HostState::Up)];
        let report = enrich_hosts(&mut hosts, &EnrichOptions::default()).expect("enrich");
        assert_eq!(report, EnrichmentReport::default());
    }

    #[cfg(not(feature = "http"))]
    #[test]
    fn providers_require_the_http_feature() {
        let address: IpAddr = "192.0.2.16".parse().expect("ip");
        let mut hosts = vec![HostResult::new(address, HostState::Up)];
        let options = EnrichOptions::new(vec![Provider::Shodan]);
        let error = enrich_hosts(&mut hosts, &options).expect_err("must fail without http");
        assert!(
            error.to_string().contains("http"),
            "unexpected error: {error}"
        );
    }
}
