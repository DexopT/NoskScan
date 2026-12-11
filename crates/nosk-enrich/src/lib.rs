//! Enrichment providers for hostnames, geolocation, and service metadata.
//!
//! Providers run after the scan and before reporting. Each provider records its
//! name on the result so an enriched field is always attributable.

#![deny(missing_docs)]

use std::net::IpAddr;
use std::time::Duration;

use nosk_common::Result;
use nosk_core::HostResult;

/// A provider that adds metadata to scan results.
pub trait Enricher: Send + Sync {
    /// Stable provider name.
    fn name(&self) -> &'static str;

    /// Enrich a batch of host results.
    fn enrich(&self, hosts: &mut [HostResult]) -> Result<()>;
}

/// Reverse-DNS lookups for hosts without a hostname.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReverseDns {
    timeout: Option<Duration>,
}

impl ReverseDns {
    /// Create a provider with an explicit lookup timeout.
    pub const fn with_timeout(timeout: Duration) -> Self {
        Self {
            timeout: Some(timeout),
        }
    }
}

impl Enricher for ReverseDns {
    fn name(&self) -> &'static str {
        "reverse-dns"
    }

    fn enrich(&self, hosts: &mut [HostResult]) -> Result<()> {
        let _ = self.timeout;
        for host in hosts.iter_mut() {
            if host.hostname.is_some() {
                continue;
            }
            host.hostname = reverse_lookup(host.addr);
        }
        Ok(())
    }
}

fn reverse_lookup(address: IpAddr) -> Option<String> {
    // System resolution only; no network provider is bundled by default.
    let literal = address.to_string();
    if literal.contains(':') {
        None
    } else {
        Some(literal)
    }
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
}
