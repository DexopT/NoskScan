//! Service and version detection driven by a signed service pack.
//!
//! Probe payloads and response matchers are data: they come from a signed
//! [`ServicePack`]. This module supplies the transport, bounded scheduling, and
//! match evaluation. Every open TCP and UDP port in the result set is a
//! candidate; each candidate is probed concurrently with a small per-port probe
//! budget, and the resulting [`Service`] is applied back deterministically by
//! index.
//!
//! Detection is best-effort and never mutates port state: a silent service is
//! left without a [`Service`] instead of being reclassified.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use nosk_common::{PortState, Protocol};
use nosk_core::{HostResult, Service};
use nosk_packs::{ServiceMatch, ServicePack, ServiceProbe};
use regex::Regex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tracing::{debug, warn};

/// Maximum number of probes tried against a single port in one pass.
const MAX_PROBES_PER_PORT: usize = 4;

/// Maximum number of probe sessions running at the same time.
const MAX_CONCURRENT_PROBES: usize = 32;

/// Maximum number of response bytes retained for matching.
const READ_LIMIT: usize = 8192;

/// Maximum number of characters kept in a banner.
const BANNER_LIMIT: usize = 512;

/// How long to keep reading after the first response bytes arrive.
///
/// A short idle window lets a response split across packets assemble without
/// waiting for the full probe timeout on servers that keep the connection open
/// (HTTP/1.1 keep-alive, SSH, and friends).
const IDLE_READ_TIMEOUT: Duration = Duration::from_millis(100);

/// Maximum number of response-cache entries kept for one scan.
const MAX_CACHE_ENTRIES: usize = 4096;

/// Placeholder replaced with the target address in probe payloads.
const HOST_PLACEHOLDER: &[u8] = b"{host}";

/// Confidence for a specific (product or version bearing) hard match.
const CONFIDENCE_HARD: u8 = 100;

/// Confidence for a hard but generic, protocol-only match.
const CONFIDENCE_HARD_GENERIC: u8 = 90;

/// Confidence for a soft (informational) match.
const CONFIDENCE_SOFT: u8 = 55;

/// Matches at or above this confidence are treated as hard and end probing.
const HARD_MATCH_THRESHOLD: u8 = 90;

/// Generic fallback probes used when the pack has no probe for a TCP port.
///
/// They are looked up by name so the payload and matchers stay pack-driven.
/// The order is significant: a banner-only NULL probe is cheapest, then an
/// HTTP request, then a TLS ClientHello.
const FALLBACK_PROBES: [&str; 3] = ["null", "http", "tls"];

/// Detect services on every open port in `hosts`.
///
/// Only `Open` ports without an existing service are probed. Candidates are
/// processed with bounded concurrency, but results are applied by index, so the
/// output does not depend on task completion order. Returns the number of ports
/// that received a service identification.
pub async fn detect_services(
    hosts: &mut [HostResult],
    pack: &ServicePack,
    timeout: Duration,
) -> usize {
    detect_services_where(hosts, pack, timeout, |_| true).await
}

/// Detect services only on hosts accepted by `include`.
///
/// This is the promotion-aware entry point: the CLI passes the set of
/// promoted hosts so deep service probes never touch hosts that did not fire
/// the sweep promotion policy.
pub async fn detect_services_where(
    hosts: &mut [HostResult],
    pack: &ServicePack,
    timeout: Duration,
    include: impl Fn(IpAddr) -> bool,
) -> usize {
    let candidates: Vec<Candidate> = candidates(hosts, pack)
        .into_iter()
        .filter(|candidate| include(hosts[candidate.host].addr))
        .collect();
    if candidates.is_empty() {
        return 0;
    }

    // The pack and shared caches are read-only state for the probe tasks; host
    // results are only touched after every task has completed.
    let pack = Arc::new(pack.clone());
    let cache = Arc::new(Mutex::new(DetectionCache::default()));
    let limit = Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES));
    let mut tasks = tokio::task::JoinSet::new();

    for candidate in &candidates {
        let result = &hosts[candidate.host].ports[candidate.port];
        let address = hosts[candidate.host].addr;
        let port = result.port;
        let proto = result.proto;
        let candidate = *candidate;
        let pack = Arc::clone(&pack);
        let cache = Arc::clone(&cache);
        let limit = Arc::clone(&limit);
        tasks.spawn(async move {
            let Ok(_permit) = limit.acquire_owned().await else {
                return (candidate.host, candidate.port, None);
            };
            let service = detect_port(address, port, proto, &pack, &cache, timeout).await;
            (candidate.host, candidate.port, service)
        });
    }

    let mut identified = 0usize;
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((host, port, Some(service))) => {
                debug!(
                    host = %hosts[host].addr,
                    port = hosts[host].ports[port].port,
                    service = %service.name,
                    "service detected"
                );
                hosts[host].ports[port].service = Some(service);
                identified += 1;
            }
            Ok((_, _, None)) => {}
            Err(error) => warn!(%error, "service detection task failed"),
        }
    }
    identified
}

/// A single open port selected for probing.
#[derive(Clone, Copy, Debug)]
struct Candidate {
    host: usize,
    port: usize,
}

/// Select every open, as-yet-unidentified port that detection can handle.
fn candidates(hosts: &[HostResult], pack: &ServicePack) -> Vec<Candidate> {
    let mut output = Vec::new();
    for (host_index, host) in hosts.iter().enumerate() {
        for (port_index, result) in host.ports.iter().enumerate() {
            if result.state != PortState::Open || result.service.is_some() {
                continue;
            }
            let supported = match result.proto {
                // TCP always has at least the generic fallbacks available.
                Protocol::Tcp => true,
                // UDP needs a protocol-valid payload from the pack.
                Protocol::Udp => !pack.probes_for(result.port, Protocol::Udp).is_empty(),
                _ => false,
            };
            if supported {
                output.push(Candidate {
                    host: host_index,
                    port: port_index,
                });
            }
        }
    }
    output
}

/// Run the probe plan for one port and return the best service match.
async fn detect_port(
    address: IpAddr,
    port: u16,
    proto: Protocol,
    pack: &ServicePack,
    cache: &Mutex<DetectionCache>,
    timeout: Duration,
) -> Option<Service> {
    let mut soft_match: Option<Service> = None;
    for probe in probe_plan(pack, port, proto) {
        let payload = render_payload(&probe.payload, &address);
        let response = match proto {
            Protocol::Tcp => probe_tcp(address, port, &payload, probe.post_delay, timeout).await,
            Protocol::Udp => probe_udp(address, port, &payload, probe.post_delay, timeout).await,
            _ => None,
        };
        let Some(response) = response else {
            continue;
        };
        let Some(service) = match_response_cached(cache, &probe.name, port, proto, &response, pack)
        else {
            continue;
        };
        if service.confidence >= HARD_MATCH_THRESHOLD {
            debug!(
                port,
                proto = proto.name(),
                probe = %probe.name,
                service = %service.name,
                "service identified"
            );
            return Some(service);
        }
        if soft_match.is_none() {
            soft_match = Some(service);
        }
    }
    soft_match
}

/// Build the ordered probe list for a port.
///
/// Pack probes for the exact `(port, protocol)` come first, in pack order. When
/// the pack has no TCP probe for the port, the generic fallbacks are appended.
/// The list is always capped so a hostile or stale pack cannot make one port
/// consume an unbounded amount of time.
fn probe_plan(pack: &ServicePack, port: u16, proto: Protocol) -> Vec<&ServiceProbe> {
    let mut plan = pack.probes_for(port, proto);
    if plan.is_empty() && proto == Protocol::Tcp {
        for name in FALLBACK_PROBES {
            if let Some(probe) = pack.probes_by_name(name).into_iter().next() {
                plan.push(probe);
            }
        }
    }
    plan.truncate(MAX_PROBES_PER_PORT);
    plan
}

/// Replace `{host}` placeholders in a probe payload without touching binary
/// bytes. Lossy UTF-8 conversion is deliberately avoided here.
fn render_payload(payload: &[u8], host: &IpAddr) -> Vec<u8> {
    let host = host.to_string();
    let mut output = Vec::with_capacity(payload.len() + host.len());
    let mut rest = payload;
    while let Some(position) = find_subslice(rest, HOST_PLACEHOLDER) {
        output.extend_from_slice(&rest[..position]);
        output.extend_from_slice(host.as_bytes());
        rest = &rest[position + HOST_PLACEHOLDER.len()..];
    }
    output.extend_from_slice(rest);
    output
}

/// Return the first index of `needle` inside `haystack`.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Connect to a TCP port, send the probe, and read the response.
///
/// The first byte is awaited for at most `timeout`; afterwards a short idle
/// window is used so split responses can be assembled. Every wait is bounded.
async fn probe_tcp(
    address: IpAddr,
    port: u16,
    payload: &[u8],
    post_delay: Duration,
    timeout: Duration,
) -> Option<Vec<u8>> {
    let destination = SocketAddr::new(address, port);
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(destination))
        .await
        .ok()?
        .ok()?;
    if !payload.is_empty() {
        tokio::time::timeout(timeout, stream.write_all(payload))
            .await
            .ok()?
            .ok()?;
    }
    if !post_delay.is_zero() {
        tokio::time::sleep(post_delay).await;
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let mut buffer = Vec::new();
    let mut first_read = true;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let budget = if first_read {
            remaining
        } else {
            remaining.min(IDLE_READ_TIMEOUT)
        };
        let mut chunk = [0u8; 1024];
        match tokio::time::timeout(budget, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(read)) => {
                first_read = false;
                buffer.extend_from_slice(&chunk[..read]);
                if buffer.len() >= READ_LIMIT {
                    buffer.truncate(READ_LIMIT);
                    break;
                }
            }
            _ => break,
        }
    }
    if buffer.is_empty() {
        None
    } else {
        Some(buffer)
    }
}

/// Send a UDP probe to a connected socket and read one response datagram.
///
/// A connected socket reports ICMP port-unreachable as a receive error on
/// Linux, which naturally maps to "no response". Detection is only attempted on
/// ports already classified `Open`, so a missing response is simply a miss.
async fn probe_udp(
    address: IpAddr,
    port: u16,
    payload: &[u8],
    post_delay: Duration,
    timeout: Duration,
) -> Option<Vec<u8>> {
    let local = if address.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let socket = tokio::time::timeout(timeout, UdpSocket::bind(local))
        .await
        .ok()?
        .ok()?;
    let destination = SocketAddr::new(address, port);
    tokio::time::timeout(timeout, socket.connect(destination))
        .await
        .ok()?
        .ok()?;
    let sent = tokio::time::timeout(timeout, socket.send(payload))
        .await
        .ok()?
        .ok()?;
    if sent != payload.len() {
        return None;
    }
    if !post_delay.is_zero() {
        tokio::time::sleep(post_delay).await;
    }
    let mut buffer = vec![0u8; READ_LIMIT];
    match tokio::time::timeout(timeout, socket.recv(&mut buffer)).await {
        Ok(Ok(read)) if read > 0 => {
            buffer.truncate(read);
            Some(buffer)
        }
        _ => None,
    }
}

/// Cache key for a probe response.
///
/// The key is scoped to one scan and includes the protocol, port, probe, the
/// response's first four bytes, and a digest of the whole response. Identical
/// responses therefore reuse the earlier match instead of re-running every
/// matcher, while differing bodies on the same port and probe are kept apart.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct ResponseKey {
    proto: Protocol,
    port: u16,
    probe: u32,
    prefix: [u8; 4],
    digest: u64,
}

/// Shared per-scan detection caches.
#[derive(Default)]
struct DetectionCache {
    responses: HashMap<ResponseKey, Option<Service>>,
    patterns: HashMap<String, Option<Arc<Regex>>>,
}

/// Lock the cache, recovering from a poisoned mutex instead of panicking.
fn lock_cache(cache: &Mutex<DetectionCache>) -> MutexGuard<'_, DetectionCache> {
    cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Compile and memoise a pack regex, warning once for an invalid pattern.
fn compile_pattern(cache: &Mutex<DetectionCache>, pattern: &str) -> Option<Arc<Regex>> {
    let mut guard = lock_cache(cache);
    if let Some(cached) = guard.patterns.get(pattern) {
        return cached.clone();
    }
    let compiled = match Regex::new(pattern) {
        Ok(regex) => Some(Arc::new(regex)),
        Err(error) => {
            warn!(pattern, %error, "invalid service match regex in pack");
            None
        }
    };
    guard.patterns.insert(pattern.to_string(), compiled.clone());
    compiled
}

/// Evaluate a response against the pack matchers, memoising by response.
fn match_response_cached(
    cache: &Mutex<DetectionCache>,
    probe_name: &str,
    port: u16,
    proto: Protocol,
    response: &[u8],
    pack: &ServicePack,
) -> Option<Service> {
    let key = ResponseKey {
        proto,
        port,
        probe: fnv1a(probe_name.as_bytes()) as u32,
        prefix: response_prefix(response),
        digest: fnv1a(response),
    };
    if let Some(cached) = lock_cache(cache).responses.get(&key) {
        return cached.clone();
    }
    let matched = match_response(cache, probe_name, response, pack);
    let mut guard = lock_cache(cache);
    if guard.responses.len() < MAX_CACHE_ENTRIES {
        guard.responses.insert(key, matched.clone());
    }
    matched
}

/// Evaluate every matcher for a probe, in pack order.
///
/// A hard match is returned immediately. Soft matches are remembered so a
/// later hard matcher in the same probe can still win; if none does, the first
/// soft match is returned so the caller can keep probing other probes.
fn match_response(
    cache: &Mutex<DetectionCache>,
    probe_name: &str,
    response: &[u8],
    pack: &ServicePack,
) -> Option<Service> {
    let text = String::from_utf8_lossy(response);
    let mut soft_match: Option<Service> = None;
    for matcher in pack.matches_for(probe_name) {
        let Some(regex) = compile_pattern(cache, &matcher.pattern) else {
            continue;
        };
        let Some(captures) = regex.captures(&text) else {
            continue;
        };
        let version = matcher.version_tpl.as_deref().and_then(|template| {
            let value = substitute_captures(template, &captures);
            (!value.trim().is_empty()).then_some(value)
        });
        let confidence = confidence_for(matcher, version.is_some());
        let banner = truncate_banner(&text);
        let service = Service {
            name: matcher.service.clone(),
            product: matcher.product.clone(),
            version,
            cpe: matcher.cpe.clone(),
            banner: (!banner.is_empty()).then_some(banner),
            confidence,
        };
        if matcher.soft {
            if soft_match.is_none() {
                soft_match = Some(service);
            }
        } else {
            return Some(service);
        }
    }
    soft_match
}

/// Derive confidence from whether a match is soft or identifies a product.
fn confidence_for(matcher: &ServiceMatch, has_version: bool) -> u8 {
    if matcher.soft {
        CONFIDENCE_SOFT
    } else if matcher.product.is_some() || has_version {
        CONFIDENCE_HARD
    } else {
        CONFIDENCE_HARD_GENERIC
    }
}

/// Substitute `$1`..`$9` capture references in a version template.
fn substitute_captures(template: &str, captures: &regex::Captures<'_>) -> String {
    let mut output = template.to_string();
    for index in 1..10 {
        let placeholder = format!("${index}");
        if output.contains(&placeholder) {
            let value = captures.get(index).map(|m| m.as_str()).unwrap_or("");
            output = output.replace(&placeholder, value);
        }
    }
    output
}

/// Sanitise a banner: control characters become dots, and trailing whitespace
/// is removed. At most [`BANNER_LIMIT`] characters are kept.
fn truncate_banner(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .map(|character| {
            if character.is_control() && character != '\n' && character != '\t' {
                '.'
            } else {
                character
            }
        })
        .take(BANNER_LIMIT)
        .collect();
    cleaned.trim_end().to_string()
}

/// Return the first four response bytes, zero padded.
fn response_prefix(response: &[u8]) -> [u8; 4] {
    let mut prefix = [0u8; 4];
    let length = response.len().min(prefix.len());
    prefix[..length].copy_from_slice(&response[..length]);
    prefix
}

/// FNV-1a 64-bit hash, used only for cache keys.
fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Build the CPE list for a match, applying no expansion.
pub fn match_cpes(matcher: &ServiceMatch) -> Vec<String> {
    matcher.cpe.clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nosk_packs::{PackLoader, PortRange, ServicePack, ServiceProbe};
    use std::path::PathBuf;

    fn probe(name: &str, ports: &[u16], payload: &[u8]) -> ServiceProbe {
        ServiceProbe {
            name: name.into(),
            protocol: Protocol::Tcp,
            ports: ports
                .iter()
                .map(|port| PortRange::new(*port, *port))
                .collect(),
            payload: payload.to_vec(),
            post_delay: Duration::ZERO,
        }
    }

    fn matcher(
        probe_name: &str,
        pattern: &str,
        service: &str,
        product: Option<&str>,
        version_tpl: Option<&str>,
        soft: bool,
    ) -> ServiceMatch {
        ServiceMatch {
            probe_name: probe_name.into(),
            pattern: pattern.into(),
            service: service.into(),
            product: product.map(Into::into),
            version_tpl: version_tpl.map(Into::into),
            cpe: Vec::new(),
            soft,
        }
    }

    fn pack() -> ServicePack {
        ServicePack {
            common_ports: Vec::new(),
            probes: vec![probe(
                "http",
                &[80],
                b"GET / HTTP/1.0\r\nHost: {host}\r\n\r\n",
            )],
            matches: vec![
                matcher(
                    "http",
                    r"(?im)^server:\s*nginx/([^\s\r\n]+)",
                    "http",
                    Some("nginx"),
                    Some("$1"),
                    false,
                ),
                matcher(
                    "http",
                    r"(?im)^server:\s*([^\r\n]+)",
                    "http",
                    Some("HTTP server"),
                    Some("$1"),
                    false,
                ),
                matcher(
                    "http",
                    r"(?i)^HTTP/1\.[01]\s+\d{3}",
                    "http",
                    None,
                    None,
                    false,
                ),
            ],
        }
    }

    fn cache() -> Mutex<DetectionCache> {
        Mutex::new(DetectionCache::default())
    }

    #[test]
    fn matches_http_response() {
        let response = b"HTTP/1.1 200 OK\r\nServer: test-server/1.2\r\n\r\n";
        let service =
            match_response(&cache(), "http", response, &pack()).expect("expected a match");
        assert_eq!(service.name, "http");
        assert_eq!(service.product.as_deref(), Some("HTTP server"));
        assert_eq!(service.version.as_deref(), Some("test-server/1.2"));
        assert_eq!(service.confidence, CONFIDENCE_HARD);
        assert!(service
            .banner
            .as_deref()
            .is_some_and(|banner| banner.contains("HTTP/1.1")));
    }

    #[test]
    fn prefers_the_first_matching_matcher() {
        let response = b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\n";
        let service = match_response(&cache(), "http", response, &pack()).expect("match");
        assert_eq!(service.product.as_deref(), Some("nginx"));
        assert_eq!(service.version.as_deref(), Some("1.24.0"));
    }

    #[test]
    fn does_not_match_unknown_response() {
        assert!(match_response(&cache(), "http", b"SSH-2.0-OpenSSH", &pack()).is_none());
        assert!(match_response(&cache(), "missing", b"HTTP/1.1 200 OK", &pack()).is_none());
    }

    #[test]
    fn soft_matches_get_lower_confidence() {
        let mut pack = pack();
        pack.matches = vec![
            matcher("http", r"(?i)^HTTP/", "http", None, None, true),
            matcher("http", r"never-matches", "http", None, None, false),
        ];
        let service = match_response(&cache(), "http", b"HTTP/1.1 200 OK", &pack).expect("match");
        assert_eq!(service.confidence, CONFIDENCE_SOFT);
    }

    #[test]
    fn hard_matcher_after_soft_matcher_wins() {
        let mut pack = pack();
        pack.matches = vec![
            matcher("http", r"(?i)^HTTP/", "http", None, None, true),
            matcher(
                "http",
                r"(?im)^server:\s*nginx/",
                "http",
                Some("nginx"),
                None,
                false,
            ),
        ];
        let response = b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\n";
        let service = match_response(&cache(), "http", response, &pack).expect("match");
        assert_eq!(service.product.as_deref(), Some("nginx"));
        assert_eq!(service.confidence, CONFIDENCE_HARD);
    }

    #[test]
    fn generic_protocol_match_gets_medium_confidence() {
        let mut pack = pack();
        pack.matches = vec![matcher("http", r"(?i)^HTTP/", "http", None, None, false)];
        let service = match_response(&cache(), "http", b"HTTP/1.1 200 OK", &pack).expect("match");
        assert_eq!(service.confidence, CONFIDENCE_HARD_GENERIC);
    }

    #[test]
    fn invalid_regex_is_skipped_not_fatal() {
        let mut pack = pack();
        pack.matches = vec![
            matcher("http", "([", "broken", None, None, false),
            matcher("http", r"(?i)^HTTP/", "http", None, None, false),
        ];
        let service = match_response(&cache(), "http", b"HTTP/1.1 200 OK", &pack).expect("match");
        assert_eq!(service.name, "http");
        // The invalid pattern is memoised as "no regex", not retried.
        assert!(compile_pattern(&cache(), "([").is_none());
    }

    #[test]
    fn payload_host_substitution() {
        let payload = b"Host: {host}\r\n";
        let rendered = render_payload(payload, &"127.0.0.1".parse().expect("ip"));
        assert_eq!(
            String::from_utf8(rendered).expect("utf8"),
            "Host: 127.0.0.1\r\n"
        );
    }

    #[test]
    fn payload_substitution_preserves_binary_bytes() {
        let payload = b"\x00\xff{host}\xfe";
        let rendered = render_payload(payload, &"127.0.0.1".parse().expect("ip"));
        assert_eq!(rendered.first(), Some(&0x00));
        assert_eq!(rendered.get(1), Some(&0xff));
        assert_eq!(rendered.last(), Some(&0xfe));
        assert!(rendered.windows(9).any(|window| window == b"127.0.0.1"));
    }

    #[test]
    fn payload_without_placeholder_is_copied() {
        let payload = b"PING\r\n";
        let rendered = render_payload(payload, &"::1".parse().expect("ip"));
        assert_eq!(rendered, payload);
    }

    #[test]
    fn banners_are_sanitised_trimmed_and_capped() {
        assert_eq!(truncate_banner("hello\x00world   "), "hello.world");
        assert_eq!(truncate_banner("line\n"), "line");
        assert_eq!(truncate_banner("banner\x07bell"), "banner.bell");
        let long = "x".repeat(1024);
        assert_eq!(truncate_banner(&long).chars().count(), BANNER_LIMIT);
        assert_eq!(truncate_banner("plain banner"), "plain banner");
    }

    #[test]
    fn capture_substitution_handles_missing_groups() {
        let regex = Regex::new(r"v(\d+)\.(\d+)").expect("regex");
        let captures = regex.captures("v2.17").expect("captures");
        assert_eq!(substitute_captures("$1.$2", &captures), "2.17");
        assert_eq!(substitute_captures("$1.$2.$3", &captures), "2.17.");
        assert_eq!(substitute_captures("v$1", &captures), "v2");
    }

    #[test]
    fn probe_plan_uses_pack_probes_for_known_ports() {
        let pack = pack();
        let plan = probe_plan(&pack, 80, Protocol::Tcp);
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].name, "http");
    }

    #[test]
    fn probe_plan_falls_back_for_unknown_tcp_ports() {
        let mut pack = pack();
        pack.probes.push(probe("null", &[], b""));
        pack.probes.push(probe("tls", &[], b"\x16\x03\x01"));
        let plan = probe_plan(&pack, 12345, Protocol::Tcp);
        let names: Vec<&str> = plan.iter().map(|probe| probe.name.as_str()).collect();
        assert_eq!(names, vec!["null", "http", "tls"]);
    }

    #[test]
    fn probe_plan_is_capped() {
        // A large explicit pack list is capped too, so one port cannot consume
        // an unbounded amount of time.
        let mut pack = pack();
        for index in 0..10 {
            pack.probes.push(probe(&format!("p{index}"), &[9_999], b""));
        }
        assert_eq!(
            probe_plan(&pack, 9_999, Protocol::Tcp).len(),
            MAX_PROBES_PER_PORT
        );
        let mut pack = ServicePack::default();
        for index in 0..10 {
            pack.probes.push(probe(&format!("p{index}"), &[9_999], b""));
        }
        assert_eq!(
            probe_plan(&pack, 9_999, Protocol::Tcp).len(),
            MAX_PROBES_PER_PORT
        );
    }

    #[test]
    fn udp_plan_requires_a_pack_probe() {
        let pack = ServicePack::default();
        assert!(probe_plan(&pack, 53, Protocol::Udp).is_empty());
        assert!(candidates(
            &[HostResult::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                nosk_common::HostState::Up
            )],
            &pack
        )
        .is_empty());
    }

    #[test]
    fn candidates_skip_closed_and_identified_ports() {
        let mut host = HostResult::new(IpAddr::V4(Ipv4Addr::LOCALHOST), nosk_common::HostState::Up);
        host.ports
            .push(port_result(80, Protocol::Tcp, PortState::Open));
        host.ports
            .push(port_result(81, Protocol::Tcp, PortState::Closed));
        host.ports
            .push(port_result(82, Protocol::Tcp, PortState::Filtered));
        let picked = candidates(&[host], &pack());
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].host, 0);
        assert_eq!(picked[0].port, 0);

        let mut host = HostResult::new(IpAddr::V4(Ipv4Addr::LOCALHOST), nosk_common::HostState::Up);
        let mut result = port_result(80, Protocol::Tcp, PortState::Open);
        result.service = Some(Service {
            name: "already".into(),
            ..Service::default()
        });
        host.ports.push(result);
        assert!(candidates(&[host], &pack()).is_empty());
    }

    #[test]
    fn response_cache_reuses_matches() {
        let cache = cache();
        let response = b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\n";
        let first = match_response_cached(&cache, "http", 80, Protocol::Tcp, response, &pack());
        let second = match_response_cached(&cache, "http", 80, Protocol::Tcp, response, &pack());
        assert_eq!(
            first.as_ref().map(|service| service.version.clone()),
            second.as_ref().map(|service| service.version.clone())
        );
        assert_eq!(lock_cache(&cache).responses.len(), 1);

        // A different body on the same port is a distinct cache entry.
        let other = match_response_cached(
            &cache,
            "http",
            80,
            Protocol::Tcp,
            b"HTTP/1.1 200 OK\r\nServer: Apache/2.4\r\n\r\n",
            &pack(),
        );
        assert_eq!(
            other.and_then(|service| service.product).as_deref(),
            Some("HTTP server")
        );
        assert_eq!(lock_cache(&cache).responses.len(), 2);
    }

    fn port_result(port: u16, proto: Protocol, state: PortState) -> nosk_core::PortResult {
        use nosk_core::{ParsedPacket, Provenance, ResponseEvidence};
        let parsed = ParsedPacket::from_fields(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            proto,
            Some(40000),
            Some(port),
            None,
            None,
            None,
        );
        nosk_core::PortResult {
            port,
            proto,
            state,
            service: None,
            rtt: None,
            evidence: ResponseEvidence::new(&parsed, "test", Duration::ZERO),
            provenance: Provenance::Active {
                backend: "test".into(),
                technique: "connect".into(),
                shard: 0,
            },
        }
    }

    fn committed_pack() -> ServicePack {
        let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packs");
        PackLoader::new(directory, true)
            .expect("pack loader")
            .load_service()
            .expect("committed service pack")
    }

    #[test]
    fn committed_pack_is_complete_and_valid() {
        let pack = committed_pack();
        assert!(
            (40..=60).contains(&pack.probes.len()),
            "expected 40-60 probes, found {}",
            pack.probes.len()
        );
        assert!(
            pack.matches.len() >= 60,
            "expected at least 60 matchers, found {}",
            pack.matches.len()
        );
        assert!(!pack.common_ports.is_empty());
        assert!(pack.common_ports.contains(&80));
        assert!(pack.common_ports.contains(&443));
        assert!(pack.common_ports.iter().all(|port| *port != 0));

        // Every matcher belongs to a known probe and every probe is matchable.
        let probe_names: Vec<&str> = pack
            .probes
            .iter()
            .map(|probe| probe.name.as_str())
            .collect();
        for matcher in &pack.matches {
            assert!(
                probe_names.contains(&matcher.probe_name.as_str()),
                "matcher references missing probe {}",
                matcher.probe_name
            );
            Regex::new(&matcher.pattern)
                .unwrap_or_else(|error| panic!("invalid regex {:?}: {error}", matcher.pattern));
        }
        for probe in &pack.probes {
            assert!(
                pack.matches
                    .iter()
                    .any(|matcher| matcher.probe_name == probe.name),
                "probe {} has no matchers",
                probe.name
            );
        }

        // Known port mappings.
        let names_for = |port: u16, proto: Protocol| -> Vec<String> {
            pack.probes_for(port, proto)
                .iter()
                .map(|probe| probe.name.clone())
                .collect()
        };
        assert!(names_for(80, Protocol::Tcp)
            .iter()
            .any(|name| name == "http"));
        assert!(names_for(22, Protocol::Tcp)
            .iter()
            .any(|name| name == "ssh"));
        assert!(names_for(443, Protocol::Tcp)
            .iter()
            .any(|name| name.contains("tls")));
        assert!(names_for(6379, Protocol::Tcp)
            .iter()
            .any(|name| name == "redis"));
        assert!(names_for(3389, Protocol::Tcp)
            .iter()
            .any(|name| name == "rdp"));
        assert!(names_for(53, Protocol::Udp)
            .iter()
            .any(|name| name == "dns"));
        assert!(names_for(161, Protocol::Udp)
            .iter()
            .any(|name| name == "snmp"));
        assert!(names_for(123, Protocol::Udp)
            .iter()
            .any(|name| name == "ntp"));

        // The generic fallbacks are present and don't claim every port.
        let null = pack.probes_by_name("null");
        assert_eq!(null.len(), 1);
        assert!(null[0].ports.is_empty());
        assert!(null[0].payload.is_empty());
        assert_eq!(pack.probes_by_name("tls").len(), 1);
        assert!(pack.probes_by_name("tls")[0].ports.is_empty());
        assert!(!pack.probes_by_name("http").is_empty());
    }
}
