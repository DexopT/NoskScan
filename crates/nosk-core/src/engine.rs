//! Scan orchestration for the asynchronous backend.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use nosk_common::{
    DiscoveryMode, Error, HostState, Interface, IpIdStrategy, PortState, Protocol, Result,
    ScanConfig, ScanTechnique, SourcePortStrategy, TimingProfile, TransportChoice,
};
use nosk_transport::{
    arp_discover, icmp_echo_discover, interfaces, is_privileged, select_interface, tcp_probe,
    udp_probe, TransportCaps,
};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::{debug, warn};

use crate::correlation::{ResponseEvidence, Verdict};
use crate::packet::ParsedPacket;
use crate::planner::{expand_ports, TargetSet};
use crate::result::{DiscoveredHost, HostResult, PortResult, Provenance, ScanMeta, ScanSummary};
use crate::scheduler::{AimdController, DelaySampler, TokenBucket};

/// The result of a complete scan.
#[derive(Clone, Debug)]
pub struct ScanOutcome {
    /// Host results, sorted by address.
    pub hosts: Vec<HostResult>,
    /// Scan metadata for report headers.
    pub meta: ScanMeta,
    /// Summary counters.
    pub summary: ScanSummary,
    /// Backend selected for the scan.
    pub backend: &'static str,
    /// Interface selected for the scan.
    pub interface: String,
}

/// The capabilities and name of the selected backend.
#[derive(Clone, Debug)]
pub struct BackendInfo {
    /// Stable backend name.
    pub name: &'static str,
    /// Declared capabilities.
    pub caps: TransportCaps,
}

/// Select a backend and report its capabilities.
pub fn select_backend(config: &ScanConfig) -> Result<BackendInfo> {
    let async_caps = TransportCaps {
        zero_copy: false,
        raw: false,
        spoofing: false,
        l2: false,
        passive: false,
        max_batch: 1024,
    };
    let raw_caps = TransportCaps {
        zero_copy: false,
        raw: true,
        spoofing: true,
        l2: false,
        passive: false,
        max_batch: 64,
    };
    match config.transport {
        TransportChoice::Async | TransportChoice::Auto => Ok(BackendInfo {
            name: "async",
            caps: async_caps,
        }),
        TransportChoice::Raw => {
            if raw_available() {
                Ok(BackendInfo {
                    name: "raw",
                    caps: raw_caps,
                })
            } else {
                Err(Error::Privilege(
                    "raw transport",
                    "raw sockets require root on this platform".into(),
                ))
            }
        }
        TransportChoice::Passive => Err(Error::TransportUnavailable(
            "passive capture is not compiled into this build (enable the passive feature)".into(),
        )),
        TransportChoice::AfXdp => Err(Error::TransportUnavailable(
            "AF_XDP is Linux-only and is not compiled into this build; use --transport async or raw"
                .into(),
        )),
    }
}

fn effective_techniques(config: &ScanConfig, backend: &BackendInfo) -> Result<Vec<ScanTechnique>> {
    let requested = if config.techniques.is_empty() {
        vec![ScanTechnique::Connect]
    } else {
        config.techniques.clone()
    };
    let mut techniques = Vec::new();
    for technique in requested {
        if technique.requires_raw() && !backend.caps.raw {
            if config.transport == TransportChoice::Auto {
                warn!(
                    technique = technique.as_str(),
                    "technique requires raw sockets; degrading to connect"
                );
                if !techniques.contains(&ScanTechnique::Connect) {
                    techniques.push(ScanTechnique::Connect);
                }
                continue;
            }
            return Err(Error::TransportUnavailable(format!(
                "technique '{}' requires the raw backend, which is unavailable",
                technique.as_str()
            )));
        }
        if technique == ScanTechnique::Idle {
            return Err(Error::TransportUnavailable(
                "idle scanning requires a zombie host and the raw backend".into(),
            ));
        }
        techniques.push(technique);
    }
    if techniques.is_empty() {
        techniques.push(ScanTechnique::Connect);
    }
    techniques.sort_by_key(|technique| technique.as_str());
    techniques.dedup();
    Ok(techniques)
}

fn probe_timeout(profile: &TimingProfile) -> Duration {
    if profile.host_timeout.is_zero() {
        profile.initial_rtt.max(Duration::from_millis(100))
    } else {
        profile.host_timeout.min(profile.max_rtt)
    }
}

/// Execute a scan using the async backend.
pub async fn run(config: &ScanConfig) -> Result<ScanOutcome> {
    run_with_top_ports(config, &[]).await
}

/// Execute a scan, resolving `top:N` port entries against a service pack.
pub async fn run_with_top_ports(config: &ScanConfig, top_ports: &[u16]) -> Result<ScanOutcome> {
    config.validate()?;
    let wants_raw = config.transport == TransportChoice::Raw
        || config
            .techniques
            .iter()
            .any(|technique| technique.requires_raw());
    if wants_raw && config.transport != TransportChoice::Async {
        if !raw_available() {
            return Err(Error::Privilege(
                "raw transport",
                "raw sockets require root on this platform; rerun with sudo or use -s connect"
                    .into(),
            ));
        }
        return run_raw(config, top_ports).await;
    }
    run_async(config, top_ports).await
}

async fn run_async(config: &ScanConfig, top_ports: &[u16]) -> Result<ScanOutcome> {
    let started = SystemTime::now();
    let clock = Instant::now();
    let backend = select_backend(config)?;
    let techniques = effective_techniques(config, &backend)?;
    if techniques
        .iter()
        .any(|technique| !matches!(technique, ScanTechnique::Connect | ScanTechnique::Udp))
    {
        return Err(Error::TransportUnavailable(
            "the async engine supports connect and UDP scans only".into(),
        ));
    }

    let all_interfaces = interfaces()?;
    let interface = select_interface(&all_interfaces, config.interface.as_deref())?;
    let target_set = TargetSet::from_specs(config.targets.clone());
    let targets = target_set.expand().await?;
    debug!(
        targets = targets.len(),
        backend = backend.name,
        interface = %interface.name,
        caps = ?backend.caps,
        "starting scan"
    );

    let rate = if config.timing.max_rate > 0 {
        config.timing.max_rate
    } else if config.timing.min_rate > 0 {
        config.timing.min_rate
    } else {
        0
    };
    let bucket = Arc::new(TokenBucket::new(rate));
    let aimd = Arc::new(AimdController::new(
        config.timing.min_rate,
        config.timing.max_rate,
        rate.max(1),
        config.timing.adaptive,
    ));
    let seed = config.seed.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|duration| duration.as_nanos() as u64)
            .unwrap_or(1)
    });
    let sampler = Arc::new(DelaySampler::new(seed));
    let parallelism = config.timing.parallelism.max(4);
    let timeout = probe_timeout(&config.timing);
    let retries = config.timing.retries;

    let live = discover_targets(config, &interface, &targets).await;
    debug!(discovered = live.len(), "discovery complete");

    let ports = expand_ports(&config.ports, top_ports);
    if ports.is_empty() {
        return Err(Error::Config(
            "port specification expanded to zero ports; top:N requires a service pack".into(),
        ));
    }

    let mut hosts: HashMap<IpAddr, HostResult> = HashMap::new();
    for discovered in &live {
        let mut host = HostResult::new(discovered.addr, HostState::Up);
        host.mac = discovered.mac;
        hosts.insert(discovered.addr, host);
    }

    let semaphore = Arc::new(Semaphore::new(parallelism));
    let mut tasks: JoinSet<(IpAddr, PortResult)> = JoinSet::new();
    let mut jobs: Vec<(IpAddr, u16, Protocol, ScanTechnique)> = Vec::new();
    for discovered in &live {
        for (proto, port) in &ports {
            let technique = choose_technique(&techniques, *proto)?;
            jobs.push((discovered.addr, *port, *proto, technique));
        }
    }
    if config.stealth.randomize_order {
        shuffle_jobs(&mut jobs, seed);
    }
    for (address, port, proto, technique) in jobs {
        let permit = match semaphore.clone().acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => {
                return Err(Error::Other("scan semaphore closed unexpectedly".into()));
            }
        };
        let delay = sampler.sample_with_jitter(&config.timing.scan_delay, config.stealth.jitter);
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        bucket.acquire(1).await;
        aimd.record_sent(1);
        tasks.spawn(async move {
            let _permit = permit;
            let result = probe_port(address, port, proto, technique, timeout, retries).await;
            (address, result)
        });
    }

    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((address, port_result)) => {
                if let Some(host) = hosts.get_mut(&address) {
                    host.upsert_port(port_result);
                }
            }
            Err(err) => warn!(error = %err, "probe task failed"),
        }
    }

    let mut hosts: Vec<HostResult> = hosts.into_values().collect();
    for host in &mut hosts {
        host.finish();
    }
    hosts.sort_by_key(|host| host.addr);
    let open_ports = hosts
        .iter()
        .map(|host| host.open_ports().count())
        .sum::<usize>();
    let elapsed = clock.elapsed();
    let summary = ScanSummary {
        hosts_up: hosts.len(),
        hosts_down: targets.len().saturating_sub(hosts.len()),
        open_ports,
        elapsed,
        exit_code: 0,
    };
    let meta = ScanMeta {
        version: format!("noskscan {}", env!("CARGO_PKG_VERSION")),
        args: String::new(),
        backend: backend.name.to_string(),
        interface: Some(interface.name.clone()),
        started,
    };
    Ok(ScanOutcome {
        hosts,
        meta,
        summary,
        backend: backend.name,
        interface: interface.name,
    })
}

fn choose_technique(techniques: &[ScanTechnique], proto: Protocol) -> Result<ScanTechnique> {
    let preferred = match proto {
        Protocol::Udp => ScanTechnique::Udp,
        _ => ScanTechnique::Connect,
    };
    if techniques.contains(&preferred) {
        return Ok(preferred);
    }
    if let Some(first) = techniques.first() {
        return Ok(*first);
    }
    Err(Error::Config("no scan technique selected".into()))
}

async fn probe_port(
    address: IpAddr,
    port: u16,
    proto: Protocol,
    technique: ScanTechnique,
    timeout: Duration,
    retries: u8,
) -> PortResult {
    let destination = SocketAddr::new(address, port);
    let attempts = u16::from(retries) + 1;
    let (state, rtt, detail, banner) = match proto {
        Protocol::Udp => {
            let payload = udp_payload(port);
            let mut outcome = udp_probe(destination, &payload, timeout).await;
            for _ in 1..attempts {
                if outcome.state != PortState::Filtered {
                    break;
                }
                outcome = udp_probe(destination, &payload, timeout).await;
            }
            (outcome.state, outcome.rtt, outcome.detail, outcome.banner)
        }
        _ => {
            let mut outcome = tcp_probe(destination, timeout).await;
            for _ in 1..attempts {
                if outcome.state != PortState::Filtered {
                    break;
                }
                outcome = tcp_probe(destination, timeout).await;
            }
            (outcome.state, outcome.rtt, outcome.detail, outcome.banner)
        }
    };
    let parsed = ParsedPacket::synthetic(destination, 0);
    let syscall = if proto == Protocol::Udp {
        "sendto/recv"
    } else {
        "connect"
    };
    let mut evidence = ResponseEvidence::new(&parsed, detail, rtt).as_synthetic(syscall);
    evidence.raw = banner;
    PortResult {
        port,
        proto,
        state,
        service: None,
        rtt: Some(rtt),
        evidence,
        provenance: Provenance::Active {
            backend: "async".to_string(),
            technique: technique.as_str().to_string(),
            shard: 0,
        },
    }
}

fn udp_payload(port: u16) -> Vec<u8> {
    match port {
        53 => {
            let mut query = vec![
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ];
            for label in ["version", "bind"] {
                query.push(label.len() as u8);
                query.extend_from_slice(label.as_bytes());
            }
            query.extend_from_slice(&[0x00, 0x00, 0x10, 0x00, 0x03]);
            query
        }
        123 => vec![0x1b, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        161 => vec![
            0x30, 0x26, 0x02, 0x01, 0x01, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69,
        ],
        500 => vec![0; 28],
        _ => vec![0x00, 0x00, 0x00, 0x00],
    }
}

/// One discovery method selected for execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DiscoveryStep {
    /// Link-layer ARP request/reply discovery.
    Arp,
    /// ICMP echo request/reply discovery.
    Icmp,
    /// TCP connect discovery.
    Tcp,
    /// UDP ping discovery.
    Udp,
}

/// Build the ordered discovery plan for a mode and the locally available methods.
fn discovery_plan(
    mode: DiscoveryMode,
    arp_available: bool,
    icmp_available: bool,
) -> Vec<DiscoveryStep> {
    match mode {
        DiscoveryMode::None => Vec::new(),
        DiscoveryMode::Arp => {
            if arp_available {
                vec![DiscoveryStep::Arp]
            } else if icmp_available {
                vec![DiscoveryStep::Icmp]
            } else {
                vec![DiscoveryStep::Tcp]
            }
        }
        DiscoveryMode::Icmp => {
            if icmp_available {
                vec![DiscoveryStep::Icmp]
            } else {
                vec![DiscoveryStep::Tcp]
            }
        }
        DiscoveryMode::Tcp => vec![DiscoveryStep::Tcp],
        DiscoveryMode::Udp => vec![DiscoveryStep::Tcp, DiscoveryStep::Udp],
        DiscoveryMode::All => {
            let mut steps = Vec::new();
            if arp_available {
                steps.push(DiscoveryStep::Arp);
            }
            if icmp_available {
                steps.push(DiscoveryStep::Icmp);
            }
            steps.push(DiscoveryStep::Tcp);
            steps
        }
    }
}

/// Return `true` when ARP discovery may run against `interface`.
fn arp_discovery_available(interface: &Interface) -> bool {
    cfg!(target_os = "linux")
        && is_privileged()
        && interface.first_ipv4().is_some()
        && interface.mac.is_some()
}

/// Run the configured discovery phase for already-expanded targets.
async fn discover_targets(
    config: &ScanConfig,
    interface: &Interface,
    targets: &[IpAddr],
) -> Vec<DiscoveredHost> {
    let mode = config.discovery.mode;
    if !mode.is_enabled() {
        return targets
            .iter()
            .map(|addr| DiscoveredHost {
                addr: *addr,
                mac: None,
            })
            .collect();
    }
    let timeout = probe_timeout(&config.timing).min(Duration::from_millis(750));
    let parallelism = config.timing.parallelism.max(4);
    let arp_available = arp_discovery_available(interface);
    let icmp_available = is_privileged();
    let plan = discovery_plan(mode, arp_available, icmp_available);
    debug!(
        ?mode,
        arp_available,
        icmp_available,
        plan = ?plan,
        "discovery plan selected"
    );
    if mode == DiscoveryMode::Arp && !arp_available {
        warn!(
            interface = %interface.name,
            icmp_available,
            "ARP discovery needs Linux layer-2 support and root; degrading to {}",
            if icmp_available { "ICMP echo" } else { "TCP" }
        );
    }
    if mode == DiscoveryMode::Icmp && !icmp_available {
        warn!("ICMP echo discovery needs root; falling back to TCP discovery");
    }
    let ports: Vec<u16> = if config.discovery.tcp_ports.is_empty() {
        vec![80, 443, 22, 445, 3389, 8080]
    } else {
        config.discovery.tcp_ports.clone()
    };
    let mut pending: Vec<IpAddr> = targets.to_vec();
    let mut found: Vec<DiscoveredHost> = Vec::new();
    let mut seen: HashSet<IpAddr> = HashSet::new();
    let mut fallback = false;
    for step in plan {
        if pending.is_empty() {
            break;
        }
        let discovered = match step {
            DiscoveryStep::Arp => match arp_discover(interface, &pending, timeout) {
                Ok(replies) => Some(
                    replies
                        .into_iter()
                        .map(|(addr, mac)| DiscoveredHost {
                            addr,
                            mac: Some(mac),
                        })
                        .collect::<Vec<_>>(),
                ),
                Err(err) => {
                    warn!(error = %err, "ARP discovery failed");
                    None
                }
            },
            DiscoveryStep::Icmp => match icmp_echo_discover(interface, &pending, timeout) {
                Ok(addresses) => Some(
                    addresses
                        .into_iter()
                        .map(|addr| DiscoveredHost { addr, mac: None })
                        .collect(),
                ),
                Err(err) => {
                    warn!(error = %err, "ICMP echo discovery failed");
                    None
                }
            },
            DiscoveryStep::Tcp => Some(
                tcp_discover(&pending, &ports, parallelism, timeout)
                    .await
                    .into_iter()
                    .map(|addr| DiscoveredHost { addr, mac: None })
                    .collect(),
            ),
            DiscoveryStep::Udp => Some(
                udp_discover(&pending, parallelism, timeout)
                    .await
                    .into_iter()
                    .map(|addr| DiscoveredHost { addr, mac: None })
                    .collect(),
            ),
        };
        match discovered {
            Some(hosts) => {
                for host in hosts {
                    if seen.insert(host.addr) {
                        found.push(host);
                    }
                }
                pending.retain(|address| !seen.contains(address));
            }
            None => {
                // ARP and ICMP form the whole plan only when selected explicitly.
                if matches!(mode, DiscoveryMode::Arp | DiscoveryMode::Icmp) {
                    fallback = true;
                }
            }
        }
    }
    if fallback && !pending.is_empty() {
        warn!(
            targets = pending.len(),
            "degrading discovery to TCP after a raw discovery failure"
        );
        for address in tcp_discover(&pending, &ports, parallelism, timeout).await {
            if seen.insert(address) {
                found.push(DiscoveredHost {
                    addr: address,
                    mac: None,
                });
            }
        }
    }
    found.sort_by_key(|host| host.addr);
    found
}

/// Run TCP-connect discovery against `targets` with bounded concurrency.
async fn tcp_discover(
    targets: &[IpAddr],
    ports: &[u16],
    parallelism: usize,
    timeout: Duration,
) -> Vec<IpAddr> {
    let semaphore = Arc::new(Semaphore::new(parallelism));
    let mut tasks: JoinSet<(IpAddr, bool)> = JoinSet::new();
    for address in targets {
        let permit = match semaphore.clone().acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => break,
        };
        let address = *address;
        let ports = ports.to_vec();
        tasks.spawn(async move {
            let _permit = permit;
            let mut up = false;
            for port in ports {
                let outcome = tcp_probe(SocketAddr::new(address, port), timeout).await;
                if matches!(outcome.state, PortState::Open | PortState::Closed) {
                    up = true;
                    break;
                }
            }
            (address, up)
        });
    }
    let mut live = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        if let Ok((address, true)) = joined {
            live.push(address);
        }
    }
    live
}

/// Run UDP-ping discovery against `targets` with bounded concurrency.
async fn udp_discover(targets: &[IpAddr], parallelism: usize, timeout: Duration) -> Vec<IpAddr> {
    let semaphore = Arc::new(Semaphore::new(parallelism));
    let mut tasks: JoinSet<(IpAddr, bool)> = JoinSet::new();
    for address in targets {
        let permit = match semaphore.clone().acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => break,
        };
        let address = *address;
        tasks.spawn(async move {
            let _permit = permit;
            let outcome = udp_probe(SocketAddr::new(address, 40125), &[0u8; 4], timeout).await;
            let up = matches!(outcome.state, PortState::Open | PortState::Closed);
            (address, up)
        });
    }
    let mut live = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        if let Ok((address, true)) = joined {
            live.push(address);
        }
    }
    live
}

/// Discover responsive hosts for the configured targets.
///
/// Discovery results carry the MAC address when layer-2 ARP discovery learned
/// one. Without Linux layer-2 support or root privileges the plan degrades to
/// ICMP echo and then TCP connect probes, as reported in warnings.
pub async fn discover_hosts(config: &ScanConfig) -> Result<Vec<DiscoveredHost>> {
    config.validate()?;
    let all_interfaces = interfaces()?;
    let interface = select_interface(&all_interfaces, config.interface.as_deref())?;
    let targets = TargetSet::from_specs(config.targets.clone())
        .expand()
        .await?;
    Ok(discover_targets(config, &interface, &targets).await)
}

/// Execute a one-shot stateless raw sweep.
///
/// The raw engine supports the techniques that cannot be expressed through the
/// operating system's TCP stack: SYN, FIN, NULL, XMAS, and ACK. It sends one
/// probe per target/port pair and correlates replies through
/// [`crate::correlation::stateless::StatelessStore`]. No target set is retained beyond the
/// in-flight window.
pub async fn run_raw(config: &ScanConfig, top_ports: &[u16]) -> Result<ScanOutcome> {
    use crate::correlation::stateless::StatelessStore;
    use crate::correlation::{CorrelationStore, ProbeKey};
    use crate::packet::parse;
    use nosk_transport::{OutboundPacket, RawTransport, TcpFlags, Transport};
    use rand::Rng;
    use std::collections::{HashMap, VecDeque};
    use std::net::SocketAddr;

    config.validate()?;
    if !raw_available() {
        return Err(Error::Privilege(
            "raw transport",
            "raw sockets require root on this platform".into(),
        ));
    }
    let started = SystemTime::now();
    let clock = Instant::now();
    let all_interfaces = interfaces()?;
    let interface = select_interface(&all_interfaces, config.interface.as_deref())?;
    let targets = TargetSet::from_specs(config.targets.clone())
        .expand()
        .await?;
    let ports = expand_ports(&config.ports, top_ports);
    if ports.is_empty() {
        return Err(Error::Config(
            "port specification expanded to zero ports; top:N requires a service pack".into(),
        ));
    }
    let technique = config
        .techniques
        .iter()
        .copied()
        .find(|technique| {
            matches!(
                technique,
                ScanTechnique::Syn
                    | ScanTechnique::Fin
                    | ScanTechnique::Null
                    | ScanTechnique::Xmas
                    | ScanTechnique::Ack
            )
        })
        .unwrap_or(ScanTechnique::Syn);
    let transport = RawTransport::open(&interface)?;
    let parallelism = config.timing.parallelism.clamp(1, 4096);
    let store = StatelessStore::new(parallelism.saturating_mul(2), 0);
    let timeout = probe_timeout(&config.timing).min(Duration::from_secs(5));
    let mut rng = rand::thread_rng();
    let sweep_seed = config.seed.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|duration| duration.as_nanos() as u64)
            .unwrap_or(1)
    });
    let mut jobs_vec: Vec<(ProbeKey, u32)> = Vec::new();
    for address in &targets {
        if address.is_ipv6() {
            return Err(Error::TransportUnavailable(
                "the raw backend is IPv4-only; use the async engine for IPv6 targets".into(),
            ));
        }
        for (proto, port) in &ports {
            if *proto != Protocol::Tcp {
                return Err(Error::TransportUnavailable(
                    "the raw sweep supports TCP techniques only".into(),
                ));
            }
            let src_port = select_source_port(config.stealth.source_port, &mut rng);
            let seq = rng.gen::<u32>().max(1);
            jobs_vec.push((
                ProbeKey {
                    dst_ip: *address,
                    dst_port: *port,
                    src_port,
                    proto: *proto,
                    technique,
                },
                seq,
            ));
        }
    }
    if config.stealth.randomize_order {
        use crate::correlation::stateless::Permutation;
        let permutation = Permutation::new(jobs_vec.len() as u64, sweep_seed);
        let mut ordered = Vec::with_capacity(jobs_vec.len());
        for index in 0..jobs_vec.len() as u64 {
            if let Some(job) = jobs_vec.get(permutation.permute(index) as usize) {
                ordered.push(*job);
            }
        }
        jobs_vec = ordered;
    }
    let mut jobs: VecDeque<(ProbeKey, u32)> = jobs_vec.into();
    let total_jobs = jobs.len();
    let mut hosts: HashMap<IpAddr, HostResult> = HashMap::new();
    for address in &targets {
        hosts.insert(*address, HostResult::new(*address, HostState::Up));
    }
    let mut ip_id_counter: u16 = rng.gen();
    let mut buffer = vec![0u8; 1 << 20];
    let mut completed = 0usize;
    let mut sent = 0usize;
    let hard_deadline = clock + timeout + Duration::from_secs(2);
    while completed < total_jobs && clock.elapsed() < timeout + Duration::from_secs(2) {
        while store.in_flight() < parallelism {
            let Some((key, seq)) = jobs.pop_front() else {
                break;
            };
            let mut packet = OutboundPacket::new(
                SocketAddr::new(key.dst_ip, key.dst_port),
                Protocol::Tcp,
                technique,
            );
            packet.src_port_override = Some(key.src_port);
            packet.tcp_seq = Some(seq);
            packet.tcp_ack = Some(0);
            packet.tcp_flags = match technique {
                ScanTechnique::Syn => TcpFlags::syn(),
                ScanTechnique::Fin => TcpFlags::fin(),
                ScanTechnique::Null => TcpFlags::empty(),
                ScanTechnique::Xmas => TcpFlags::xmas(),
                ScanTechnique::Ack => TcpFlags::ack(),
                _ => TcpFlags::syn(),
            };
            packet.ttl_override = config.stealth.ttl;
            packet.tos_override = config.stealth.tos;
            packet.fragment_mtu = config.stealth.fragment;
            packet.ip_id = Some(select_ip_id(
                config.stealth.ip_id,
                &mut rng,
                &mut ip_id_counter,
            ));
            match transport.send_batch(&[packet]) {
                Ok(_) => {
                    sent += 1;
                    store.register(key, Instant::now() + timeout);
                }
                Err(err) => {
                    warn!(error = %err, target = %key.dst_ip, port = key.dst_port, "raw probe send failed");
                    let evidence =
                        ResponseEvidence::synthetic(&key, "raw.send_failed", Duration::ZERO);
                    record_verdict(&mut hosts, key, Verdict::Filtered { evidence });
                    completed += 1;
                }
            }
        }
        let packets = transport.recv_batch(&mut buffer, Duration::from_millis(25))?;
        for raw in packets {
            if let Some(parsed) = parse(raw) {
                if let Some(verdict) = store.on_packet(&parsed) {
                    if let Some(src) = parsed.src {
                        let key = ProbeKey {
                            dst_ip: src,
                            dst_port: parsed.src_port.unwrap_or(0),
                            src_port: parsed.dst_port.unwrap_or(0),
                            proto: Protocol::Tcp,
                            technique,
                        };
                        record_verdict(&mut hosts, key, verdict);
                        completed += 1;
                    }
                }
            }
        }
        let now = Instant::now();
        for (handle, verdict) in store.reap(now) {
            record_verdict(&mut hosts, handle.key, verdict);
            completed += 1;
        }
        if Instant::now() > hard_deadline {
            break;
        }
        tokio::task::yield_now().await;
    }
    for (handle, verdict) in store.reap(Instant::now() + timeout + Duration::from_secs(1)) {
        record_verdict(&mut hosts, handle.key, verdict);
    }
    let mut hosts: Vec<HostResult> = hosts.into_values().collect();
    for host in &mut hosts {
        host.finish();
    }
    hosts.sort_by_key(|host| host.addr);
    let open_ports = hosts
        .iter()
        .map(|host| host.open_ports().count())
        .sum::<usize>();
    debug!(
        sent,
        total_jobs,
        completed,
        interface = %interface.name,
        "raw sweep complete"
    );
    let elapsed = clock.elapsed();
    let summary = ScanSummary {
        hosts_up: hosts.len(),
        hosts_down: targets.len().saturating_sub(hosts.len()),
        open_ports,
        elapsed,
        exit_code: 0,
    };
    let meta = ScanMeta {
        version: format!("noskscan {}", env!("CARGO_PKG_VERSION")),
        args: String::new(),
        backend: "raw".to_string(),
        interface: Some(interface.name.clone()),
        started,
    };
    Ok(ScanOutcome {
        hosts,
        meta,
        summary,
        backend: "raw",
        interface: interface.name,
    })
}

/// Shuffle probe jobs with the bijective permutation used by the stateless sweep.
fn shuffle_jobs<T: Copy>(jobs: &mut [T], seed: u64) {
    if jobs.len() < 2 {
        return;
    }
    use crate::correlation::stateless::Permutation;
    let permutation = Permutation::new(jobs.len() as u64, seed);
    let snapshot = jobs.to_vec();
    for (index, slot) in jobs.iter_mut().enumerate() {
        *slot = snapshot[permutation.permute(index as u64) as usize];
    }
}

/// Select a source port according to the configured strategy.
fn select_source_port(strategy: SourcePortStrategy, rng: &mut impl rand::Rng) -> u16 {
    match strategy {
        SourcePortStrategy::Random => rng.gen_range(32_768..=60_999),
        SourcePortStrategy::Fixed(port) => port,
        SourcePortStrategy::Range(low, high) => {
            let (low, high) = if low <= high {
                (low, high)
            } else {
                (high, low)
            };
            rng.gen_range(low..=high)
        }
    }
}

/// Select an IP identification value according to the configured strategy.
fn select_ip_id(strategy: IpIdStrategy, rng: &mut impl rand::Rng, counter: &mut u16) -> u16 {
    match strategy {
        IpIdStrategy::Random => rng.gen::<u16>(),
        IpIdStrategy::Zero => 0,
        IpIdStrategy::Increment => {
            *counter = counter.wrapping_add(1);
            *counter
        }
    }
}

fn record_verdict(
    hosts: &mut std::collections::HashMap<IpAddr, HostResult>,
    key: crate::correlation::ProbeKey,
    verdict: Verdict,
) {
    let evidence = verdict.evidence().clone();
    let result = PortResult {
        port: key.dst_port,
        proto: key.proto,
        state: verdict.state(),
        service: None,
        rtt: Some(evidence.rtt),
        evidence,
        provenance: Provenance::Active {
            backend: "raw".to_string(),
            technique: key.technique.as_str().to_string(),
            shard: 0,
        },
    };
    if let Some(host) = hosts.get_mut(&key.dst_ip) {
        host.upsert_port(result);
    }
}

/// Return `true` when a raw backend could be selected on this host.
pub fn raw_available() -> bool {
    is_privileged() && cfg!(any(target_os = "linux", target_os = "macos"))
}

/// Run discovery only and return the responsive addresses.
///
/// Use [`discover_hosts`] when the caller also needs link-layer metadata such
/// as MAC addresses.
pub async fn discover_only(config: &ScanConfig) -> Result<Vec<IpAddr>> {
    Ok(discover_hosts(config)
        .await?
        .into_iter()
        .map(|host| host.addr)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nosk_common::{DiscoveryConfig, MacAddr, TimingTemplate};

    fn test_interface() -> Interface {
        Interface {
            name: "test0".to_string(),
            index: 1,
            mac: Some(MacAddr([0x02, 0, 0, 0, 0, 1])),
            ipv4: vec!["192.0.2.10/24".parse().expect("network")],
            ipv6: Vec::new(),
            mtu: 1500,
            supports_xdp: false,
        }
    }

    fn discovery_config(mode: DiscoveryMode) -> ScanConfig {
        ScanConfig {
            targets: vec!["192.0.2.0/30".parse().expect("target")],
            ports: "80".parse().expect("ports"),
            discovery: DiscoveryConfig {
                mode,
                tcp_ports: Vec::new(),
            },
            timing: TimingProfile::for_template(TimingTemplate::T4),
            ..ScanConfig::default()
        }
    }

    #[test]
    fn arp_mode_degrades_in_order() {
        assert_eq!(
            discovery_plan(DiscoveryMode::Arp, true, true),
            vec![DiscoveryStep::Arp]
        );
        assert_eq!(
            discovery_plan(DiscoveryMode::Arp, false, true),
            vec![DiscoveryStep::Icmp]
        );
        assert_eq!(
            discovery_plan(DiscoveryMode::Arp, false, false),
            vec![DiscoveryStep::Tcp]
        );
    }

    #[test]
    fn icmp_mode_degrades_to_tcp() {
        assert_eq!(
            discovery_plan(DiscoveryMode::Icmp, false, true),
            vec![DiscoveryStep::Icmp]
        );
        assert_eq!(
            discovery_plan(DiscoveryMode::Icmp, true, false),
            vec![DiscoveryStep::Tcp]
        );
    }

    #[test]
    fn all_mode_uses_every_available_method_in_order() {
        assert_eq!(
            discovery_plan(DiscoveryMode::All, true, true),
            vec![DiscoveryStep::Arp, DiscoveryStep::Icmp, DiscoveryStep::Tcp]
        );
        assert_eq!(
            discovery_plan(DiscoveryMode::All, false, false),
            vec![DiscoveryStep::Tcp]
        );
        assert_eq!(
            discovery_plan(DiscoveryMode::All, false, true),
            vec![DiscoveryStep::Icmp, DiscoveryStep::Tcp]
        );
    }

    #[test]
    fn tcp_and_udp_modes_are_unchanged() {
        assert_eq!(
            discovery_plan(DiscoveryMode::Tcp, true, true),
            vec![DiscoveryStep::Tcp]
        );
        assert_eq!(
            discovery_plan(DiscoveryMode::Udp, true, true),
            vec![DiscoveryStep::Tcp, DiscoveryStep::Udp]
        );
        assert!(discovery_plan(DiscoveryMode::None, true, true).is_empty());
    }

    #[tokio::test]
    async fn disabled_discovery_keeps_every_target_without_macs() {
        let config = discovery_config(DiscoveryMode::None);
        let interface = test_interface();
        let targets: Vec<IpAddr> = vec![
            "192.0.2.1".parse().expect("address"),
            "192.0.2.2".parse().expect("address"),
        ];
        let discovered = discover_targets(&config, &interface, &targets).await;
        assert_eq!(discovered.len(), 2);
        assert_eq!(discovered[0].addr, targets[0]);
        assert!(discovered.iter().all(|host| host.mac.is_none()));
    }

    #[test]
    fn arp_availability_requires_linux_privileges_and_interface_addresses() {
        let interface = test_interface();
        let expected = cfg!(target_os = "linux") && is_privileged();
        assert_eq!(arp_discovery_available(&interface), expected);
        let mut no_mac = interface;
        no_mac.mac = None;
        assert!(!arp_discovery_available(&no_mac));
    }

    #[test]
    fn source_port_strategy_is_consumed() {
        use rand::SeedableRng;
        let mut rng = rand::rngs::StdRng::seed_from_u64(7);
        assert_eq!(
            select_source_port(SourcePortStrategy::Fixed(40_000), &mut rng),
            40_000
        );
        for _ in 0..32 {
            let port = select_source_port(SourcePortStrategy::Range(10_000, 10_010), &mut rng);
            assert!((10_000..=10_010).contains(&port));
            let port = select_source_port(SourcePortStrategy::Random, &mut rng);
            assert!((32_768..=60_999).contains(&port));
        }
    }

    #[test]
    fn ip_id_strategy_is_consumed() {
        use rand::SeedableRng;
        let mut rng = rand::rngs::StdRng::seed_from_u64(11);
        let mut counter = 0u16;
        assert_eq!(select_ip_id(IpIdStrategy::Zero, &mut rng, &mut counter), 0);
        assert_eq!(
            select_ip_id(IpIdStrategy::Increment, &mut rng, &mut counter),
            1
        );
        assert_eq!(
            select_ip_id(IpIdStrategy::Increment, &mut rng, &mut counter),
            2
        );
        let random = select_ip_id(IpIdStrategy::Random, &mut rng, &mut counter);
        let mut second_rng = rand::rngs::StdRng::seed_from_u64(11);
        let mut second_counter = 0u16;
        let _ = select_ip_id(IpIdStrategy::Zero, &mut second_rng, &mut second_counter);
        let _ = select_ip_id(
            IpIdStrategy::Increment,
            &mut second_rng,
            &mut second_counter,
        );
        let _ = select_ip_id(
            IpIdStrategy::Increment,
            &mut second_rng,
            &mut second_counter,
        );
        assert_eq!(
            random,
            select_ip_id(IpIdStrategy::Random, &mut second_rng, &mut second_counter)
        );
    }

    #[test]
    fn shuffle_is_deterministic_and_bijective() {
        let mut first: Vec<u32> = (0..64).collect();
        let mut second: Vec<u32> = (0..64).collect();
        shuffle_jobs(&mut first, 42);
        shuffle_jobs(&mut second, 42);
        assert_eq!(first, second);
        assert_ne!(first, (0..64).collect::<Vec<u32>>());
        let mut sorted = first.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, (0..64).collect::<Vec<u32>>());
    }
}
