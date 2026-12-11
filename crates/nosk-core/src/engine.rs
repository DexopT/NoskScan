//! Scan orchestration for the asynchronous backend.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use nosk_common::config::PromotionMode;
use nosk_common::{
    DiscoveryMode, Error, HostState, Interface, IpIdStrategy, PortEntry, PortSpec, PortState,
    Protocol, Result, ScanConfig, ScanTechnique, SourcePortStrategy, TimingProfile,
    TransportChoice,
};
use nosk_transport::{
    arp_discover, icmp_echo_discover, interfaces, is_privileged, select_interface, tcp_probe,
    udp_probe, OutboundPacket, TcpFlags, TransportCaps,
};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;
use tracing::{debug, warn};

use crate::correlation::{ProbeKey, ResponseEvidence, Verdict};
use crate::packet::{build_sctp_init, parse, ParsedPacket};
use crate::planner::{expand_ports, TargetSet};
use crate::promotion::{PromotionEvent, PromotionPolicy, PromotionRule};
use crate::result::{
    DiscoveredHost, HostResult, PortResult, Provenance, ScanMeta, ScanPhase, ScanSummary,
    ScanVerdict,
};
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
    /// Hosts that fired the promotion policy during the sweep, sorted by address.
    ///
    /// Promotions are advisory: `nosk-core` never runs version detection or OS
    /// probing, so the CLI consumes these events and runs its own deep phase
    /// (service and OS detection) only for promoted hosts. The sweep results in
    /// [`Self::hosts`] stay complete. Each host appears at most once;
    /// [`PromotionEvent::promoted_ports`] lists the ports worth deep probing and
    /// is empty when promotion fired on a closed-only response.
    pub promotions: Vec<PromotionEvent>,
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

/// Capabilities of the asynchronous operating-system-socket backend.
fn async_caps() -> TransportCaps {
    TransportCaps {
        zero_copy: false,
        raw: false,
        spoofing: false,
        l2: false,
        passive: false,
        max_batch: 1024,
    }
}

/// Capabilities of the raw packet backend.
pub(crate) fn raw_caps() -> TransportCaps {
    TransportCaps {
        zero_copy: false,
        raw: true,
        spoofing: true,
        l2: false,
        passive: false,
        max_batch: 64,
    }
}

/// Describe the raw backend for capability checks and tests.
pub(crate) fn raw_backend_info() -> BackendInfo {
    BackendInfo {
        name: "raw",
        caps: raw_caps(),
    }
}

/// Select a backend and report its capabilities.
pub fn select_backend(config: &ScanConfig) -> Result<BackendInfo> {
    match config.transport {
        TransportChoice::Async | TransportChoice::Auto => Ok(BackendInfo {
            name: "async",
            caps: async_caps(),
        }),
        TransportChoice::Raw => {
            if raw_available() {
                Ok(BackendInfo {
                    name: "raw",
                    caps: raw_caps(),
                })
            } else {
                Err(Error::Privilege(
                    "raw transport",
                    "raw sockets require root on this platform".into(),
                ))
            }
        }
        TransportChoice::L2 => {
            if l2_available() {
                Ok(BackendInfo {
                    name: "l2",
                    caps: TransportCaps {
                        zero_copy: false,
                        raw: true,
                        spoofing: true,
                        l2: true,
                        passive: false,
                        max_batch: 64,
                    },
                })
            } else {
                Err(Error::TransportUnavailable(
                    "the layer-2 backend requires Linux, root/CAP_NET_RAW and an interface with \
                     a MAC address"
                        .into(),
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

/// Check that the idle technique can run on `backend` with `zombie`.
///
/// Idle scanning needs raw packet construction *and* source spoofing, plus an
/// explicit zombie host: without one every result would be a false `closed`.
/// The error messages name the technique and the missing ingredient so
/// operators can fix the invocation instead of misreading the results.
pub(crate) fn idle_available(backend: &BackendInfo, zombie: Option<Ipv4Addr>) -> Result<()> {
    if !backend.caps.raw || !backend.caps.spoofing {
        return Err(Error::TransportUnavailable(format!(
            "idle scanning requires raw packet construction and source spoofing, which the {} \
             backend does not provide; rerun with --transport raw and --zombie <IPv4>",
            backend.name
        )));
    }
    if zombie.is_none() {
        return Err(Error::Config(
            "idle scanning requires a zombie host; pass --zombie <IPv4> so noskscan can classify \
             ports through the zombie's IP-ID counter"
                .into(),
        ));
    }
    Ok(())
}

fn effective_techniques(
    config: &ScanConfig,
    backend: &BackendInfo,
    zombie: Option<Ipv4Addr>,
) -> Result<Vec<ScanTechnique>> {
    let requested = if config.techniques.is_empty() {
        vec![ScanTechnique::Connect]
    } else {
        config.techniques.clone()
    };
    let mut techniques = Vec::new();
    for technique in requested {
        // Idle has its own requirement set (raw + spoofing + zombie), so it is
        // checked before the generic raw-capability branch.
        if technique == ScanTechnique::Idle {
            idle_available(backend, zombie)?;
            techniques.push(technique);
            continue;
        }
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
                "technique '{}' requires raw packet construction, which the {} backend does not \
                 provide; rerun with --transport raw",
                technique.as_str(),
                backend.name
            )));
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

pub(crate) fn probe_timeout(profile: &TimingProfile) -> Duration {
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

/// Execute a scan without a probe-payload provider.
pub async fn run_with_top_ports(config: &ScanConfig, top_ports: &[u16]) -> Result<ScanOutcome> {
    run_with_top_ports_and_provider(config, top_ports, None).await
}

/// Execute a scan, resolving `top:N` port entries against a service pack.
///
/// `provider` optionally overrides built-in probe payloads (the WASM probe
/// builder seam). Only the raw engine consults it; async OS-socket probes have
/// no payload to override.
pub async fn run_with_top_ports_and_provider(
    config: &ScanConfig,
    top_ports: &[u16],
    provider: Option<&dyn crate::hook::ProbePayloadProvider>,
) -> Result<ScanOutcome> {
    config.validate()?;
    let wants_raw = matches!(config.transport, TransportChoice::Raw | TransportChoice::L2)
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
        return if config.techniques.contains(&ScanTechnique::Idle) {
            run_raw_with_zombie(config, top_ports, None).await
        } else {
            run_raw_internal(config, top_ports, provider).await
        };
    }
    run_async(config, top_ports).await
}

/// Counters used to build the 12-feature [`nosk_ai::ScanState`] for the policy.
#[cfg(feature = "ai")]
#[derive(Default)]
struct PolicyCounters {
    open: u64,
    closed: u64,
    filtered: u64,
    answered: u64,
    rtt_sum_ns: f64,
    rtt_sq_sum_ns: f64,
    transport_mode: u8,
}

#[cfg(feature = "ai")]
impl PolicyCounters {
    fn record(&mut self, verdict: &ScanVerdict) {
        match verdict.state {
            PortState::Open | PortState::OpenFiltered | PortState::Unfiltered => self.open += 1,
            PortState::Closed => {
                self.closed += 1;
                self.answered += 1;
            }
            PortState::Filtered | PortState::PassiveObserved => self.filtered += 1,
        }
        let rtt_ns = verdict.evidence.rtt.as_nanos() as f64;
        if rtt_ns > 0.0 {
            self.rtt_sum_ns += rtt_ns;
            self.rtt_sq_sum_ns += rtt_ns * rtt_ns;
            self.answered += 1;
        }
        self.transport_mode = match verdict.key.proto {
            Protocol::Udp => 1,
            _ => 0,
        };
    }

    fn state(
        &self,
        config: &ScanConfig,
        attempt: u8,
        loss_rate: f32,
        hour_of_day: u8,
    ) -> nosk_ai::ScanState {
        let total = self.open + self.closed + self.filtered;
        let ratio = |value: u64| {
            if total == 0 {
                0.0
            } else {
                value as f32 / total as f32
            }
        };
        let mean_ns = if self.answered == 0 {
            0.0
        } else {
            self.rtt_sum_ns / self.answered as f64
        };
        let variance_ns = if self.answered == 0 {
            0.0
        } else {
            (self.rtt_sq_sum_ns / self.answered as f64 - mean_ns * mean_ns).max(0.0)
        };
        nosk_ai::ScanState {
            open_ratio: ratio(self.open),
            closed_ratio: ratio(self.closed),
            filtered_ratio: ratio(self.filtered),
            rst_rate: if self.answered == 0 {
                0.0
            } else {
                self.closed as f32 / self.answered as f32
            },
            mean_rtt: Duration::from_nanos(mean_ns as u64),
            rtt_variance: Duration::from_nanos(variance_ns as u64),
            attempt,
            timing_level: timing_level(config.timing.template),
            transport_mode: self.transport_mode,
            loss_rate,
            target_type: nosk_ai::TargetType::Unknown,
            hour_of_day,
        }
    }
}

#[cfg(feature = "ai")]
fn timing_level(template: nosk_common::TimingTemplate) -> u8 {
    use nosk_common::TimingTemplate;
    match template {
        TimingTemplate::T0 => 0,
        TimingTemplate::T1 => 1,
        TimingTemplate::T2 => 2,
        TimingTemplate::T3 => 3,
        TimingTemplate::T4 => 4,
        TimingTemplate::T5 => 5,
        TimingTemplate::Custom => 3,
    }
}

async fn run_async(config: &ScanConfig, top_ports: &[u16]) -> Result<ScanOutcome> {
    let started = SystemTime::now();
    let clock = Instant::now();
    let backend = select_backend(config)?;
    let techniques = effective_techniques(config, &backend, None)?;
    if let Some(technique) = techniques
        .iter()
        .find(|technique| !matches!(technique, ScanTechnique::Connect | ScanTechnique::Udp))
    {
        return Err(Error::TransportUnavailable(format!(
            "the async backend cannot run technique '{}': it requires raw packet construction; \
             rerun with --transport raw",
            technique.as_str()
        )));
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
    #[cfg(feature = "ai")]
    let ai_policy = nosk_ai::policy_for(config)?;
    #[cfg(feature = "ai")]
    let mut policy_counters = PolicyCounters::default();
    #[cfg(feature = "ai")]
    let mut policy_rounds: u8 = 0;
    let timeout = probe_timeout(&config.timing);
    let retries = config.timing.retries;

    let live = discover_targets(config, &interface, &targets).await;
    debug!(discovered = live.len(), "discovery complete");

    let mut ports = expand_ports(&config.ports, top_ports);
    if ports.is_empty() {
        return Err(Error::Config(
            "port specification expanded to zero ports; top:N requires a service pack".into(),
        ));
    }
    // `-s udp` treats every listed port as UDP, Nmap-style, even when the port
    // specification did not carry an explicit `u:` qualifier.
    if techniques.contains(&ScanTechnique::Udp) && !techniques.contains(&ScanTechnique::Connect) {
        ports = ports
            .into_iter()
            .map(|(_, port)| (Protocol::Udp, port))
            .collect();
    }

    let mut hosts: HashMap<IpAddr, HostResult> = HashMap::new();
    merge_discovered(&mut hosts, &live);

    let (verdict_tx, mut verdict_rx) = mpsc::unbounded_channel::<ScanVerdict>();
    let semaphore = Arc::new(Semaphore::new(parallelism));
    let mut tasks: JoinSet<()> = JoinSet::new();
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
    #[cfg(feature = "ai")]
    let total_jobs = jobs.len();
    #[cfg(feature = "ai")]
    let hour_of_day = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| ((elapsed.as_secs() / 3600) % 24) as u8)
        .unwrap_or(0);
    #[cfg(feature = "ai")]
    let mut policy_delay = Duration::ZERO;
    for (index, (address, port, proto, technique)) in jobs.into_iter().enumerate() {
        #[cfg(not(feature = "ai"))]
        let _ = index;
        let permit = match semaphore.clone().acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => {
                return Err(Error::Other("scan semaphore closed unexpectedly".into()));
            }
        };
        let delay = sampler.sample_with_jitter(&config.timing.scan_delay, config.stealth.jitter);
        #[cfg(feature = "ai")]
        if index % 256 == 255 {
            let state = policy_counters.state(config, policy_rounds, aimd.loss_rate(), hour_of_day);
            policy_rounds = policy_rounds.saturating_add(1);
            match ai_policy.decide(&state) {
                nosk_ai::Action::Backoff { delay_ms } => {
                    policy_delay = Duration::from_millis(delay_ms.min(5_000));
                }
                nosk_ai::Action::ReduceConcurrency { factor } => {
                    let factor = factor.clamp(0.05, 1.0);
                    policy_delay =
                        Duration::from_millis((((1.0 - factor) * 50.0).round() as u64).min(5_000));
                }
                nosk_ai::Action::Stop => {
                    warn!(
                        scanned = index,
                        total_jobs, "AI policy requested a stop; truncating the sweep"
                    );
                    break;
                }
                nosk_ai::Action::Retry
                | nosk_ai::Action::SwitchTechnique(_)
                | nosk_ai::Action::Continue => {}
            }
        }
        #[cfg(feature = "ai")]
        if !policy_delay.is_zero() {
            tokio::time::sleep(policy_delay).await;
            policy_delay = Duration::ZERO;
        }
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        bucket.acquire(1).await;
        aimd.record_sent(1);
        let verdict_tx = verdict_tx.clone();
        tasks.spawn(async move {
            let _permit = permit;
            let verdict = probe_port(address, port, proto, technique, timeout, retries).await;
            if verdict_tx.send(verdict).is_err() {
                warn!(target = %address, port, "verdict channel closed; dropping verdict");
            }
        });
    }

    while let Some(joined) = tasks.join_next().await {
        if let Err(err) = joined {
            warn!(error = %err, "probe task failed");
        }
        #[cfg(feature = "ai")]
        drain_verdicts_counted(&mut hosts, &mut verdict_rx, &mut policy_counters);
        #[cfg(not(feature = "ai"))]
        drain_verdicts(&mut hosts, &mut verdict_rx);
    }
    // Every worker has finished and dropped its sender, so the channel is
    // closed and this drains the tail without blocking.
    drop(verdict_tx);
    while let Some(verdict) = verdict_rx.recv().await {
        #[cfg(feature = "ai")]
        policy_counters.record(&verdict);
        merge_verdict(&mut hosts, verdict);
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
    let promotions = build_promotions(config.promotion, &hosts);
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
        promotions,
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
) -> ScanVerdict {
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
    ScanVerdict {
        key: ProbeKey {
            dst_ip: address,
            dst_port: port,
            src_port: 0,
            proto,
            technique,
        },
        state,
        evidence,
        provenance: Provenance::Active {
            backend: "async".to_string(),
            technique: technique.as_str().to_string(),
            shard: 0,
        },
        phase: ScanPhase::Sweep,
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

/// IP protocol numbers probed by `-s ip-proto` when the port specification is
/// not an explicit numeric list.
///
/// The set mirrors Nmap's `-sO` default: ICMP, IGMP, TCP, UDP, IPv6
/// encapsulation, GRE, ESP, AH, ICMPv6, and SCTP.
const DEFAULT_IP_PROTOCOLS: [u8; 10] = [1, 2, 6, 17, 41, 47, 50, 51, 58, 132];

/// One probe queued for the stateless raw sweep.
#[derive(Clone, Copy, Debug)]
struct RawJob {
    /// Probe identity. For IP-protocol probes `key.dst_port` is the protocol
    /// number and `key.src_port` is zero.
    key: ProbeKey,
    /// TCP sequence number, or the SCTP initiate tag for `-s sctp`.
    token: u32,
}

/// Return the raw technique selected from the configured technique list.
///
/// The stateless sweep runs a single technique, chosen as the first raw-capable
/// entry in configuration order; with no explicit selection it falls back to a
/// TCP SYN sweep. Idle scanning is not a stateless sweep technique: it runs
/// through [`crate::run_idle`] (or [`run_raw_with_zombie`] with a zombie).
fn raw_technique(techniques: &[ScanTechnique]) -> ScanTechnique {
    techniques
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
                    | ScanTechnique::Sctp
                    | ScanTechnique::IpProto
                    | ScanTechnique::Udp
            )
        })
        .unwrap_or(ScanTechnique::Syn)
}

/// Expand the port specification into the IP protocol numbers probed by
/// `-s ip-proto`.
///
/// A specification made only of explicit single ports and ranges is interpreted
/// as a list of IP protocol numbers; `top:N` entries (or an empty specification)
/// select [`DEFAULT_IP_PROTOCOLS`] instead. Explicit numbers must fit in a byte
/// because the IP protocol field is eight bits wide.
fn ip_protocol_targets(spec: &PortSpec) -> Result<Vec<u8>> {
    let all_explicit = !spec.entries.is_empty()
        && spec
            .entries
            .iter()
            .all(|entry| !matches!(entry, PortEntry::Top { .. }));
    if !all_explicit {
        return Ok(DEFAULT_IP_PROTOCOLS.to_vec());
    }
    let mut protocols = Vec::new();
    for entry in &spec.entries {
        match entry {
            PortEntry::Single { port, .. } => push_ip_protocol(&mut protocols, *port)?,
            PortEntry::Range { start, end, .. } => {
                for number in *start..=*end {
                    push_ip_protocol(&mut protocols, number)?;
                }
            }
            PortEntry::Top { .. } => {}
        }
    }
    Ok(protocols)
}

/// Append one IP protocol number, rejecting values the IP header cannot carry.
fn push_ip_protocol(protocols: &mut Vec<u8>, value: u16) -> Result<()> {
    let number = u8::try_from(value).map_err(|_| {
        Error::Config(format!(
            "IP protocol number {value} is out of range for -s ip-proto (0-255); \
             pass explicit protocol numbers or omit the port specification"
        ))
    })?;
    if !protocols.contains(&number) {
        protocols.push(number);
    }
    Ok(())
}

/// Build the outbound packet for one raw job.
///
/// TCP techniques set the transport fields via [`OutboundPacket`] overrides and
/// let the backend compute the checksum. SCTP carries its common header (ports,
/// verification tag, CRC-32c) inside the payload because the kernel does not
/// rewrite SCTP headers. IP-protocol probes are an IP header with no payload.
fn raw_outbound_packet(job: &RawJob, technique: ScanTechnique) -> OutboundPacket {
    let mut packet = OutboundPacket::new(
        SocketAddr::new(job.key.dst_ip, job.key.dst_port),
        job.key.proto,
        technique,
    );
    match technique {
        ScanTechnique::Sctp => {
            let initial_tsn = job
                .token
                .wrapping_mul(0x9e37_79b9)
                .wrapping_add(0x7f4a_7c15);
            packet.payload =
                build_sctp_init(job.key.src_port, job.key.dst_port, job.token, initial_tsn);
        }
        ScanTechnique::IpProto => {}
        ScanTechnique::Udp => {
            packet.src_port_override = Some(job.key.src_port);
            packet.payload = udp_payload(job.key.dst_port);
        }
        _ => {
            packet.src_port_override = Some(job.key.src_port);
            packet.tcp_seq = Some(job.token);
            packet.tcp_ack = Some(0);
            packet.tcp_flags = match technique {
                ScanTechnique::Syn => TcpFlags::syn(),
                ScanTechnique::Fin => TcpFlags::fin(),
                ScanTechnique::Null => TcpFlags::empty(),
                ScanTechnique::Xmas => TcpFlags::xmas(),
                ScanTechnique::Ack => TcpFlags::ack(),
                _ => TcpFlags::syn(),
            };
        }
    }
    packet
}

/// Execute a raw scan, running the idle technique when a zombie is supplied.
///
/// This is the engine-side wiring for `-s idle --zombie <IPv4>`: with an idle
/// technique and `Some(zombie)` the call is delegated to
/// [`crate::run_idle`], and with an idle technique and no zombie it fails with
/// an explicit configuration error instead of silently falling back to another
/// technique. Every other technique keeps using [`run_raw`] unchanged.
pub async fn run_raw_with_zombie(
    config: &ScanConfig,
    top_ports: &[u16],
    zombie: Option<Ipv4Addr>,
) -> Result<ScanOutcome> {
    config.validate()?;
    if config.techniques.contains(&ScanTechnique::Idle) {
        return match zombie {
            Some(zombie) => crate::idle::run_idle(config, zombie, top_ports).await,
            None => Err(Error::Config(
                "idle scanning requires a zombie host; pass --zombie <IPv4> or call run_idle \
                 with an explicit zombie address"
                    .into(),
            )),
        };
    }
    run_raw(config, top_ports).await
}

/// Execute a one-shot stateless raw sweep.
///
/// The raw engine supports the techniques that cannot be expressed through the
/// operating system's TCP stack:
///
/// * TCP SYN, FIN, NULL, XMAS, and ACK against the expanded port specification;
/// * SCTP INIT (`-s sctp`), which sends one INIT chunk per expanded port;
/// * IP protocol scanning (`-s ip-proto`), which sends one empty IP packet per
///   protocol number.
///
/// Replies are correlated through
/// [`crate::correlation::stateless::StatelessStore`] and every result goes
/// through the [`ScanVerdict`] channel and the single merger; no target set is
/// retained beyond the in-flight window.
///
/// # Result representation
///
/// * SCTP results carry `proto = Protocol::Sctp` and `port = <scanned port>`.
/// * IP-protocol results carry `proto = Protocol::IpProto(n)` and `port = n`,
///   that is the protocol number is used as the port field so results and
///   reports need no new result type.
///
/// # IP-protocol port specification
///
/// When `config.ports` contains only explicit single ports and ranges, those
/// numbers are interpreted as IP protocol numbers and must lie in `0..=255`.
/// Otherwise (`top:N`, or an empty specification) the
/// [`DEFAULT_IP_PROTOCOLS`] set is used. Protocol qualifiers such as `s:` are
/// ignored for this technique.
pub async fn run_raw(config: &ScanConfig, top_ports: &[u16]) -> Result<ScanOutcome> {
    run_raw_internal(config, top_ports, None).await
}

/// Execute a raw sweep with an optional probe-payload provider.
pub async fn run_raw_with_provider(
    config: &ScanConfig,
    top_ports: &[u16],
    provider: Option<&dyn crate::hook::ProbePayloadProvider>,
) -> Result<ScanOutcome> {
    run_raw_internal(config, top_ports, provider).await
}

async fn run_raw_internal(
    config: &ScanConfig,
    top_ports: &[u16],
    provider: Option<&dyn crate::hook::ProbePayloadProvider>,
) -> Result<ScanOutcome> {
    use crate::correlation::stateless::StatelessStore;
    use crate::correlation::CorrelationStore;
    use nosk_transport::{RawTransport, Transport};
    use rand::Rng;
    use std::collections::{HashMap, VecDeque};

    config.validate()?;
    if config.techniques.contains(&ScanTechnique::Idle) {
        return Err(Error::Config(
            "idle scanning requires a zombie host; call run_idle with the zombie address (CLI: \
             --zombie <IPv4>) instead of the standard raw sweep"
                .into(),
        ));
    }
    let started = SystemTime::now();
    let clock = Instant::now();
    let all_interfaces = interfaces()?;
    let interface = select_interface(&all_interfaces, config.interface.as_deref())?;
    let use_l2 = config.transport == TransportChoice::L2;
    if use_l2 {
        if !l2_available() {
            return Err(Error::TransportUnavailable(
                "the layer-2 backend requires Linux, root/CAP_NET_RAW and an interface with a MAC                  address"
                    .into(),
            ));
        }
        if interface.mac.is_none() || interface.first_ipv4().is_none() {
            return Err(Error::TransportUnavailable(
                "the selected interface needs both an IPv4 address and a MAC address for L2 \
                 scanning"
                    .into(),
            ));
        }
    } else if !raw_available() {
        return Err(Error::Privilege(
            "raw transport",
            "raw sockets require root on this platform".into(),
        ));
    }
    let targets = TargetSet::from_specs(config.targets.clone())
        .expand()
        .await?;
    let mut ports = expand_ports(&config.ports, top_ports);
    let technique = raw_technique(&config.techniques);
    if technique == ScanTechnique::Udp {
        // `-s udp` treats every listed port as UDP, Nmap-style.
        ports = ports
            .into_iter()
            .map(|(_, port)| (Protocol::Udp, port))
            .collect();
    }
    // IP-protocol probes are derived from the port specification; every other
    // technique scans the expanded ports.
    let protocols = if technique == ScanTechnique::IpProto {
        ip_protocol_targets(&config.ports)?
    } else {
        Vec::new()
    };
    if technique != ScanTechnique::IpProto && ports.is_empty() {
        return Err(Error::Config(
            "port specification expanded to zero ports; top:N requires a service pack".into(),
        ));
    }
    let extra_protocols: Vec<u8> = match technique {
        ScanTechnique::Sctp => vec![Protocol::Sctp.number().unwrap_or(132)],
        ScanTechnique::IpProto => protocols.clone(),
        _ => Vec::new(),
    };
    let transport: Box<dyn Transport> = if use_l2 {
        Box::new(nosk_transport::L2Transport::open(&interface)?)
    } else {
        Box::new(RawTransport::open_for(&interface, &extra_protocols)?)
    };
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
    let mut jobs_vec: Vec<RawJob> = Vec::new();
    for address in &targets {
        if address.is_ipv6() {
            return Err(Error::TransportUnavailable(
                "the raw backend is IPv4-only; use the async engine for IPv6 targets".into(),
            ));
        }
        match technique {
            ScanTechnique::IpProto => {
                for number in &protocols {
                    jobs_vec.push(RawJob {
                        key: ProbeKey {
                            dst_ip: *address,
                            dst_port: u16::from(*number),
                            src_port: 0,
                            proto: Protocol::IpProto(*number),
                            technique,
                        },
                        token: 0,
                    });
                }
            }
            ScanTechnique::Sctp => {
                for (_proto, port) in &ports {
                    let src_port = select_source_port(config.stealth.source_port, &mut rng);
                    let initiate_tag = rng.gen::<u32>().max(1);
                    jobs_vec.push(RawJob {
                        key: ProbeKey {
                            dst_ip: *address,
                            dst_port: *port,
                            src_port,
                            proto: Protocol::Sctp,
                            technique,
                        },
                        token: initiate_tag,
                    });
                }
            }
            ScanTechnique::Udp => {
                for (_proto, port) in &ports {
                    let src_port = select_source_port(config.stealth.source_port, &mut rng);
                    jobs_vec.push(RawJob {
                        key: ProbeKey {
                            dst_ip: *address,
                            dst_port: *port,
                            src_port,
                            proto: Protocol::Udp,
                            technique,
                        },
                        token: 0,
                    });
                }
            }
            _ => {
                for (proto, port) in &ports {
                    if *proto != Protocol::Tcp {
                        return Err(Error::TransportUnavailable(
                            "TCP raw techniques scan TCP ports only; use -s udp or -s sctp \
                             for other protocols"
                                .into(),
                        ));
                    }
                    let src_port = select_source_port(config.stealth.source_port, &mut rng);
                    let seq = rng.gen::<u32>().max(1);
                    jobs_vec.push(RawJob {
                        key: ProbeKey {
                            dst_ip: *address,
                            dst_port: *port,
                            src_port,
                            proto: *proto,
                            technique,
                        },
                        token: seq,
                    });
                }
            }
        }
    }
    if config.stealth.randomize_order {
        // Both engines shuffle through [`shuffle_jobs`], so a fixed `--seed`
        // reproduces the exact dispatch order on either backend.
        shuffle_jobs(&mut jobs_vec, sweep_seed);
    }
    let mut jobs: VecDeque<RawJob> = jobs_vec.into();
    let total_jobs = jobs.len();
    let discovered: Vec<DiscoveredHost> = targets
        .iter()
        .map(|addr| DiscoveredHost {
            addr: *addr,
            mac: None,
        })
        .collect();
    let mut hosts: HashMap<IpAddr, HostResult> = HashMap::new();
    merge_discovered(&mut hosts, &discovered);
    let (verdict_tx, mut verdict_rx) = mpsc::unbounded_channel::<ScanVerdict>();
    let mut ip_id_counter: u16 = rng.gen();
    let mut buffer = vec![0u8; 1 << 20];
    let mut completed = 0usize;
    let mut sent = 0usize;
    let hard_deadline = clock + timeout + Duration::from_secs(2);
    while completed < total_jobs && clock.elapsed() < timeout + Duration::from_secs(2) {
        while store.in_flight() < parallelism {
            let Some(job) = jobs.pop_front() else {
                break;
            };
            let key = job.key;
            let mut packet = raw_outbound_packet(&job, technique);
            if let Some(provider) = provider {
                let context = crate::hook::ProbeOverrideContext {
                    target: key.dst_ip,
                    port: key.dst_port,
                    proto: key.proto,
                    technique,
                    attempt: 1,
                };
                if let Some(overridden) = provider.probe_override(&context) {
                    packet.payload = overridden.payload;
                    if let Some(flags) = overridden.tcp_flags {
                        packet.tcp_flags = nosk_transport::TcpFlags::from_bits(flags);
                    }
                }
            }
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
                    emit_raw_verdict(&verdict_tx, key, Verdict::Filtered { evidence });
                    completed += 1;
                }
            }
        }
        let packets = transport.recv_batch(&mut buffer, Duration::from_millis(25))?;
        for raw in packets {
            if let Some(parsed) = parse(raw) {
                if let Some((key, verdict)) = store.on_packet_with_key(&parsed) {
                    emit_raw_verdict(&verdict_tx, key, verdict);
                    completed += 1;
                }
            }
        }
        let now = Instant::now();
        for (handle, verdict) in store.reap(now) {
            emit_raw_verdict(&verdict_tx, handle.key, verdict);
            completed += 1;
        }
        drain_verdicts(&mut hosts, &mut verdict_rx);
        if Instant::now() > hard_deadline {
            break;
        }
        tokio::task::yield_now().await;
    }
    for (handle, verdict) in store.reap(Instant::now() + timeout + Duration::from_secs(1)) {
        emit_raw_verdict(&verdict_tx, handle.key, verdict);
    }
    drop(verdict_tx);
    while let Some(verdict) = verdict_rx.recv().await {
        merge_verdict(&mut hosts, verdict);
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
        technique = technique.as_str(),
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
    let promotions = build_promotions(config.promotion, &hosts);
    let meta = ScanMeta {
        version: format!("noskscan {}", env!("CARGO_PKG_VERSION")),
        args: String::new(),
        backend: if use_l2 { "l2" } else { "raw" }.to_string(),
        interface: Some(interface.name.clone()),
        started,
    };
    Ok(ScanOutcome {
        hosts,
        meta,
        summary,
        promotions,
        backend: if use_l2 { "l2" } else { "raw" },
        interface: interface.name,
    })
}

/// Shuffle probe jobs with the bijective permutation used by the stateless sweep.
pub(crate) fn shuffle_jobs<T: Copy>(jobs: &mut [T], seed: u64) {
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

/// Initialize the host map from discovery results.
///
/// Returns the discovered addresses in input order. This is the only place a
/// [`HostResult`] is created during a scan.
pub(crate) fn merge_discovered(
    hosts: &mut HashMap<IpAddr, HostResult>,
    discovered: &[DiscoveredHost],
) -> Vec<IpAddr> {
    let mut addresses = Vec::with_capacity(discovered.len());
    for host in discovered {
        addresses.push(host.addr);
        let mut result = HostResult::new(host.addr, HostState::Up);
        result.mac = host.mac;
        hosts.insert(host.addr, result);
    }
    addresses
}

/// Merge one pipeline verdict into the host results.
///
/// This is the single site that assembles a [`PortResult`] and the single place
/// a verdict mutates [`HostResult`] port state. For a `(port, protocol)` tuple
/// the first non-filtered verdict wins; a filtered verdict only fills a slot
/// that no other verdict claimed.
pub(crate) fn merge_verdict(hosts: &mut HashMap<IpAddr, HostResult>, verdict: ScanVerdict) {
    let Some(host) = hosts.get_mut(&verdict.key.dst_ip) else {
        debug!(target = %verdict.key.dst_ip, "verdict for undiscovered host dropped");
        return;
    };
    let result = PortResult {
        port: verdict.key.dst_port,
        proto: verdict.key.proto,
        state: verdict.state,
        service: None,
        rtt: Some(verdict.evidence.rtt),
        evidence: verdict.evidence,
        provenance: verdict.provenance,
    };
    if let Some(existing) = host
        .ports
        .iter_mut()
        .find(|entry| entry.port == result.port && entry.proto == result.proto)
    {
        if existing.state == PortState::Filtered && result.state != PortState::Filtered {
            *existing = result;
        }
        return;
    }
    host.ports.push(result);
    host.ports
        .sort_by_key(|entry| (entry.port, entry.proto.number()));
}

/// Drain verdicts into the host map while counting states for the AI policy.
#[cfg(feature = "ai")]
fn drain_verdicts_counted(
    hosts: &mut HashMap<IpAddr, HostResult>,
    verdicts: &mut mpsc::UnboundedReceiver<ScanVerdict>,
    counters: &mut PolicyCounters,
) {
    while let Ok(verdict) = verdicts.try_recv() {
        counters.record(&verdict);
        merge_verdict(hosts, verdict);
    }
}

/// Drain every verdict currently queued on the channel into the host map.
pub(crate) fn drain_verdicts(
    hosts: &mut HashMap<IpAddr, HostResult>,
    verdicts: &mut mpsc::UnboundedReceiver<ScanVerdict>,
) {
    while let Ok(verdict) = verdicts.try_recv() {
        merge_verdict(hosts, verdict);
    }
}

/// Turn a correlation verdict into a pipeline verdict for the raw backend.
///
/// The evidence is carried through unchanged: raw verdicts always hold captured
/// packets, including the synthetic evidence created when a send fails.
fn emit_raw_verdict(
    verdict_tx: &mpsc::UnboundedSender<ScanVerdict>,
    key: ProbeKey,
    verdict: Verdict,
) {
    let state = verdict.state();
    let scan_verdict = ScanVerdict {
        key,
        state,
        evidence: verdict.into_evidence(),
        provenance: Provenance::Active {
            backend: "raw".to_string(),
            technique: key.technique.as_str().to_string(),
            shard: 0,
        },
        phase: ScanPhase::Sweep,
    };
    if verdict_tx.send(scan_verdict).is_err() {
        warn!(target = %key.dst_ip, port = key.dst_port, "verdict channel closed; dropping verdict");
    }
}

/// Ports a promoted host should be deep-probed on, sorted and deduplicated.
///
/// `OnAnyResponse` selects every port that answered and is not conclusively
/// closed (open, open|filtered, unfiltered); a host that only answered with
/// resets therefore has no ports to deep-probe. `OnOpenOnly` selects open ports
/// only. `Never` selects nothing.
fn promotion_ports(rule: PromotionRule, ports: &[PortResult]) -> Vec<u16> {
    let mut selected: Vec<u16> = ports
        .iter()
        .filter(|port| match rule {
            PromotionRule::OnAnyResponse => {
                !matches!(port.state, PortState::Filtered | PortState::Closed)
            }
            PromotionRule::OnOpenOnly => port.state == PortState::Open,
            PromotionRule::OnFastResponders(_) => port.state == PortState::Open,
            PromotionRule::Never => false,
        })
        .map(|port| port.port)
        .collect();
    selected.sort_unstable();
    selected.dedup();
    selected
}

/// Build at most one promotion event per host from the merged sweep results.
///
/// The policy is evaluated per port after the sweep verdicts have been merged.
/// The event carries the evidence of the firing verdict with the lowest RTT
/// (ties keep the lowest port because port results are sorted) and the ports
/// worth deep probing. At most one event is emitted per host and events are
/// sorted by target address so output is deterministic. `PromotionMode::Never`
/// produces no events at all.
///
/// The engine does not run any deep phase: the events are advisory and the CLI
/// owns service and OS detection for promoted hosts.
pub(crate) fn build_promotions(mode: PromotionMode, hosts: &[HostResult]) -> Vec<PromotionEvent> {
    let rule = PromotionRule::from(mode);
    let policy = PromotionPolicy::new(rule);
    let mut events = Vec::new();
    for host in hosts {
        let mut best: Option<&PortResult> = None;
        for port in &host.ports {
            if !policy.should_promote_port(port.state, port.evidence.rtt) {
                continue;
            }
            let better = match best {
                None => true,
                Some(current) => port.evidence.rtt < current.evidence.rtt,
            };
            if better {
                best = Some(port);
            }
        }
        let Some(best) = best else {
            continue;
        };
        events.push(PromotionEvent {
            target: host.addr,
            evidence: best.evidence.clone(),
            promoted_ports: promotion_ports(rule, &host.ports),
        });
    }
    events.sort_by_key(|event| event.target);
    events
}

/// Return `true` when the Linux layer-2 backend can be selected on this host.
pub fn l2_available() -> bool {
    is_privileged() && cfg!(target_os = "linux")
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

    #[test]
    fn shuffle_seed_changes_dispatch_order() {
        let mut first: Vec<u32> = (0..64).collect();
        let mut second: Vec<u32> = (0..64).collect();
        shuffle_jobs(&mut first, 42);
        shuffle_jobs(&mut second, 43);
        assert_ne!(first, second);
    }

    fn test_verdict(addr: &str, port: u16, state: PortState, rtt: Duration) -> ScanVerdict {
        let dst_ip: IpAddr = addr.parse().expect("address");
        let key = ProbeKey {
            dst_ip,
            dst_port: port,
            src_port: 0,
            proto: Protocol::Tcp,
            technique: ScanTechnique::Connect,
        };
        let evidence = ResponseEvidence::new(&ParsedPacket::default(), state.as_str(), rtt);
        ScanVerdict {
            key,
            state,
            evidence,
            provenance: Provenance::Active {
                backend: "test".to_string(),
                technique: "connect".to_string(),
                shard: 0,
            },
            phase: ScanPhase::Sweep,
        }
    }

    fn host_map(addr: &str) -> HashMap<IpAddr, HostResult> {
        let address: IpAddr = addr.parse().expect("address");
        let mut hosts = HashMap::new();
        merge_discovered(
            &mut hosts,
            &[DiscoveredHost {
                addr: address,
                mac: None,
            }],
        );
        hosts
    }

    fn hosts_for(entries: &[(&str, &[(u16, PortState)])]) -> Vec<HostResult> {
        let mut hosts: HashMap<IpAddr, HostResult> = HashMap::new();
        for (addr, ports) in entries {
            let address: IpAddr = addr.parse().expect("address");
            merge_discovered(
                &mut hosts,
                &[DiscoveredHost {
                    addr: address,
                    mac: None,
                }],
            );
            for (port, state) in *ports {
                merge_verdict(
                    &mut hosts,
                    test_verdict(addr, *port, *state, Duration::from_millis(1)),
                );
            }
        }
        let mut hosts: Vec<HostResult> = hosts.into_values().collect();
        hosts.sort_by_key(|host| host.addr);
        hosts
    }

    #[test]
    fn merge_keeps_first_non_filtered_verdict() {
        let addr = "192.0.2.10";
        let mut hosts = host_map(addr);
        merge_verdict(
            &mut hosts,
            test_verdict(addr, 80, PortState::Open, Duration::from_millis(2)),
        );
        merge_verdict(
            &mut hosts,
            test_verdict(addr, 80, PortState::Closed, Duration::from_millis(9)),
        );
        merge_verdict(
            &mut hosts,
            test_verdict(addr, 80, PortState::Filtered, Duration::ZERO),
        );

        let host = hosts
            .get(&addr.parse::<IpAddr>().expect("address"))
            .expect("host");
        assert_eq!(host.ports.len(), 1, "one result per (port, protocol) tuple");
        let port = &host.ports[0];
        assert_eq!(
            port.state,
            PortState::Open,
            "first non-filtered verdict wins"
        );
        assert_eq!(port.evidence.rtt, Duration::from_millis(2));
        assert_eq!(port.evidence.matched_on, "open");
        assert_eq!(port.rtt, Some(Duration::from_millis(2)));
        assert!(matches!(
            &port.provenance,
            Provenance::Active { backend, technique, shard: 0 }
                if backend == "test" && technique == "connect"
        ));
    }

    #[test]
    fn filtered_verdict_only_fills_an_empty_slot() {
        let addr = "192.0.2.11";
        let mut hosts = host_map(addr);
        merge_verdict(
            &mut hosts,
            test_verdict(addr, 81, PortState::Filtered, Duration::ZERO),
        );
        let host = hosts
            .get(&addr.parse::<IpAddr>().expect("address"))
            .expect("host");
        assert_eq!(host.ports[0].state, PortState::Filtered);
        assert_eq!(host.ports[0].evidence.matched_on, "filtered");

        // A later non-filtered verdict replaces the filtered placeholder.
        merge_verdict(
            &mut hosts,
            test_verdict(addr, 81, PortState::Open, Duration::from_millis(1)),
        );
        let host = hosts
            .get(&addr.parse::<IpAddr>().expect("address"))
            .expect("host");
        assert_eq!(host.ports[0].state, PortState::Open);
        assert_eq!(host.ports[0].evidence.matched_on, "open");
    }

    #[test]
    fn merge_verdicts_for_unknown_hosts_are_dropped() {
        let mut hosts = host_map("192.0.2.10");
        merge_verdict(
            &mut hosts,
            test_verdict("192.0.2.99", 80, PortState::Open, Duration::ZERO),
        );
        assert_eq!(hosts.len(), 1);
        assert!(hosts
            .values()
            .all(|host| host.addr != "192.0.2.99".parse::<IpAddr>().expect("address")));
    }

    #[test]
    fn on_any_response_promotes_closed_hosts_but_not_filtered_hosts() {
        let hosts = hosts_for(&[
            ("192.0.2.10", &[(80, PortState::Closed)]),
            ("192.0.2.11", &[(80, PortState::Filtered)]),
        ]);
        let events = build_promotions(PromotionMode::OnAnyResponse, &hosts);
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].target,
            "192.0.2.10".parse::<IpAddr>().expect("address")
        );
        assert!(
            events[0].promoted_ports.is_empty(),
            "closed ports carry no service information"
        );
        assert_eq!(events[0].evidence.matched_on, "closed");
    }

    #[test]
    fn on_open_only_promotes_only_open_ports() {
        let hosts = hosts_for(&[
            (
                "192.0.2.10",
                &[(80, PortState::Open), (443, PortState::Closed)],
            ),
            ("192.0.2.20", &[(80, PortState::Closed)]),
            ("192.0.2.30", &[(80, PortState::Filtered)]),
        ]);
        let events = build_promotions(PromotionMode::OnOpenOnly, &hosts);
        assert_eq!(events.len(), 1, "only the host with an open port promotes");
        assert_eq!(
            events[0].target,
            "192.0.2.10".parse::<IpAddr>().expect("address")
        );
        assert_eq!(events[0].promoted_ports, vec![80]);
    }

    #[test]
    fn sweep_verdict_carries_phase_provenance_and_evidence() {
        let verdict = test_verdict("192.0.2.10", 80, PortState::Open, Duration::from_millis(2));
        assert_eq!(verdict.phase, ScanPhase::Sweep);
        assert_eq!(verdict.key.dst_port, 80);
        assert_eq!(verdict.state, PortState::Open);
        assert_eq!(verdict.evidence.rtt, Duration::from_millis(2));
        assert!(matches!(verdict.provenance, Provenance::Active { .. }));
    }

    #[test]
    fn raw_udp_technique_builds_udp_probes() {
        assert_eq!(raw_technique(&[ScanTechnique::Udp]), ScanTechnique::Udp);
        let job = RawJob {
            key: ProbeKey {
                dst_ip: "192.0.2.1".parse().expect("ip"),
                dst_port: 53,
                src_port: 40_000,
                proto: Protocol::Udp,
                technique: ScanTechnique::Udp,
            },
            token: 0,
        };
        let packet = raw_outbound_packet(&job, ScanTechnique::Udp);
        assert_eq!(packet.proto, Protocol::Udp);
        assert_eq!(packet.src_port_override, Some(40_000));
        assert!(!packet.payload.is_empty(), "UDP probes carry a payload");
        assert_eq!(packet.tcp_flags, TcpFlags::default());
    }

    #[test]
    fn l2_backend_capability_is_gated() {
        let config = technique_config(TransportChoice::L2, vec![ScanTechnique::Syn]);
        match select_backend(&config) {
            Ok(backend) => {
                assert!(l2_available(), "L2 backend only when privileges allow it");
                assert_eq!(backend.name, "l2");
                assert!(backend.caps.raw && backend.caps.spoofing && backend.caps.l2);
            }
            Err(err) => {
                assert!(
                    !l2_available(),
                    "L2 backend unavailable despite l2_available(): {err}"
                );
                assert!(
                    err.to_string().contains("layer-2"),
                    "error should name the layer-2 requirement: {err}"
                );
            }
        }
    }

    #[test]
    fn never_mode_produces_no_promotions() {
        let hosts = hosts_for(&[
            (
                "192.0.2.10",
                &[(80, PortState::Open), (443, PortState::Closed)],
            ),
            ("192.0.2.20", &[(22, PortState::Closed)]),
        ]);
        let config = ScanConfig {
            promotion: PromotionMode::Never,
            ..ScanConfig::default()
        };
        assert!(build_promotions(config.promotion, &hosts).is_empty());
    }

    #[test]
    fn promotions_are_sorted_and_one_per_host() {
        let hosts = hosts_for(&[
            (
                "198.51.100.9",
                &[(443, PortState::Open), (8443, PortState::Open)],
            ),
            (
                "192.0.2.10",
                &[
                    (8080, PortState::Open),
                    (80, PortState::Open),
                    (22, PortState::Closed),
                ],
            ),
        ]);
        let events = build_promotions(PromotionMode::OnAnyResponse, &hosts);
        assert_eq!(events.len(), 2, "at most one event per host");
        let targets: Vec<IpAddr> = events.iter().map(|event| event.target).collect();
        assert_eq!(
            targets,
            vec![
                "192.0.2.10".parse::<IpAddr>().expect("address"),
                "198.51.100.9".parse::<IpAddr>().expect("address"),
            ],
            "events are sorted by target address"
        );
        assert_eq!(events[0].promoted_ports, vec![80, 8080]);
        assert_eq!(events[1].promoted_ports, vec![443, 8443]);
    }

    #[test]
    fn promotion_evidence_uses_the_fastest_firing_verdict() {
        let mut hosts = host_map("192.0.2.10");
        merge_verdict(
            &mut hosts,
            test_verdict(
                "192.0.2.10",
                443,
                PortState::Open,
                Duration::from_millis(40),
            ),
        );
        merge_verdict(
            &mut hosts,
            test_verdict("192.0.2.10", 80, PortState::Open, Duration::from_millis(3)),
        );
        let hosts: Vec<HostResult> = hosts.into_values().collect();
        let events = build_promotions(PromotionMode::OnOpenOnly, &hosts);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].evidence.rtt, Duration::from_millis(3));
        assert_eq!(events[0].promoted_ports, vec![80, 443]);
    }

    fn raw_backend() -> BackendInfo {
        BackendInfo {
            name: "raw",
            caps: raw_caps(),
        }
    }

    fn async_backend() -> BackendInfo {
        BackendInfo {
            name: "async",
            caps: async_caps(),
        }
    }

    fn technique_config(transport: TransportChoice, techniques: Vec<ScanTechnique>) -> ScanConfig {
        ScanConfig {
            targets: vec!["192.0.2.1".parse().expect("target")],
            ports: "80".parse().expect("ports"),
            techniques,
            transport,
            ..ScanConfig::default()
        }
    }

    #[test]
    fn raw_backend_accepts_sctp_and_ip_proto() {
        let backend = raw_backend();
        for technique in [ScanTechnique::Sctp, ScanTechnique::IpProto] {
            let config = technique_config(TransportChoice::Raw, vec![technique]);
            let techniques = effective_techniques(&config, &backend, None).expect("accepted");
            assert_eq!(techniques, vec![technique]);
        }
    }

    #[test]
    fn async_backend_rejects_sctp_and_ip_proto_with_capability_error() {
        let backend = async_backend();
        for technique in [ScanTechnique::Sctp, ScanTechnique::IpProto] {
            let config = technique_config(TransportChoice::Async, vec![technique]);
            let error = effective_techniques(&config, &backend, None).expect_err("rejected");
            match error {
                Error::TransportUnavailable(message) => {
                    assert!(
                        message.contains("raw packet construction"),
                        "error names the missing capability: {message}"
                    );
                    assert!(message.contains(technique.as_str()), "{message}");
                }
                other => panic!("unexpected error: {other:?}"),
            }
        }
    }

    #[test]
    fn idle_scanning_is_rejected_on_the_async_backend() {
        let config = technique_config(TransportChoice::Async, vec![ScanTechnique::Idle]);
        let zombie = Ipv4Addr::new(192, 0, 2, 66);
        let error = effective_techniques(&config, &async_backend(), Some(zombie))
            .expect_err("async backend cannot spoof");
        match error {
            Error::TransportUnavailable(message) => {
                assert!(message.contains("idle scanning"), "{message}");
                assert!(
                    message.contains("raw packet construction") && message.contains("spoofing"),
                    "the error names the missing capabilities: {message}"
                );
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn idle_scanning_requires_a_zombie_host() {
        let config = technique_config(TransportChoice::Raw, vec![ScanTechnique::Idle]);
        let error = effective_techniques(&config, &raw_backend(), None).expect_err("no zombie");
        match error {
            Error::Config(message) => {
                assert!(message.contains("idle scanning"), "{message}");
                assert!(message.contains("zombie"), "{message}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn idle_scanning_is_accepted_with_raw_sockets_and_a_zombie() {
        let config = technique_config(TransportChoice::Raw, vec![ScanTechnique::Idle]);
        let zombie = Ipv4Addr::new(192, 0, 2, 66);
        let techniques =
            effective_techniques(&config, &raw_backend(), Some(zombie)).expect("accepted");
        assert_eq!(techniques, vec![ScanTechnique::Idle]);
    }

    #[tokio::test]
    async fn raw_dispatch_requires_a_zombie_for_idle() {
        let config = technique_config(TransportChoice::Raw, vec![ScanTechnique::Idle]);
        let error = run_raw_with_zombie(&config, &[], None)
            .await
            .expect_err("idle without a zombie must not degrade");
        match error {
            Error::Config(message) => {
                assert!(message.contains("zombie"), "{message}");
                assert!(message.contains("--zombie"), "{message}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn standard_raw_sweep_rejects_idle_instead_of_falling_back_to_syn() {
        // The guard runs before the privilege check, so this is testable without
        // root: a raw sweep must never silently downgrade `-s idle` to SYN.
        let config = technique_config(TransportChoice::Raw, vec![ScanTechnique::Idle]);
        let error = run_raw(&config, &[])
            .await
            .expect_err("the standard raw sweep must reject idle");
        match error {
            Error::Config(message) => {
                assert!(message.contains("run_idle"), "{message}");
                assert!(message.contains("--zombie"), "{message}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn raw_technique_selection_prefers_configuration_order() {
        assert_eq!(raw_technique(&[]), ScanTechnique::Syn);
        assert_eq!(raw_technique(&[ScanTechnique::Sctp]), ScanTechnique::Sctp);
        assert_eq!(
            raw_technique(&[ScanTechnique::IpProto]),
            ScanTechnique::IpProto
        );
        assert_eq!(
            raw_technique(&[ScanTechnique::Ack, ScanTechnique::Syn]),
            ScanTechnique::Ack
        );
        assert_eq!(
            raw_technique(&[ScanTechnique::Connect, ScanTechnique::Fin]),
            ScanTechnique::Fin
        );
    }

    #[test]
    fn ip_protocol_targets_use_the_default_set_for_top_ports() {
        let spec: PortSpec = "top:100".parse().expect("ports");
        assert_eq!(
            ip_protocol_targets(&spec).expect("targets"),
            DEFAULT_IP_PROTOCOLS.to_vec()
        );
        // An empty specification also selects the default set.
        let empty = PortSpec::default();
        assert_eq!(
            ip_protocol_targets(&empty).expect("targets"),
            DEFAULT_IP_PROTOCOLS.to_vec()
        );
    }

    #[test]
    fn ip_protocol_targets_expand_an_explicit_numeric_list() {
        let spec: PortSpec = "1,47,132".parse().expect("ports");
        assert_eq!(
            ip_protocol_targets(&spec).expect("targets"),
            vec![1, 47, 132]
        );
        let range: PortSpec = "6-8".parse().expect("ports");
        assert_eq!(ip_protocol_targets(&range).expect("targets"), vec![6, 7, 8]);
        // Duplicates from overlapping entries are removed.
        let overlapping: PortSpec = "1,1,1-2".parse().expect("ports");
        assert_eq!(
            ip_protocol_targets(&overlapping).expect("targets"),
            vec![1, 2]
        );
    }

    #[test]
    fn ip_protocol_targets_reject_out_of_range_numbers() {
        let spec: PortSpec = "300".parse().expect("ports");
        let error = ip_protocol_targets(&spec).expect_err("out of range");
        match error {
            Error::Config(message) => assert!(message.contains("0-255"), "{message}"),
            other => panic!("unexpected error: {other:?}"),
        }
        // A range stops at the first out-of-range value instead of expanding.
        let range: PortSpec = "1-300".parse().expect("ports");
        assert!(matches!(ip_protocol_targets(&range), Err(Error::Config(_))));
    }

    fn test_job(proto: Protocol, dst_port: u16, src_port: u16, technique: ScanTechnique) -> RawJob {
        RawJob {
            key: ProbeKey {
                dst_ip: "192.0.2.20".parse().expect("ip"),
                dst_port,
                src_port,
                proto,
                technique,
            },
            token: 0x1122_3344,
        }
    }

    #[test]
    fn raw_sctp_job_builds_an_init_payload_with_the_scanned_ports() {
        let job = test_job(Protocol::Sctp, 8080, 40_000, ScanTechnique::Sctp);
        let packet = raw_outbound_packet(&job, ScanTechnique::Sctp);
        let header = crate::packet::parse_sctp(&packet.payload).expect("sctp header");
        assert_eq!(header.src_port, 40_000);
        assert_eq!(header.dst_port, 8080);
        assert_eq!(
            header.chunk_type,
            Some(crate::packet::SCTP_CHUNK_INIT),
            "an SCTP scan sends an INIT chunk"
        );
        assert_eq!(
            packet.src_port_override, None,
            "SCTP ports live in the payload"
        );
        assert_eq!(packet.tcp_seq, None);
    }

    #[test]
    fn raw_ip_protocol_job_is_an_empty_packet() {
        let job = test_job(Protocol::IpProto(47), 47, 0, ScanTechnique::IpProto);
        let packet = raw_outbound_packet(&job, ScanTechnique::IpProto);
        assert!(packet.payload.is_empty());
        assert_eq!(packet.proto, Protocol::IpProto(47));
        assert_eq!(
            packet.dst.port(),
            47,
            "the pseudo-port is the protocol number"
        );
        assert_eq!(packet.src_port_override, None);
        assert_eq!(packet.tcp_flags, TcpFlags::default());
    }

    /// Return the name of a loopback interface usable by an end-to-end test.
    fn loopback_interface() -> Option<String> {
        let interfaces = interfaces().ok()?;
        interfaces
            .iter()
            .find(|interface| interface.ipv4.iter().any(|net| net.addr().is_loopback()))
            .map(|interface| interface.name.clone())
    }

    /// Root-only end-to-end smoke test for the raw SCTP sweep.
    ///
    /// Sends an INIT chunk to a closed loopback port and asserts that the sweep
    /// completes and merges exactly one SCTP verdict through the channel. The
    /// resulting state is environment-dependent (closed or filtered), so only
    /// the result shape is asserted. Marked `#[ignore]` because it needs root
    /// and raw sockets; run it with `cargo test -p nosk-core -- --ignored`.
    #[tokio::test]
    #[ignore = "requires root and raw-socket privileges"]
    async fn raw_sctp_sweep_emits_a_verdict() {
        let Some(interface) = loopback_interface() else {
            return;
        };
        let mut config = ScanConfig {
            targets: vec!["127.0.0.1".parse().expect("target")],
            ports: "9999".parse().expect("ports"),
            techniques: vec![ScanTechnique::Sctp],
            transport: TransportChoice::Raw,
            interface: Some(interface),
            timing: TimingProfile::for_template(TimingTemplate::T5),
            ..ScanConfig::default()
        };
        config.discovery.mode = DiscoveryMode::None;
        let outcome = run_raw(&config, &[]).await.expect("raw SCTP sweep");
        assert_eq!(outcome.backend, "raw");
        assert_eq!(outcome.hosts.len(), 1);
        let ports = &outcome.hosts[0].ports;
        assert_eq!(ports.len(), 1, "one verdict per scanned port");
        assert_eq!(ports[0].port, 9999);
        assert_eq!(ports[0].proto, Protocol::Sctp);
        assert!(matches!(
            &ports[0].provenance,
            Provenance::Active { backend, technique, shard: 0 }
                if backend == "raw" && technique == "sctp"
        ));
    }

    /// Root-only end-to-end smoke test for the raw IP-protocol sweep.
    ///
    /// `-p 47` selects GRE as the only protocol number; the sweep must merge a
    /// single `IpProto(47)` verdict using protocol 47 as the port field. Marked
    /// `#[ignore]` because it needs root and raw sockets.
    #[tokio::test]
    #[ignore = "requires root and raw-socket privileges"]
    async fn raw_ip_protocol_sweep_emits_a_verdict() {
        let Some(interface) = loopback_interface() else {
            return;
        };
        let mut config = ScanConfig {
            targets: vec!["127.0.0.1".parse().expect("target")],
            ports: "47".parse().expect("ports"),
            techniques: vec![ScanTechnique::IpProto],
            transport: TransportChoice::Raw,
            interface: Some(interface),
            timing: TimingProfile::for_template(TimingTemplate::T5),
            ..ScanConfig::default()
        };
        config.discovery.mode = DiscoveryMode::None;
        let outcome = run_raw(&config, &[]).await.expect("raw IP-protocol sweep");
        assert_eq!(outcome.backend, "raw");
        assert_eq!(outcome.hosts.len(), 1);
        let ports = &outcome.hosts[0].ports;
        assert_eq!(ports.len(), 1, "one verdict per protocol number");
        assert_eq!(ports[0].port, 47, "the port field is the protocol number");
        assert_eq!(ports[0].proto, Protocol::IpProto(47));
        assert!(matches!(
            &ports[0].provenance,
            Provenance::Active { backend, technique, shard: 0 }
                if backend == "raw" && technique == "ip-proto"
        ));
    }
}
