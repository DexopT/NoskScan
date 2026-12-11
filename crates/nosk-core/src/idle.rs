//! Idle (zombie) scanning: IP-ID side-channel port classification.
//!
//! Idle scanning never sends a packet from the scanner's own address to the
//! target. Instead it borrows the IP identification counter of a third host (the
//! *zombie*) that increments it by exactly one for every packet it emits:
//!
//! 1. probe the zombie with a SYN to an unused port and record its IP-ID
//!    (`probe1`);
//! 2. send a SYN to the target with `spoof_src = zombie`;
//! 3. probe the zombie again and record its IP-ID (`probe2`).
//!
//! The target's answer decides how often the zombie incremented its counter. A
//! closed port makes the target answer the spoofed SYN with RST; the zombie
//! ignores that RST, so only the probe itself advanced its counter (delta 1).
//! An open port makes the target answer with SYN/ACK; the zombie resets that
//! half-open connection by emitting one RST of its own, so its counter advanced
//! twice (delta 2). Any other delta means the zombie emitted unrelated traffic
//! while the measurement was in flight and the result is reported as filtered.
//!
//! Measurements are serialised. Adjacent measurements share the same zombie, so
//! interleaving two measurements would corrupt both IP-ID deltas. For the same
//! reason idle scanning is slower than a stateless sweep and its throughput is
//! bounded by the zombie, not by the target set.
//!
//! The public entry points are [`run_idle`] for the scan and
//! [`discover_zombies`] for finding a usable zombie in a candidate set. The
//! zombie itself is always supplied by the caller (the CLI owns the `--zombie`
//! flag) so `nosk-core` keeps no zombie state in [`ScanConfig`].

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use nosk_common::{Error, Interface, PortState, Protocol, Result, ScanConfig, ScanTechnique};
use nosk_transport::{
    interfaces, select_interface, OutboundPacket, RawTransport, TcpFlags, Transport,
};
use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::correlation::{ProbeKey, ResponseEvidence};
use crate::engine::{
    build_promotions, drain_verdicts, idle_available, merge_discovered, merge_verdict,
    probe_timeout, raw_available, raw_backend_info, shuffle_jobs, ScanOutcome,
};
use crate::packet::{parse, ParsedPacket};
use crate::planner::{expand_ports, TargetSet};
use crate::result::{
    DiscoveredHost, HostResult, Provenance, ScanMeta, ScanPhase, ScanSummary, ScanVerdict,
};
use crate::scheduler::{DelaySampler, TokenBucket};

/// Destination ports used by zombie discovery and by the pre-scan check.
///
/// Three distinct, high, usually unused ports are probed so that each
/// observation is an independent IP-ID sample and a delayed reply cannot be
/// mistaken for the next sample.
const ZOMBIE_DISCOVERY_PORTS: [u16; 3] = [41_000, 41_002, 41_004];

/// First destination port of the pool used to probe the zombie during a scan.
const ZOMBIE_PROBE_PORT_BASE: u16 = 41_010;
/// Number of ports in the zombie probe pool; ports are consumed two at a time.
const ZOMBIE_PROBE_PORT_SPAN: u16 = 4_000;
/// Source port used for the scanner's own probes to the zombie.
///
/// Replies are matched on the complete `(zombie, probed port, source port)`
/// tuple, so one fixed source port is enough and keeps the probes minimal.
const ZOMBIE_PROBE_SRC_PORT: u16 = 45_000;

/// First source port of the pool used for spoofed SYNs.
const SPOOF_PORT_BASE: u16 = 32_768;
/// Number of source ports in the spoof pool (`32768..=60999`).
const SPOOF_PORT_SPAN: u16 = 28_231;

/// Conservative packet rate used by [`discover_zombies`].
///
/// Discovery has no [`ScanConfig`] to take a rate from, so it uses a modest
/// fixed rate: zombie candidates are few and a burst would look like a SYN
/// flood to the candidate.
const DISCOVERY_RATE: u64 = 100;

/// One successful IP-ID observation from a zombie probe.
#[derive(Clone, Debug)]
struct IdSample {
    /// Parsed reply from the zombie, kept as evidence.
    packet: ParsedPacket,
    /// IPv4 identification value carried by that reply.
    ip_id: u16,
}

/// The raw observations of one idle measurement.
#[derive(Clone, Debug, Default)]
struct IdleMeasurement {
    /// The zombie reply before the spoofed SYN was sent.
    probe1: Option<IdSample>,
    /// The zombie reply after the spoofed SYN was sent.
    probe2: Option<IdSample>,
    /// Transport failure seen while measuring, if any.
    send_error: Option<String>,
    /// Wall-clock duration of the measurement.
    elapsed: Duration,
}

/// How predictable a candidate zombie's IP-ID sequence is.
#[derive(Clone, Debug, Eq, PartialEq)]
struct ZombieStability {
    /// Number of successful IP-ID observations.
    probes: usize,
    /// Per-probe increments, computed modulo 2^16.
    deltas: Vec<u16>,
}

impl ZombieStability {
    /// Return `true` when the candidate emitted exactly three responses whose
    /// IP-ID incremented by exactly one between probes.
    fn usable(&self) -> bool {
        self.probes >= ZOMBIE_DISCOVERY_PORTS.len()
            && self.deltas.len() + 1 == self.probes
            && self.deltas.iter().all(|delta| *delta == 1)
    }
}

/// Classify a candidate's IP-ID samples.
///
/// Deltas are computed modulo 2^16 because IPv4 identification values wrap.
/// Increments are reported in observation order, so a non-monotonic sequence
/// such as `[100, 99, 100]` yields large wrapping deltas and is not usable.
fn zombie_stability(samples: &[u16]) -> ZombieStability {
    ZombieStability {
        probes: samples.len(),
        deltas: samples
            .windows(2)
            .map(|pair| pair[1].wrapping_sub(pair[0]))
            .collect(),
    }
}

/// Classify the difference between the two zombie probes.
///
/// The comparison is modulo 2^16 because the IPv4 ID field wraps, so
/// `65535 -> 1` is a valid `+2` (open) observation. Every value other than 1
/// and 2, including a decrease that wraps to a large number, is noise.
fn classify_ip_id_delta(delta: u16) -> (PortState, &'static str) {
    match delta {
        1 => (PortState::Closed, "idle.ipid_delta_closed"),
        2 => (PortState::Open, "idle.ipid_delta_open"),
        _ => (PortState::Filtered, "idle.ipid_delta_noisy"),
    }
}

/// Classify one complete idle measurement.
///
/// A missing probe means the zombie stopped answering mid-scan (or the spoofed
/// SYN could not be sent), which is reported as filtered with the dedicated
/// noisy-zombie reason instead of inventing a port state.
fn classify_measurement(measurement: &IdleMeasurement) -> (PortState, &'static str) {
    match (&measurement.probe1, &measurement.probe2) {
        (Some(probe1), Some(probe2)) => {
            classify_ip_id_delta(probe2.ip_id.wrapping_sub(probe1.ip_id))
        }
        _ => (PortState::Filtered, "idle.zombie_noisy"),
    }
}

/// Build the evidence for an idle verdict from the latest zombie reply.
///
/// The captured reply is preferred so operators can replay the exact packet
/// whose IP-ID decided the result; when the zombie never answered the evidence
/// is a synthetic timeout carrying the same rule name.
fn measurement_evidence(measurement: &IdleMeasurement, rule: &str) -> ResponseEvidence {
    match measurement.probe2.as_ref().or(measurement.probe1.as_ref()) {
        Some(sample) => ResponseEvidence::new(&sample.packet, rule, measurement.elapsed),
        None => ResponseEvidence::timeout(rule, measurement.elapsed),
    }
}

/// Build the pipeline verdict for one `(target, port)` idle measurement.
///
/// The verdict uses the same [`ScanVerdict`] channel and merger as every other
/// technique; this function never constructs a `PortResult`.
fn build_idle_verdict(
    target: IpAddr,
    port: u16,
    src_port: u16,
    measurement: &IdleMeasurement,
) -> ScanVerdict {
    let (state, rule) = classify_measurement(measurement);
    ScanVerdict {
        key: ProbeKey {
            dst_ip: target,
            dst_port: port,
            src_port,
            proto: Protocol::Tcp,
            technique: ScanTechnique::Idle,
        },
        state,
        evidence: measurement_evidence(measurement, rule),
        provenance: Provenance::Active {
            backend: "raw".to_string(),
            technique: ScanTechnique::Idle.as_str().to_string(),
            shard: 0,
        },
        phase: ScanPhase::Sweep,
    }
}

/// Build the spoofed SYN that carries the zombie's source address to the target.
///
/// The packet is a plain TCP SYN from `zombie` to `target:port`; the source port
/// is drawn from a per-scan unique pool so a delayed target answer cannot be
/// confused with the answer to another probe.
fn build_spoofed_syn(
    target: IpAddr,
    port: u16,
    zombie: Ipv4Addr,
    src_port: u16,
    seq: u32,
) -> OutboundPacket {
    let mut packet = OutboundPacket::new(
        SocketAddr::new(target, port),
        Protocol::Tcp,
        ScanTechnique::Idle,
    );
    packet.spoof_src = Some(IpAddr::V4(zombie));
    packet.src_port_override = Some(src_port);
    packet.tcp_flags = TcpFlags::syn();
    packet.tcp_seq = Some(seq);
    packet.tcp_ack = Some(0);
    packet
}

/// Allocate distinct source ports for spoofed SYNs.
#[derive(Clone, Debug)]
struct SpoofPortAllocator {
    next: u16,
    used: HashSet<u16>,
}

impl SpoofPortAllocator {
    /// Start the pool at a seed-dependent offset so scans are not trivially
    /// fingerprintable by their first spoofed source port.
    fn new(seed: u64) -> Self {
        let offset = (seed % u64::from(SPOOF_PORT_SPAN)) as u16;
        Self {
            next: SPOOF_PORT_BASE + offset,
            used: HashSet::new(),
        }
    }

    /// Return a source port that has not been handed out by this allocator.
    ///
    /// The pool holds 28 231 ports; scans that need more spoofed SYNs than that
    /// would have to reuse ports, so the allocator falls back to its cursor once
    /// the pool is exhausted instead of looping forever.
    fn next(&mut self) -> u16 {
        for _ in 0..SPOOF_PORT_SPAN {
            let port = self.next;
            self.next = if self.next >= SPOOF_PORT_BASE + SPOOF_PORT_SPAN - 1 {
                SPOOF_PORT_BASE
            } else {
                self.next + 1
            };
            if self.used.insert(port) {
                return port;
            }
        }
        self.next
    }
}

/// Allocate distinct unused destination ports used to probe the zombie.
#[derive(Clone, Debug)]
struct ZombiePortAllocator {
    next: u16,
}

impl ZombiePortAllocator {
    /// Start the pool at a seed-dependent offset.
    fn new(seed: u64) -> Self {
        let offset = (seed % u64::from(ZOMBIE_PROBE_PORT_SPAN)) as u16;
        Self {
            next: ZOMBIE_PROBE_PORT_BASE + offset,
        }
    }

    /// Return the next even-spaced port from the pool.
    fn next(&mut self) -> u16 {
        let port = self.next;
        self.next = if self.next >= ZOMBIE_PROBE_PORT_BASE + ZOMBIE_PROBE_PORT_SPAN - 2 {
            ZOMBIE_PROBE_PORT_BASE
        } else {
            self.next + 2
        };
        port
    }
}

/// Everything one idle measurement needs, bundled so the blocking probe job has
/// a single argument and can be moved into [`tokio::task::spawn_blocking`].
#[derive(Clone, Debug)]
struct IdleMeasureRequest {
    /// Zombie host whose IP-ID is observed.
    zombie: Ipv4Addr,
    /// Scanned target address.
    target: IpAddr,
    /// Scanned target port.
    port: u16,
    /// Source port written into the spoofed SYN.
    spoof_src_port: u16,
    /// Destination port of the first zombie probe.
    probe1_port: u16,
    /// Destination ports of the second and any retried zombie probes.
    probe2_ports: Vec<u16>,
    /// Source port the scanner uses when probing the zombie.
    zombie_src_port: u16,
    /// Per-probe response timeout.
    timeout: Duration,
    /// Delay between the spoofed SYN and the second zombie probe.
    settle: Duration,
    /// Optional TTL override applied to the spoofed SYN.
    ttl: Option<u8>,
    /// Optional type-of-service override applied to the spoofed SYN.
    tos: Option<u8>,
    /// Optional fragmentation MTU applied to the spoofed SYN.
    fragment_mtu: Option<u16>,
}

/// Return `true` when `packet` is the zombie answering one of our probes.
///
/// A closed port answers with RST/ACK and an open port with SYN/ACK; both prove
/// the zombie emitted the packet and therefore advanced its IP-ID.
fn is_zombie_reply(packet: &ParsedPacket, zombie: Ipv4Addr, dst_port: u16, src_port: u16) -> bool {
    packet.src == Some(IpAddr::V4(zombie))
        && packet.protocol == Some(Protocol::Tcp)
        && packet.src_port == Some(dst_port)
        && packet.dst_port == Some(src_port)
        && (packet.is_rst() || packet.is_syn_ack())
        && packet.ip_id.is_some()
}

/// Send one probe to the zombie and return its IP-ID, synchronously.
///
/// This is the focused raw request/response helper used by idle scanning.
/// [`crate::correlation::stateless::StatelessStore`] correlates ports, not
/// IP-ID samples, and the idle measurement needs the raw reply itself as
/// evidence, so a small dedicated exchange is clearer than overloading the
/// stateless store.
fn probe_zombie_blocking(
    transport: &RawTransport,
    zombie: Ipv4Addr,
    dst_port: u16,
    src_port: u16,
    timeout: Duration,
) -> Result<Option<IdSample>> {
    let mut packet = OutboundPacket::new(
        SocketAddr::new(IpAddr::V4(zombie), dst_port),
        Protocol::Tcp,
        ScanTechnique::Idle,
    );
    packet.src_port_override = Some(src_port);
    packet.tcp_flags = TcpFlags::syn();
    packet.tcp_seq = Some(rand::random::<u32>().max(1));
    packet.tcp_ack = Some(0);
    transport.send_batch(&[packet])?;

    let deadline = Instant::now() + timeout;
    let mut buffer = vec![0u8; 65_536];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(None);
        }
        let slice = remaining.min(Duration::from_millis(50));
        let packets = transport.recv_batch(&mut buffer, slice)?;
        for raw in packets {
            let Some(parsed) = parse(raw) else {
                continue;
            };
            if !is_zombie_reply(&parsed, zombie, dst_port, src_port) {
                continue;
            }
            let Some(ip_id) = parsed.ip_id else {
                continue;
            };
            return Ok(Some(IdSample {
                packet: parsed,
                ip_id,
            }));
        }
    }
}

/// Probe the zombie asynchronously, off the runtime worker thread.
async fn probe_zombie(
    transport: Arc<RawTransport>,
    zombie: Ipv4Addr,
    dst_port: u16,
    src_port: u16,
    timeout: Duration,
) -> Result<Option<IdSample>> {
    tokio::task::spawn_blocking(move || {
        probe_zombie_blocking(&transport, zombie, dst_port, src_port, timeout)
    })
    .await
    .map_err(|err| Error::Other(format!("zombie probe task failed: {err}")))?
}

/// Run one complete idle measurement synchronously.
///
/// Transport failures are recorded in [`IdleMeasurement::send_error`] rather than
/// returned as errors: a zombie that disappears mid-scan must cost one filtered
/// result, not the whole scan.
fn measure_idle_port_blocking(
    transport: &RawTransport,
    request: &IdleMeasureRequest,
) -> IdleMeasurement {
    let mut measurement = IdleMeasurement::default();
    let started = Instant::now();

    let probe1 = match probe_zombie_blocking(
        transport,
        request.zombie,
        request.probe1_port,
        request.zombie_src_port,
        request.timeout,
    ) {
        Ok(probe) => probe,
        Err(err) => {
            measurement.send_error = Some(err.to_string());
            measurement.elapsed = started.elapsed();
            return measurement;
        }
    };
    let Some(probe1) = probe1 else {
        measurement.elapsed = started.elapsed();
        return measurement;
    };
    measurement.probe1 = Some(probe1);

    let mut packet = build_spoofed_syn(
        request.target,
        request.port,
        request.zombie,
        request.spoof_src_port,
        rand::random::<u32>().max(1),
    );
    packet.ttl_override = request.ttl;
    packet.tos_override = request.tos;
    packet.fragment_mtu = request.fragment_mtu;
    packet.ip_id = Some(rand::random::<u16>());
    if let Err(err) = transport.send_batch(&[packet]) {
        measurement.send_error = Some(err.to_string());
        measurement.elapsed = started.elapsed();
        return measurement;
    }

    // Give the target's answer time to reach the zombie and the zombie's own
    // reset time to leave it before observing the counter again.
    std::thread::sleep(request.settle);

    for probe2_port in &request.probe2_ports {
        match probe_zombie_blocking(
            transport,
            request.zombie,
            *probe2_port,
            request.zombie_src_port,
            request.timeout,
        ) {
            Ok(Some(sample)) => {
                measurement.probe2 = Some(sample);
                break;
            }
            Ok(None) => continue,
            Err(err) => {
                measurement.send_error = Some(err.to_string());
                break;
            }
        }
    }

    measurement.elapsed = started.elapsed();
    measurement
}

/// Run one complete idle measurement off the runtime worker thread.
async fn measure_idle_port(
    transport: Arc<RawTransport>,
    request: IdleMeasureRequest,
) -> Result<IdleMeasurement> {
    tokio::task::spawn_blocking(move || measure_idle_port_blocking(&transport, &request))
        .await
        .map_err(|err| Error::Other(format!("idle measurement task failed: {err}")))
}

/// Derive the settle delay from the per-probe timeout.
///
/// Idle scanning cannot observe the target's RTT directly, so half of the probe
/// timeout is spent waiting between the spoofed SYN and the second zombie
/// probe; the result is clamped to a practical range.
fn idle_settle(timeout: Duration) -> Duration {
    (timeout / 2)
        .max(Duration::from_millis(25))
        .min(Duration::from_millis(500))
}

/// Reject addresses that can never act as a zombie.
fn validate_zombie(zombie: Ipv4Addr) -> Result<()> {
    if zombie.is_unspecified() || zombie.is_broadcast() || zombie.is_multicast() {
        return Err(Error::Config(format!(
            "{zombie} cannot be used as an idle-scan zombie: pass a unicast IPv4 host"
        )));
    }
    Ok(())
}

/// Verify that the zombie is predictable before any target is probed.
///
/// This runs the same three-probe check as [`discover_zombies`]. It fails with
/// [`Error::TransportUnavailable`] when the zombie does not answer at all and
/// with [`Error::Config`] when its IP-ID sequence is not `+1` per probe, so
/// operators never receive a full set of false `closed` results.
async fn verify_zombie(
    transport: &Arc<RawTransport>,
    zombie: Ipv4Addr,
    timeout: Duration,
) -> Result<()> {
    let mut samples = Vec::with_capacity(ZOMBIE_DISCOVERY_PORTS.len());
    for port in ZOMBIE_DISCOVERY_PORTS {
        let Some(sample) = probe_zombie(
            Arc::clone(transport),
            zombie,
            port,
            ZOMBIE_PROBE_SRC_PORT,
            timeout,
        )
        .await?
        else {
            return Err(Error::TransportUnavailable(format!(
                "zombie {zombie} did not answer the IP-ID probe to port {port}; idle scanning \
                 requires a responsive host with a predictable IP-ID"
            )));
        };
        samples.push(sample.ip_id);
    }
    let stability = zombie_stability(&samples);
    if !stability.usable() {
        return Err(Error::Config(format!(
            "zombie {zombie} has an unpredictable IP-ID: samples {samples:?} increment by \
             {:?}, not by one per probe; idle scanning would report false results. Use \
             discover_zombies() to find a usable zombie",
            stability.deltas
        )));
    }
    debug!(%zombie, samples = ?samples, "zombie IP-ID is predictable");
    Ok(())
}

/// Rank zombie candidates by stability.
///
/// Usable candidates come first, ordered by address; the remaining candidates
/// follow, ordered by the number of successful probes (descending) and then by
/// address, so the result is deterministic.
fn rank_zombie_candidates(samples: &[(Ipv4Addr, ZombieStability)]) -> Vec<Ipv4Addr> {
    let mut ranked = samples.to_vec();
    ranked.sort_by_key(|(address, stability)| {
        (
            !stability.usable(),
            std::cmp::Reverse(stability.probes),
            *address,
        )
    });
    ranked.into_iter().map(|(address, _)| address).collect()
}

/// Discover usable idle-scan zombies among `candidates`.
///
/// For every candidate the function sends three SYNs to the distinct high ports
/// [`ZOMBIE_DISCOVERY_PORTS`] and records the IP-ID of each RST/ACK (or SYN/ACK)
/// answer. A candidate is usable when the three IP-ID values increment by
/// exactly one each, which proves the host increments a shared IP-ID counter per
/// emitted packet and that no other traffic disturbed the samples.
///
/// Candidates are probed one at a time because a shared raw socket cannot
/// demultiplex concurrent request/response exchanges safely; a fixed conservative
/// rate limits the probes. The returned addresses are sorted by stability:
/// usable candidates first (by address), then the rest by how many samples they
/// answered before going silent.
///
/// # Errors
///
/// Returns [`Error::Privilege`] when raw sockets are unavailable, and transport
/// errors from the raw backend when the interface or sockets cannot be opened or
/// a probe cannot be sent. A candidate that simply does not answer is skipped.
pub async fn discover_zombies(
    interface: &Interface,
    candidates: &[Ipv4Addr],
    timeout: Duration,
) -> Result<Vec<Ipv4Addr>> {
    if timeout.is_zero() {
        return Err(Error::Config(
            "zombie discovery timeout must be greater than zero".into(),
        ));
    }
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let transport = Arc::new(RawTransport::open(interface)?);
    let bucket = TokenBucket::new(DISCOVERY_RATE);
    let mut samples: Vec<(Ipv4Addr, ZombieStability)> = Vec::with_capacity(candidates.len());
    let mut skipped = 0usize;
    for candidate in candidates {
        if candidate.is_unspecified() || candidate.is_broadcast() || candidate.is_multicast() {
            warn!(candidate = %candidate, "skipping a non-unicast zombie candidate");
            skipped += 1;
            continue;
        }
        let mut ip_ids = Vec::with_capacity(ZOMBIE_DISCOVERY_PORTS.len());
        for port in ZOMBIE_DISCOVERY_PORTS {
            bucket.acquire(1).await;
            match probe_zombie(
                Arc::clone(&transport),
                *candidate,
                port,
                ZOMBIE_PROBE_SRC_PORT,
                timeout,
            )
            .await?
            {
                Some(sample) => ip_ids.push(sample.ip_id),
                None => break,
            }
        }
        samples.push((*candidate, zombie_stability(&ip_ids)));
    }
    let usable = samples
        .iter()
        .filter(|(_, stability)| stability.usable())
        .count();
    debug!(
        candidates = candidates.len(),
        skipped,
        usable,
        interface = %interface.name,
        "zombie discovery complete"
    );
    Ok(rank_zombie_candidates(&samples))
}

/// Execute an idle scan against the configured targets.
///
/// `zombie` is the host whose IP-ID side channel classifies every queried port;
/// `top_ports` resolves `top:N` entries against a service pack exactly like
/// [`crate::run_with_top_ports`]. The function is the `-s idle --zombie
/// <IPv4>` entry point: report sinks receive ordinary TCP port results with
/// provenance `Active { backend: "raw", technique: "idle" }`. An empty
/// `config.techniques` list means "idle", so the call is also valid when the CLI
/// supplies only `--zombie`; any other explicit technique is rejected.
///
/// Targets are treated as up, like `nmap -Pn`: idle scanning has no reliable way
/// to discover a target first, and a down host is indistinguishable from a
/// filtered one through the zombie's counter. Likewise a target-side firewall
/// that silently drops the spoofed SYN reads as `closed`, because the zombie
/// only observes whether the target answered at all. Measurements are
/// serialised because they share one zombie IP-ID counter.
///
/// # Errors
///
/// * [`Error::Privilege`] when raw sockets are unavailable.
/// * [`Error::Config`] for an invalid zombie address, a non-idle technique in
///   `config.techniques`, an empty port specification, or a zombie whose IP-ID
///   sequence is not predictable.
/// * [`Error::TransportUnavailable`] for IPv6 targets, non-TCP ports, or a
///   zombie that does not answer its IP-ID probes.
///
/// A zombie that becomes noisy or unreachable mid-scan turns the affected
/// `(target, port)` into a filtered result with reason `idle.zombie_noisy`
/// instead of aborting the scan.
pub async fn run_idle(
    config: &ScanConfig,
    zombie: Ipv4Addr,
    top_ports: &[u16],
) -> Result<ScanOutcome> {
    config.validate()?;
    if !raw_available() {
        return Err(Error::Privilege(
            "idle scanning",
            "idle scanning needs raw sockets with source spoofing, which require root on this \
             platform"
                .into(),
        ));
    }
    validate_zombie(zombie)?;
    let backend = raw_backend_info();
    idle_available(&backend, Some(zombie))?;
    if let Some(technique) = config
        .techniques
        .iter()
        .find(|technique| **technique != ScanTechnique::Idle)
    {
        return Err(Error::Config(format!(
            "run_idle only runs the idle technique but '{}' was requested; remove other -s/--technique entries",
            technique.as_str()
        )));
    }

    let started = SystemTime::now();
    let clock = Instant::now();
    let all_interfaces = interfaces()?;
    let interface = select_interface(&all_interfaces, config.interface.as_deref())?;
    let targets = TargetSet::from_specs(config.targets.clone())
        .expand()
        .await?;
    if targets.iter().any(IpAddr::is_ipv6) {
        return Err(Error::TransportUnavailable(
            "the raw backend is IPv4-only; idle scanning cannot target IPv6 addresses".into(),
        ));
    }
    let ports = expand_ports(&config.ports, top_ports);
    if ports.is_empty() {
        return Err(Error::Config(
            "port specification expanded to zero ports; top:N requires a service pack".into(),
        ));
    }
    if let Some((proto, _)) = ports.iter().find(|(proto, _)| *proto != Protocol::Tcp) {
        return Err(Error::TransportUnavailable(format!(
            "idle scanning classifies TCP ports only, but the port specification contains {proto} \
             ports"
        )));
    }

    let transport = Arc::new(RawTransport::open(&interface)?);
    let timeout = probe_timeout(&config.timing).min(Duration::from_secs(5));
    let settle = idle_settle(timeout);

    // The zombie must be proven usable before the sweep: every unusable zombie
    // would otherwise turn every target port into a false `closed`.
    verify_zombie(&transport, zombie, timeout).await?;

    let seed = config.seed.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|duration| duration.as_nanos() as u64)
            .unwrap_or(1)
    });
    let mut jobs: Vec<(IpAddr, u16)> = Vec::new();
    for target in &targets {
        for (_proto, port) in &ports {
            jobs.push((*target, *port));
        }
    }
    if config.stealth.randomize_order {
        shuffle_jobs(&mut jobs, seed);
    }
    let total_jobs = jobs.len();

    let discovered: Vec<DiscoveredHost> = targets
        .iter()
        .map(|addr| DiscoveredHost {
            addr: *addr,
            mac: None,
        })
        .collect();
    let mut hosts: std::collections::HashMap<IpAddr, HostResult> = std::collections::HashMap::new();
    merge_discovered(&mut hosts, &discovered);

    let rate = if config.timing.max_rate > 0 {
        config.timing.max_rate
    } else {
        config.timing.min_rate
    };
    let bucket = TokenBucket::new(rate);
    let sampler = DelaySampler::new(seed);
    let mut spoof_ports = SpoofPortAllocator::new(seed);
    let mut zombie_ports = ZombiePortAllocator::new(seed);
    let retries = usize::from(config.timing.retries);

    let (verdict_tx, mut verdict_rx) = mpsc::unbounded_channel::<ScanVerdict>();
    let mut completed = 0usize;
    for (target, port) in jobs {
        let delay = sampler.sample_with_jitter(&config.timing.scan_delay, config.stealth.jitter);
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        // One token per emitted packet: the two zombie probes and the spoofed
        // SYN all count against the configured rate.
        bucket.acquire(3).await;
        let probe2_ports = (0..=retries).map(|_| zombie_ports.next()).collect();
        let request = IdleMeasureRequest {
            zombie,
            target,
            port,
            spoof_src_port: spoof_ports.next(),
            probe1_port: zombie_ports.next(),
            probe2_ports,
            zombie_src_port: ZOMBIE_PROBE_SRC_PORT,
            timeout,
            settle,
            ttl: config.stealth.ttl,
            tos: config.stealth.tos,
            fragment_mtu: config.stealth.fragment,
        };
        let spoof_src_port = request.spoof_src_port;
        let measurement = measure_idle_port(Arc::clone(&transport), request).await?;
        if let Some(error) = &measurement.send_error {
            debug!(target = %target, port, error = %error, "idle probe transport failure");
        }
        let verdict = build_idle_verdict(target, port, spoof_src_port, &measurement);
        debug!(
            target = %target,
            port,
            state = verdict.state.as_str(),
            matched_on = %verdict.evidence.matched_on,
            probe1 = measurement.probe1.as_ref().map(|sample| sample.ip_id),
            probe2 = measurement.probe2.as_ref().map(|sample| sample.ip_id),
            "idle measurement complete"
        );
        if verdict_tx.send(verdict).is_err() {
            warn!(target = %target, port, "verdict channel closed; dropping verdict");
        }
        drain_verdicts(&mut hosts, &mut verdict_rx);
        completed += 1;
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
    let elapsed = clock.elapsed();
    let summary = ScanSummary {
        hosts_up: hosts.len(),
        hosts_down: targets.len().saturating_sub(hosts.len()),
        open_ports,
        elapsed,
        exit_code: 0,
    };
    let promotions = build_promotions(config.promotion, &hosts);
    debug!(
        zombie = %zombie,
        completed,
        total_jobs,
        sent_rate = bucket.rate(),
        "idle scan complete"
    );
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
        promotions,
        backend: "raw",
        interface: interface.name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nosk_common::{TimingProfile, TimingTemplate, TransportChoice};

    fn sample(ip_id: u16) -> IdSample {
        let mut packet = ParsedPacket {
            ip_id: Some(ip_id),
            ..ParsedPacket::default()
        };
        packet.raw = vec![0x45, 0x00, 0x00, 0x28];
        IdSample { packet, ip_id }
    }

    fn measurement(first: u16, second: u16) -> IdleMeasurement {
        IdleMeasurement {
            probe1: Some(sample(first)),
            probe2: Some(sample(second)),
            send_error: None,
            elapsed: Duration::from_millis(7),
        }
    }

    fn test_interface() -> Interface {
        Interface {
            name: "test0".to_string(),
            index: 1,
            mac: None,
            ipv4: vec!["192.0.2.10/24".parse().expect("network")],
            ipv6: Vec::new(),
            mtu: 1500,
            supports_xdp: false,
        }
    }

    #[test]
    fn ip_id_delta_classification_table() {
        for (delta, state, rule) in [
            (1u16, PortState::Closed, "idle.ipid_delta_closed"),
            (2, PortState::Open, "idle.ipid_delta_open"),
            (3, PortState::Filtered, "idle.ipid_delta_noisy"),
            (0, PortState::Filtered, "idle.ipid_delta_noisy"),
            (4, PortState::Filtered, "idle.ipid_delta_noisy"),
            (65_535, PortState::Filtered, "idle.ipid_delta_noisy"),
        ] {
            let measured = measurement(1_000, 1_000u16.wrapping_add(delta));
            assert_eq!(
                classify_measurement(&measured),
                (state, rule),
                "delta {delta} must classify as {state}"
            );
        }
    }

    #[test]
    fn ip_id_delta_classification_handles_wraparound() {
        // The IPv4 ID field wraps: 65535 -> 1 is a valid +2 (open) observation.
        assert_eq!(
            classify_measurement(&measurement(65_535, 1)),
            (PortState::Open, "idle.ipid_delta_open")
        );
        assert_eq!(
            classify_measurement(&measurement(65_535, 0)),
            (PortState::Closed, "idle.ipid_delta_closed")
        );
    }

    #[test]
    fn non_monotonic_or_missing_probes_are_filtered_as_noisy() {
        // A decreasing IP-ID is not a usable observation.
        assert_eq!(
            classify_measurement(&measurement(1_000, 999)),
            (PortState::Filtered, "idle.ipid_delta_noisy")
        );
        // A zombie that stops answering mid-scan gets its own stable reason.
        let mut missing = measurement(1_000, 1_001);
        missing.probe2 = None;
        assert_eq!(
            classify_measurement(&missing),
            (PortState::Filtered, "idle.zombie_noisy")
        );
        let unreachable = IdleMeasurement {
            send_error: Some("send failed".to_string()),
            ..IdleMeasurement::default()
        };
        assert_eq!(
            classify_measurement(&unreachable),
            (PortState::Filtered, "idle.zombie_noisy")
        );
    }

    #[test]
    fn zombie_stability_requires_three_unit_increments() {
        assert!(zombie_stability(&[100, 101, 102]).usable());
        // Wrapping counters are usable as long as each step is exactly one.
        assert!(zombie_stability(&[65_534, 65_535, 0]).usable());
        // A jump, a duplicate, or too few samples is unusable.
        assert!(!zombie_stability(&[100, 102, 103]).usable());
        assert!(!zombie_stability(&[100, 101, 101]).usable());
        assert!(!zombie_stability(&[100, 101]).usable());
        assert!(!zombie_stability(&[100]).usable());
        assert!(!zombie_stability(&[]).usable());
        // Classified deltas are exposed for the operator-facing error.
        assert_eq!(zombie_stability(&[100, 102, 103]).deltas, vec![2, 1]);
        assert_eq!(zombie_stability(&[65_534, 65_535, 0]).deltas, vec![1, 1]);
    }

    #[test]
    fn zombie_candidates_are_ranked_by_stability_then_address() {
        let stable_b = Ipv4Addr::new(192, 0, 2, 20);
        let stable_a = Ipv4Addr::new(192, 0, 2, 10);
        let partial = Ipv4Addr::new(198, 51, 100, 5);
        let silent = Ipv4Addr::new(198, 51, 100, 1);
        let ranked = rank_zombie_candidates(&[
            (silent, zombie_stability(&[])),
            (stable_b, zombie_stability(&[7, 8, 9])),
            (partial, zombie_stability(&[1, 2])),
            (stable_a, zombie_stability(&[4, 5, 6])),
        ]);
        assert_eq!(ranked, vec![stable_a, stable_b, partial, silent]);
    }

    #[test]
    fn spoofed_syn_carries_the_zombie_source_and_a_syn_flag() {
        let target: IpAddr = "203.0.113.7".parse().expect("target");
        let zombie = Ipv4Addr::new(192, 0, 2, 66);
        let packet = build_spoofed_syn(target, 443, zombie, 40_001, 0xdead_beef);
        assert_eq!(packet.dst, SocketAddr::new(target, 443));
        assert_eq!(packet.proto, Protocol::Tcp);
        assert_eq!(packet.technique, ScanTechnique::Idle);
        assert_eq!(packet.spoof_src, Some(IpAddr::V4(zombie)));
        assert_eq!(packet.src_port_override, Some(40_001));
        assert_eq!(packet.tcp_flags, TcpFlags::syn());
        assert!(packet.tcp_flags.syn, "the spoofed probe is a SYN");
        assert_eq!(packet.tcp_seq, Some(0xdead_beef));
        assert_eq!(packet.tcp_ack, Some(0));
    }

    #[test]
    fn spoof_ports_are_unique_within_the_pool() {
        let mut allocator = SpoofPortAllocator::new(0x1234_5678);
        let mut seen = HashSet::new();
        for _ in 0..5_000 {
            let port = allocator.next();
            assert!(
                (SPOOF_PORT_BASE..SPOOF_PORT_BASE + SPOOF_PORT_SPAN).contains(&port),
                "spoofed source port {port} left the ephemeral pool"
            );
            assert!(seen.insert(port), "spoofed source port {port} was reused");
        }
    }

    #[test]
    fn zombie_probe_ports_are_distinct_and_in_range() {
        let mut allocator = ZombiePortAllocator::new(7);
        let mut seen = HashSet::new();
        for _ in 0..1_000 {
            let port = allocator.next();
            assert!(
                (ZOMBIE_PROBE_PORT_BASE..ZOMBIE_PROBE_PORT_BASE + ZOMBIE_PROBE_PORT_SPAN)
                    .contains(&port)
            );
            assert!(seen.insert(port), "zombie probe port {port} was reused");
        }
    }

    #[test]
    fn idle_verdict_is_tcp_with_idle_provenance_and_raw_evidence() {
        let target: IpAddr = "203.0.113.7".parse().expect("target");
        let measured = measurement(4_000, 4_002);
        let verdict = build_idle_verdict(target, 22, 40_000, &measured);
        assert_eq!(verdict.state, PortState::Open);
        assert_eq!(verdict.key.dst_ip, target);
        assert_eq!(verdict.key.dst_port, 22);
        assert_eq!(verdict.key.proto, Protocol::Tcp);
        assert_eq!(verdict.key.technique, ScanTechnique::Idle);
        assert_eq!(verdict.evidence.matched_on, "idle.ipid_delta_open");
        assert_eq!(verdict.evidence.raw, vec![0x45, 0x00, 0x00, 0x28]);
        assert_eq!(verdict.evidence.rtt, Duration::from_millis(7));
        assert!(matches!(
            &verdict.provenance,
            Provenance::Active { backend, technique, shard: 0 }
                if backend == "raw" && technique == "idle"
        ));
        assert_eq!(verdict.phase, ScanPhase::Sweep);
    }

    #[test]
    fn idle_verdict_for_a_closed_port_is_closed() {
        let target: IpAddr = "203.0.113.7".parse().expect("target");
        let verdict = build_idle_verdict(target, 81, 40_000, &measurement(10, 11));
        assert_eq!(verdict.state, PortState::Closed);
        assert_eq!(verdict.evidence.matched_on, "idle.ipid_delta_closed");
    }

    #[test]
    fn idle_verdict_merges_through_the_shared_merger() {
        use crate::engine::merge_verdict;
        let target: IpAddr = "203.0.113.7".parse().expect("target");
        let mut hosts = std::collections::HashMap::new();
        merge_discovered(
            &mut hosts,
            &[DiscoveredHost {
                addr: target,
                mac: None,
            }],
        );
        merge_verdict(
            &mut hosts,
            build_idle_verdict(target, 443, 40_000, &measurement(1, 3)),
        );
        let host = hosts.get(&target).expect("host");
        assert_eq!(host.ports.len(), 1);
        assert_eq!(host.ports[0].state, PortState::Open);
        assert!(matches!(
            &host.ports[0].provenance,
            Provenance::Active { technique, .. } if technique == "idle"
        ));
    }

    #[test]
    fn invalid_zombie_addresses_are_rejected() {
        for address in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            Ipv4Addr::new(224, 0, 0, 1),
        ] {
            assert!(
                matches!(validate_zombie(address), Err(Error::Config(_))),
                "{address} must be rejected"
            );
        }
        assert!(validate_zombie(Ipv4Addr::new(192, 0, 2, 66)).is_ok());
    }

    #[test]
    fn settle_delay_is_bounded() {
        assert_eq!(
            idle_settle(Duration::from_millis(10)),
            Duration::from_millis(25)
        );
        assert_eq!(
            idle_settle(Duration::from_secs(1)),
            Duration::from_millis(500)
        );
        assert_eq!(
            idle_settle(Duration::from_secs(30)),
            Duration::from_millis(500)
        );
    }

    /// Root-only integration test for the idle-scan pre-flight guard.
    ///
    /// A fully deterministic idle scan needs a controlled zombie whose IP-ID
    /// increments by exactly one per emitted packet, which a developer host can
    /// only provide with a custom kernel responder; the loopback stack of the
    /// supported operating systems either emits a constant IP-ID (Linux) or a
    /// randomised one (macOS). This test therefore asserts the two behaviours a
    /// privileged operator can observe on a real host: the zombie pre-flight
    /// either accepts the loopback zombie and the scan completes with raw/idle
    /// provenance, or it rejects the zombie with the documented predictability
    /// error before any target is scanned. It never asserts a false verdict.
    #[tokio::test]
    #[ignore = "requires root and raw-socket privileges; loopback IP-IDs are usually unpredictable"]
    async fn idle_scan_loopback_zombie_guard() {
        let Ok(all_interfaces) = interfaces() else {
            return;
        };
        let Some(interface) = all_interfaces
            .iter()
            .find(|interface| interface.ipv4.iter().any(|net| net.addr().is_loopback()))
            .cloned()
        else {
            return;
        };
        let config = ScanConfig {
            targets: vec!["127.0.0.1".parse().expect("target")],
            ports: "9".parse().expect("ports"),
            techniques: vec![ScanTechnique::Idle],
            transport: TransportChoice::Raw,
            interface: Some(interface.name),
            timing: TimingProfile::for_template(TimingTemplate::T5),
            ..ScanConfig::default()
        };
        match run_idle(&config, Ipv4Addr::LOCALHOST, &[]).await {
            Ok(outcome) => {
                assert_eq!(outcome.backend, "raw");
                assert_eq!(outcome.hosts.len(), 1);
                assert_eq!(outcome.hosts[0].ports.len(), 1);
                assert_eq!(outcome.hosts[0].ports[0].port, 9);
                assert_eq!(outcome.hosts[0].ports[0].proto, Protocol::Tcp);
                assert!(matches!(
                    &outcome.hosts[0].ports[0].provenance,
                    Provenance::Active { backend, technique, .. }
                        if backend == "raw" && technique == "idle"
                ));
            }
            Err(Error::Config(message)) => assert!(
                message.contains("unpredictable"),
                "a rejected zombie must explain the IP-ID problem: {message}"
            ),
            Err(Error::TransportUnavailable(message)) => assert!(
                message.contains("did not answer"),
                "a silent zombie must explain the missing replies: {message}"
            ),
            Err(other) => panic!("unexpected idle-scan failure: {other:?}"),
        }
    }

    #[tokio::test]
    async fn discover_zombies_validates_its_inputs_without_network_access() {
        // No network access: an empty candidate list returns before any raw
        // socket is opened, and a zero timeout is a configuration error.
        let interface = test_interface();
        let empty = discover_zombies(&interface, &[], Duration::from_secs(1))
            .await
            .expect("empty candidates");
        assert!(empty.is_empty());
        let result = discover_zombies(&interface, &[], Duration::ZERO).await;
        assert!(matches!(result, Err(Error::Config(_))));
    }
}
