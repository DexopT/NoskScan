//! Serde-compatible configuration for every noskscan subsystem.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{Error, Result};
use crate::types::{Protocol, ScanTechnique};

/// Serde helpers for [`std::time::Duration`] expressed as humantime strings.
pub mod duration_serde {
    use super::*;

    /// Serialize a duration as a humantime string.
    pub fn serialize<S: Serializer>(
        value: &Duration,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&humantime::format_duration(*value).to_string())
    }

    /// Deserialize a duration from a humantime string.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Duration, D::Error> {
        let text = String::deserialize(deserializer)?;
        humantime::parse_duration(&text).map_err(serde::de::Error::custom)
    }
}

/// Serde helpers for optional humantime durations.
pub mod option_duration_serde {
    use super::*;

    /// Serialize an optional duration as a humantime string or `null`.
    pub fn serialize<S: Serializer>(
        value: &Option<Duration>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match value {
            Some(duration) => {
                serializer.serialize_some(&humantime::format_duration(*duration).to_string())
            }
            None => serializer.serialize_none(),
        }
    }

    /// Deserialize an optional duration from a humantime string or `null`.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Option<Duration>, D::Error> {
        let text = Option::<String>::deserialize(deserializer)?;
        match text {
            Some(text) => humantime::parse_duration(&text)
                .map(Some)
                .map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}

/// A target specification supplied on the command line or in a config file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum TargetSpec {
    /// A CIDR block, including single-host /32 and /128 blocks.
    Cidr(IpNet),
    /// An inclusive address range.
    Range {
        /// First address in the range.
        start: IpAddr,
        /// Last address in the range.
        end: IpAddr,
    },
    /// A hostname resolved through the system resolver.
    Hostname(String),
    /// A pluggable IPv6 target-generation pattern such as `2001:db8::/32-64`.
    Ipv6Pattern(String),
}

impl fmt::Display for TargetSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cidr(net) => write!(f, "{net}"),
            Self::Range { start, end } => write!(f, "{start}-{end}"),
            Self::Hostname(name) => f.write_str(name),
            Self::Ipv6Pattern(pattern) => f.write_str(pattern),
        }
    }
}

impl<'de> Deserialize<'de> for TargetSpec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Text(String),
            Structured(StructuredTarget),
        }

        #[derive(Deserialize)]
        enum StructuredTarget {
            Cidr(IpNet),
            Range { start: IpAddr, end: IpAddr },
            Hostname(String),
            Ipv6Pattern(String),
        }

        match Repr::deserialize(deserializer)? {
            Repr::Text(text) => text.parse().map_err(serde::de::Error::custom),
            Repr::Structured(target) => Ok(match target {
                StructuredTarget::Cidr(net) => Self::Cidr(net),
                StructuredTarget::Range { start, end } => Self::Range { start, end },
                StructuredTarget::Hostname(name) => Self::Hostname(name),
                StructuredTarget::Ipv6Pattern(pattern) => Self::Ipv6Pattern(pattern),
            }),
        }
    }
}

impl FromStr for TargetSpec {
    type Err = String;

    fn from_str(input: &str) -> std::result::Result<Self, Self::Err> {
        let text = input.trim();
        if text.is_empty() {
            return Err("empty target".into());
        }
        if let Ok(net) = text.parse::<IpNet>() {
            return Ok(Self::Cidr(net));
        }
        if let Ok(ip) = text.parse::<IpAddr>() {
            return Ok(Self::Cidr(IpNet::from(ip)));
        }
        if let Some((left, right)) = text.split_once('-') {
            if let (Ok(start), Ok(end)) = (
                left.trim().parse::<IpAddr>(),
                right.trim().parse::<IpAddr>(),
            ) {
                if std::mem::discriminant(&start) == std::mem::discriminant(&end) {
                    return Ok(Self::Range { start, end });
                }
                return Err("range endpoints must use the same address family".into());
            }
        }
        if text.contains(':') && text.contains('/') {
            return Ok(Self::Ipv6Pattern(text.to_string()));
        }
        if text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        {
            return Ok(Self::Hostname(text.to_string()));
        }
        Err(format!("unrecognised target specification: {text}"))
    }
}

/// One component of a [`PortSpec`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PortEntry {
    /// A single port, optionally qualified with a protocol.
    Single {
        /// Protocol qualifier; `None` means TCP for the scan phase.
        proto: Option<Protocol>,
        /// Port number.
        port: u16,
    },
    /// An inclusive port range.
    Range {
        /// Protocol qualifier; `None` means TCP.
        proto: Option<Protocol>,
        /// First port in the range.
        start: u16,
        /// Last port in the range.
        end: u16,
    },
    /// The N most common ports according to the loaded service pack.
    Top {
        /// Protocol qualifier; `None` means TCP.
        proto: Option<Protocol>,
        /// Number of ports to select.
        limit: usize,
    },
}

/// A parsed port specification.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PortSpec {
    /// Ordered entries in the specification.
    pub entries: Vec<PortEntry>,
}

impl<'de> Deserialize<'de> for PortSpec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Text(String),
            Structured { entries: Vec<PortEntry> },
        }

        match Repr::deserialize(deserializer)? {
            Repr::Text(text) => text.parse().map_err(serde::de::Error::custom),
            Repr::Structured { entries } => Ok(Self { entries }),
        }
    }
}

impl PortSpec {
    /// Return `true` when the specification contains no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Collect every explicitly listed port, resolving ranges.
    pub fn explicit_ports(&self) -> Vec<(Option<Protocol>, u16)> {
        let mut ports = Vec::new();
        for entry in &self.entries {
            match entry {
                PortEntry::Single { proto, port } => ports.push((*proto, *port)),
                PortEntry::Range { proto, start, end } => {
                    for port in *start..=*end {
                        ports.push((*proto, port));
                    }
                }
                PortEntry::Top { .. } => {}
            }
        }
        ports
    }

    /// Return the largest `top:N` limit present in the specification.
    pub fn top_limit(&self) -> Option<usize> {
        self.entries.iter().find_map(|entry| match entry {
            PortEntry::Top { limit, .. } => Some(*limit),
            _ => None,
        })
    }
}

impl fmt::Display for PortSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let rendered: Vec<String> = self
            .entries
            .iter()
            .map(|entry| match entry {
                PortEntry::Single { proto, port } => match proto {
                    Some(proto) => format!("{}:{port}", proto_prefix(*proto)),
                    None => port.to_string(),
                },
                PortEntry::Range { proto, start, end } => match proto {
                    Some(proto) => format!("{}:{start}-{end}", proto_prefix(*proto)),
                    None => format!("{start}-{end}"),
                },
                PortEntry::Top { proto, limit } => match proto {
                    Some(proto) => format!("{}:top:{limit}", proto_prefix(*proto)),
                    None => format!("top:{limit}"),
                },
            })
            .collect();
        f.write_str(&rendered.join(","))
    }
}

const fn proto_prefix(proto: Protocol) -> &'static str {
    match proto {
        Protocol::Tcp => "t",
        Protocol::Udp => "u",
        Protocol::Sctp => "s",
        _ => "t",
    }
}

fn split_proto_prefix(segment: &str) -> (&str, Option<Protocol>) {
    let bytes = segment.as_bytes();
    if bytes.len() > 2 && bytes[1] == b':' {
        let proto = match bytes[0].to_ascii_lowercase() {
            b't' => Some(Protocol::Tcp),
            b'u' => Some(Protocol::Udp),
            b's' => Some(Protocol::Sctp),
            _ => None,
        };
        if let Some(proto) = proto {
            return (&segment[2..], Some(proto));
        }
    }
    (segment, None)
}

fn parse_port_number(text: &str) -> std::result::Result<u16, String> {
    let port: u32 = text
        .trim()
        .parse()
        .map_err(|_| format!("invalid port number: {text}"))?;
    if port == 0 || port > u16::MAX as u32 {
        return Err(format!("port out of range: {port}"));
    }
    Ok(port as u16)
}

impl FromStr for PortSpec {
    type Err = String;

    fn from_str(input: &str) -> std::result::Result<Self, Self::Err> {
        let mut entries = Vec::new();
        let mut current_proto: Option<Protocol> = None;
        for raw in input.split(',') {
            let segment = raw.trim();
            if segment.is_empty() {
                return Err("empty port entry".into());
            }
            let (segment, explicit) = split_proto_prefix(segment);
            if explicit.is_some() {
                current_proto = explicit;
            }
            let proto = current_proto;
            if let Some(top) = segment
                .strip_prefix("top:")
                .or_else(|| segment.strip_prefix("TOP:"))
            {
                let limit: usize = top
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid top-N specification: {segment}"))?;
                if limit == 0 {
                    return Err("top-N limit must be greater than zero".into());
                }
                entries.push(PortEntry::Top { proto, limit });
            } else if let Some((start, end)) = segment.split_once('-') {
                let start = parse_port_number(start)?;
                let end = parse_port_number(end)?;
                if start > end {
                    return Err(format!("inverted port range: {start}-{end}"));
                }
                entries.push(PortEntry::Range { proto, start, end });
            } else {
                entries.push(PortEntry::Single {
                    proto,
                    port: parse_port_number(segment)?,
                });
            }
        }
        if entries.is_empty() {
            return Err("no ports specified".into());
        }
        Ok(Self { entries })
    }
}

/// Timing template selector.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TimingTemplate {
    /// Paranoid timing.
    T0,
    /// Sneaky timing.
    T1,
    /// Polite timing.
    T2,
    /// Normal timing.
    #[default]
    T3,
    /// Aggressive timing.
    T4,
    /// Insane timing.
    T5,
    /// Fully custom timing derived from explicit flags.
    Custom,
}

impl TimingTemplate {
    /// Map a numeric template index to a template.
    pub const fn from_index(index: u8) -> Option<Self> {
        match index {
            0 => Some(Self::T0),
            1 => Some(Self::T1),
            2 => Some(Self::T2),
            3 => Some(Self::T3),
            4 => Some(Self::T4),
            5 => Some(Self::T5),
            _ => None,
        }
    }
}

/// Inter-probe delay distribution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DelayDistribution {
    /// A constant delay.
    Fixed {
        /// Delay between probes.
        delay: Duration,
    },
    /// A uniform delay in the inclusive range.
    Uniform {
        /// Minimum delay.
        min: Duration,
        /// Maximum delay.
        max: Duration,
    },
    /// An exponential delay with the given mean.
    Exponential {
        /// Mean delay.
        mean: Duration,
    },
    /// A Poisson-process delay with the given mean inter-arrival time.
    Poisson {
        /// Mean inter-arrival time.
        mean: Duration,
    },
}

impl Default for DelayDistribution {
    fn default() -> Self {
        Self::Fixed {
            delay: Duration::ZERO,
        }
    }
}

/// Scheduler and retransmission timing.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct TimingProfile {
    /// Selected timing template.
    pub template: TimingTemplate,
    /// Initial RTT estimate.
    #[serde(with = "duration_serde")]
    pub initial_rtt: Duration,
    /// Upper bound for the retransmission timeout.
    #[serde(with = "duration_serde")]
    pub max_rtt: Duration,
    /// Minimum packet rate in packets per second; zero disables the floor.
    pub min_rate: u64,
    /// Maximum packet rate in packets per second; zero means unlimited.
    pub max_rate: u64,
    /// Maximum concurrent probes per worker.
    pub parallelism: usize,
    /// Retry budget for unacknowledged probes.
    pub retries: u8,
    /// Inter-probe delay distribution.
    pub scan_delay: DelayDistribution,
    /// Per-host scan deadline; zero disables the deadline.
    #[serde(with = "duration_serde")]
    pub host_timeout: Duration,
    /// Whether AIMD rate adaptation is enabled.
    pub adaptive: bool,
}

impl Default for TimingProfile {
    fn default() -> Self {
        Self {
            template: TimingTemplate::T3,
            initial_rtt: Duration::from_secs(1),
            max_rtt: Duration::from_secs(10),
            min_rate: 0,
            max_rate: 0,
            parallelism: 128,
            retries: 2,
            scan_delay: DelayDistribution::default(),
            host_timeout: Duration::ZERO,
            adaptive: true,
        }
    }
}

impl TimingProfile {
    /// Build the standard timing profile for a template.
    pub fn for_template(template: TimingTemplate) -> Self {
        let mut profile = Self {
            template,
            ..Self::default()
        };
        match template {
            TimingTemplate::T0 => {
                profile.initial_rtt = Duration::from_secs(5);
                profile.max_rtt = Duration::from_secs(30);
                profile.parallelism = 1;
                profile.retries = 10;
                profile.scan_delay = DelayDistribution::Fixed {
                    delay: Duration::from_secs(300),
                };
                profile.adaptive = false;
            }
            TimingTemplate::T1 => {
                profile.initial_rtt = Duration::from_secs(2);
                profile.max_rtt = Duration::from_secs(20);
                profile.parallelism = 4;
                profile.retries = 5;
                profile.scan_delay = DelayDistribution::Fixed {
                    delay: Duration::from_secs(15),
                };
                profile.adaptive = false;
            }
            TimingTemplate::T2 => {
                profile.parallelism = 16;
                profile.retries = 3;
                profile.scan_delay = DelayDistribution::Fixed {
                    delay: Duration::from_millis(400),
                };
                profile.adaptive = false;
            }
            TimingTemplate::T3 => {}
            TimingTemplate::T4 => {
                profile.initial_rtt = Duration::from_millis(500);
                profile.max_rtt = Duration::from_secs(5);
                profile.parallelism = 256;
                profile.retries = 1;
            }
            TimingTemplate::T5 => {
                profile.initial_rtt = Duration::from_millis(250);
                profile.max_rtt = Duration::from_secs(2);
                profile.parallelism = 512;
                profile.retries = 1;
            }
            TimingTemplate::Custom => {}
        }
        profile
    }
}

/// IP identification field strategy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IpIdStrategy {
    /// Random identification values.
    #[default]
    Random,
    /// Always zero.
    Zero,
    /// Increment for every packet.
    Increment,
}

/// Source-port selection strategy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub enum SourcePortStrategy {
    /// Pick a random ephemeral port per probe.
    #[default]
    Random,
    /// Use a fixed source port.
    Fixed(u16),
    /// Pick uniformly from an inclusive range.
    Range(u16, u16),
}

impl<'de> Deserialize<'de> for SourcePortStrategy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Text(String),
            Structured(StructuredSourcePort),
        }

        #[derive(Deserialize)]
        enum StructuredSourcePort {
            Random,
            Fixed(u16),
            Range(u16, u16),
        }

        match Repr::deserialize(deserializer)? {
            Repr::Text(text) => {
                let trimmed = text.trim();
                if trimmed.eq_ignore_ascii_case("random") {
                    return Ok(Self::Random);
                }
                if let Some(value) = trimmed
                    .strip_prefix("fixed:")
                    .or_else(|| trimmed.strip_prefix("Fixed:"))
                {
                    let port: u16 = value
                        .trim()
                        .parse()
                        .map_err(|_| serde::de::Error::custom("invalid fixed source port"))?;
                    return Ok(Self::Fixed(port));
                }
                if let Some((start, end)) = trimmed.split_once('-') {
                    let start: u16 = start
                        .trim()
                        .parse()
                        .map_err(|_| serde::de::Error::custom("invalid source-port range start"))?;
                    let end: u16 = end
                        .trim()
                        .parse()
                        .map_err(|_| serde::de::Error::custom("invalid source-port range end"))?;
                    return Ok(Self::Range(start, end));
                }
                let port: u16 = trimmed
                    .parse()
                    .map_err(|_| serde::de::Error::custom("invalid source port"))?;
                Ok(Self::Fixed(port))
            }
            Repr::Structured(strategy) => Ok(match strategy {
                StructuredSourcePort::Random => Self::Random,
                StructuredSourcePort::Fixed(port) => Self::Fixed(port),
                StructuredSourcePort::Range(start, end) => Self::Range(start, end),
            }),
        }
    }
}

/// Evasion and traffic-shaping settings.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct StealthProfile {
    /// Override the IP time-to-live.
    pub ttl: Option<u8>,
    /// IP identification strategy.
    pub ip_id: IpIdStrategy,
    /// Override the IP type-of-service byte.
    pub tos: Option<u8>,
    /// Fragment probes at the given MTU.
    pub fragment: Option<u16>,
    /// Source-port strategy.
    pub source_port: SourcePortStrategy,
    /// Randomize target and port ordering.
    pub randomize_order: bool,
    /// Additional jitter applied after the scheduled delay.
    #[serde(with = "option_duration_serde")]
    pub jitter: Option<Duration>,
}

impl Default for StealthProfile {
    fn default() -> Self {
        Self {
            ttl: None,
            ip_id: IpIdStrategy::Random,
            tos: None,
            fragment: None,
            source_port: SourcePortStrategy::Random,
            randomize_order: true,
            jitter: None,
        }
    }
}

/// Host discovery mode.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiscoveryMode {
    /// Address resolution protocol discovery (L2 only).
    Arp,
    /// ICMP echo discovery.
    Icmp,
    /// TCP connect/SYN discovery.
    Tcp,
    /// UDP ping discovery.
    Udp,
    /// Every supported method.
    #[default]
    All,
    /// Disable discovery and scan every target.
    None,
}

impl DiscoveryMode {
    /// Return `true` when discovery is enabled.
    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Discovery configuration.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DiscoveryConfig {
    /// Selected discovery mode.
    pub mode: DiscoveryMode,
    /// TCP ports probed during discovery.
    pub tcp_ports: Vec<u16>,
}

/// Transport backend selection.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportChoice {
    /// Select the best available backend.
    #[default]
    Auto,
    /// AF_XDP zero-copy backend.
    AfXdp,
    /// Raw packet backend.
    Raw,
    /// Linux layer-2 backend (`AF_PACKET`); builds Ethernet frames directly.
    L2,
    /// Asynchronous operating-system sockets.
    Async,
    /// Passive packet capture.
    Passive,
}

/// Host-promotion policy for the two-phase scan pipeline.
///
/// A cheap stateless sweep runs first. The promotion policy decides which
/// responsive hosts are worth handing to the stateful deep phase (service and
/// OS detection), which is owned by the CLI.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PromotionMode {
    /// Promote a host when any probe received a response, including a closed
    /// port reset. This is the historical noskscan behaviour.
    #[default]
    OnAnyResponse,
    /// Promote a host only when the sweep found at least one open port.
    OnOpenOnly,
    /// Never promote; the scan is stateless only.
    Never,
}

/// Script and WASM module configuration.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ScriptConfig {
    /// Script or module names requested on the command line.
    pub scripts: Vec<String>,
    /// Script arguments.
    pub args: BTreeMap<String, String>,
    /// Explicit WASM module paths.
    pub wasm_modules: Vec<PathBuf>,
}

/// Policy-layer configuration.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AiConfig {
    /// Optional ONNX policy model path.
    pub policy: Option<PathBuf>,
    /// Payload mutation level in `0..=3`.
    pub mutate_level: u8,
}

/// IPv6 target-generation algorithm.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TgaAlgorithm {
    /// 6Scan-style nibble-distribution sampling.
    Scan6,
    /// RGen-style n-gram sampling.
    Rgen,
    /// PMAPD pre-filter followed by 6Scan.
    #[default]
    PmapdScan6,
}

/// IPv6 target-generation configuration.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TgaConfig {
    /// Selected algorithm.
    pub algorithm: TgaAlgorithm,
    /// Optional file containing known-live seeds.
    pub seeds_file: Option<PathBuf>,
}

/// Pack loading configuration.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct PacksConfig {
    /// Pack directory.
    pub directory: PathBuf,
    /// Accept packs whose signature does not verify.
    pub allow_unsigned: bool,
    /// Optional manifest update URL.
    pub update_url: Option<String>,
}

impl Default for PacksConfig {
    fn default() -> Self {
        Self {
            directory: PathBuf::from("packs"),
            allow_unsigned: false,
            update_url: None,
        }
    }
}

/// Report sink kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputSink {
    /// Human-readable Nmap-style output.
    Normal,
    /// Nmap-compatible XML.
    Xml,
    /// JSON-lines.
    Json,
    /// Comma-separated values.
    Csv,
    /// SARIF 2.1.0.
    Sarif,
    /// Grepable output.
    Grep,
}

/// Output configuration.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct OutputConfig {
    /// Selected sinks; defaults to normal output.
    pub sinks: Vec<OutputSink>,
    /// Destination file; `None` writes to standard output.
    pub file: Option<PathBuf>,
    /// Disable ANSI colour.
    pub no_color: bool,
    /// Buffer the whole report before writing instead of streaming per host.
    ///
    /// Streaming (the default) flushes each host record as soon as it is ready;
    /// buffered mode is for consumers that require a complete document.
    pub buffer: bool,
}

impl Default for OutputConfig {
    fn default() -> Self {
        Self {
            sinks: vec![OutputSink::Normal],
            file: None,
            no_color: false,
            buffer: false,
        }
    }
}

/// Complete scan configuration.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanConfig {
    /// Target specifications.
    pub targets: Vec<TargetSpec>,
    /// Port specification.
    pub ports: PortSpec,
    /// Explicit technique list; empty lets the planner choose.
    pub techniques: Vec<ScanTechnique>,
    /// Discovery settings.
    pub discovery: DiscoveryConfig,
    /// Timing settings.
    pub timing: TimingProfile,
    /// Stealth settings.
    pub stealth: StealthProfile,
    /// Host-promotion policy that decides which sweep responders are handed to
    /// the stateful deep phase. Defaults to [`PromotionMode::OnAnyResponse`].
    pub promotion: PromotionMode,
    /// Transport backend choice.
    pub transport: TransportChoice,
    /// Optional interface name; `None` lets the engine choose.
    pub interface: Option<String>,
    /// Script and WASM settings.
    pub scripts: ScriptConfig,
    /// Policy settings.
    pub ai: AiConfig,
    /// IPv6 target-generation settings.
    pub tga: TgaConfig,
    /// Pack settings.
    pub packs: PacksConfig,
    /// Output settings.
    pub output: OutputConfig,
    /// Deterministic seed for permutation-based ordering and sampling.
    ///
    /// When `None` the engine derives a seed from the wall clock. Set it (via
    /// `--seed`) to reproduce the exact target/port order of a scan.
    pub seed: Option<u64>,
    /// Emit provenance and response evidence.
    pub explain: bool,
    /// Set after the privilege check succeeds.
    pub privilege_ok: bool,
}

impl ScanConfig {
    /// Validate cross-field invariants and return a configuration error on failure.
    pub fn validate(&self) -> Result<()> {
        if self.targets.is_empty() {
            return Err(Error::Config("at least one target is required".into()));
        }
        if self.ports.is_empty() && !self.techniques.contains(&ScanTechnique::IpProto) {
            // `-s ip-proto` derives its protocol list from the port spec, so an
            // empty spec is valid there and selects the default protocol set.
            return Err(Error::Config(
                "at least one port is required (use -p or --top)".into(),
            ));
        }
        if self.timing.initial_rtt > self.timing.max_rtt {
            return Err(Error::Config(
                "initial RTT must not exceed the maximum RTT".into(),
            ));
        }
        if self.timing.max_rate != 0 && self.timing.min_rate > self.timing.max_rate {
            return Err(Error::Config(
                "minimum rate must not exceed the maximum rate".into(),
            ));
        }
        if self.timing.parallelism == 0 {
            return Err(Error::Config(
                "parallelism must be greater than zero".into(),
            ));
        }
        if let SourcePortStrategy::Range(start, end) = self.stealth.source_port {
            if start > end {
                return Err(Error::Config(format!(
                    "inverted source-port range: {start}-{end}"
                )));
            }
        }
        if self.ai.mutate_level > 3 {
            return Err(Error::Config(
                "AI mutation level must be within 0..=3".into(),
            ));
        }
        if self.output.sinks.is_empty() {
            return Err(Error::Config("at least one output sink is required".into()));
        }
        for target in &self.targets {
            match target {
                TargetSpec::Hostname(name) if name.is_empty() => {
                    return Err(Error::Config("empty hostname target".into()));
                }
                TargetSpec::Range { start, end }
                    if std::mem::discriminant(start) != std::mem::discriminant(end) =>
                {
                    return Err(Error::Config(
                        "target range endpoints must use the same address family".into(),
                    ));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_simple_ports() {
        let spec: PortSpec = "22,80,443".parse().expect("valid spec");
        assert_eq!(spec.explicit_ports().len(), 3);
        assert_eq!(
            spec.explicit_ports()[0],
            (None, 22),
            "bare ports keep no protocol qualifier"
        );
    }

    #[test]
    fn parse_ranges_and_protocols() {
        let spec: PortSpec = "t:1-3,u:53,s:top:10".parse().expect("valid spec");
        assert_eq!(spec.explicit_ports().len(), 4);
        assert_eq!(spec.top_limit(), Some(10));
        match &spec.entries[2] {
            PortEntry::Top { proto, limit } => {
                assert_eq!(*proto, Some(Protocol::Sctp));
                assert_eq!(*limit, 10);
            }
            other => panic!("unexpected entry: {other:?}"),
        }
    }

    #[test]
    fn reject_inverted_range() {
        assert!("100-1".parse::<PortSpec>().is_err());
    }

    #[test]
    fn parse_target_kinds() {
        assert!(matches!(
            "10.0.0.0/24".parse::<TargetSpec>().expect("cidr"),
            TargetSpec::Cidr(_)
        ));
        assert!(matches!(
            "10.0.0.1-10.0.0.9".parse::<TargetSpec>().expect("range"),
            TargetSpec::Range { .. }
        ));
        assert!(matches!(
            "example.com".parse::<TargetSpec>().expect("host"),
            TargetSpec::Hostname(_)
        ));
        assert!(matches!(
            "2001:db8::/32-64".parse::<TargetSpec>().expect("pattern"),
            TargetSpec::Ipv6Pattern(_)
        ));
    }

    #[test]
    fn config_round_trip_json() {
        let spec: PortSpec = "22,80".parse().expect("ports");
        let config = ScanConfig {
            targets: vec!["127.0.0.1".parse().expect("target")],
            ports: spec,
            ..ScanConfig::default()
        };
        let json = serde_json::to_string(&config).expect("serialize");
        let decoded: ScanConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded.targets, config.targets);
        assert_eq!(decoded.ports, config.ports);
        assert_eq!(decoded.timing.initial_rtt, Duration::from_secs(1));
    }

    #[test]
    fn accepts_string_targets_and_ports() {
        let config: ScanConfig = serde_json::from_str(
            r#"{"targets":["127.0.0.1","192.0.2.0/30"],"ports":"22,80,top:10"}"#,
        )
        .expect("deserialize");
        assert_eq!(config.targets.len(), 2);
        assert!(matches!(config.targets[0], TargetSpec::Cidr(_)));
        assert_eq!(config.ports.entries.len(), 3);
    }

    #[test]
    fn promotion_mode_defaults_to_on_any_response() {
        assert_eq!(PromotionMode::default(), PromotionMode::OnAnyResponse);
        assert_eq!(
            ScanConfig::default().promotion,
            PromotionMode::OnAnyResponse
        );
    }

    #[test]
    fn promotion_mode_round_trips_as_kebab_case() {
        for (mode, text) in [
            (PromotionMode::OnAnyResponse, "\"on-any-response\""),
            (PromotionMode::OnOpenOnly, "\"on-open-only\""),
            (PromotionMode::Never, "\"never\""),
        ] {
            let encoded = serde_json::to_string(&mode).expect("serialize");
            assert_eq!(encoded, text);
            let decoded: PromotionMode = serde_json::from_str(&encoded).expect("deserialize");
            assert_eq!(decoded, mode);
        }
        let config: ScanConfig =
            serde_json::from_str(r#"{"promotion":"never"}"#).expect("deserialize config");
        assert_eq!(config.promotion, PromotionMode::Never);
    }

    #[test]
    fn validate_rejects_empty_config() {
        assert!(ScanConfig::default().validate().is_err());
    }

    #[test]
    fn ip_proto_scan_allows_an_empty_port_spec() {
        let config = ScanConfig {
            targets: vec!["192.0.2.1".parse().expect("target")],
            techniques: vec![ScanTechnique::IpProto],
            ..ScanConfig::default()
        };
        assert!(
            config.validate().is_ok(),
            "an IP-protocol scan falls back to the default protocol set"
        );

        // Without `-s ip-proto` an empty port specification stays an error.
        let config = ScanConfig {
            targets: vec!["192.0.2.1".parse().expect("target")],
            ..ScanConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn template_profiles_differ() {
        let t0 = TimingProfile::for_template(TimingTemplate::T0);
        let t5 = TimingProfile::for_template(TimingTemplate::T5);
        assert!(t0.parallelism < t5.parallelism);
        assert!(t0.initial_rtt > t5.initial_rtt);
    }
}
