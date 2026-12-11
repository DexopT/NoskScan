//! The `nosk` command-line interface.
//!
//! The CLI is a thin composition layer: it parses arguments, loads signed
//! packs, invokes the engine, and selects report sinks. No scan logic lives
//! here except the presentation of explicit capability degradation.

#![deny(missing_docs)]

use std::collections::HashSet;
use std::io::{BufRead, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context as _, Result};
use clap::{ArgAction, Args, Parser, Subcommand};
use ipnet::Ipv6Net;
use nosk_common::{
    DelayDistribution, DiscoveryMode, Error, HostState, IpIdStrategy, OutputSink, PortSpec,
    PortState, PromotionMode, ScanConfig, ScanTechnique, SourcePortStrategy, TargetSpec,
    TimingProfile, TimingTemplate, TransportChoice,
};
use nosk_core::{HostResult, PortResult, ScanOutcome};
use nosk_packs::{decode_container, OsPack, PackLoader, ServicePack};
use nosk_probes::{detect_services_where, fingerprint_host};
use nosk_tga::{plugin_for, TgaSeed};
use serde_json::json;
use tracing::{debug, info, warn};

/// Top-level command line.
#[derive(Debug, Parser)]
#[command(
    name = "nosk",
    version = env!("NOSK_VERSION_LINE"),
    long_version = env!("NOSK_VERSION_LINE"),
    about = "A capability-aware network scanner: async, raw IPv4, signed packs, Nmap-compatible output",
    long_about = None
)]
struct Cli {
    /// Load configuration from a TOML file before applying flags.
    #[arg(long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,
    /// Directory containing signed pack files.
    #[arg(long, global = true, value_name = "DIR")]
    packs_dir: Option<PathBuf>,
    /// Accept packs whose signature does not verify.
    #[arg(long, global = true)]
    allow_unsigned_packs: bool,
    /// Emit provenance and response evidence.
    #[arg(long, global = true)]
    explain: bool,
    /// Increase log verbosity (repeatable).
    #[arg(short = 'v', long = "verbose", global = true, action = ArgAction::Count)]
    verbose: u8,
    /// Suppress all non-error output.
    #[arg(short = 'q', long = "quiet", global = true)]
    quiet: bool,
    /// Disable ANSI colour in logs.
    #[arg(long = "no-color", global = true)]
    no_color: bool,
    /// Subcommand to run.
    #[command(subcommand)]
    command: Command,
}

/// CLI subcommands.
#[derive(Debug, Subcommand)]
enum Command {
    /// Scan hosts and ports.
    Scan(ScanArgs),
    /// Discover live hosts without scanning ports.
    Discover(ScanArgs),
    /// Inspect, verify, and manage signed packs.
    Packs(PacksArgs),
    /// Generate IPv6 targets with a TGA algorithm.
    Tga(TgaArgs),
    /// List and run WASM extension modules.
    Script(ScriptArgs),
    /// Explain a stored JSON-lines result.
    Explain(ExplainArgs),
}

/// Shared scan arguments.
#[derive(Debug, Clone, Default, Args)]
struct ScanArgs {
    /// Targets: addresses, CIDR blocks, ranges, or hostnames.
    #[arg(value_name = "TARGET")]
    targets: Vec<String>,
    /// Port specification, such as `22,80,443` or `t:1-1024,u:53`.
    #[arg(short = 'p', long = "ports", value_name = "SPEC")]
    ports: Option<String>,
    /// Scan the 100 most common ports.
    #[arg(short = 'F', long = "fast")]
    fast: bool,
    /// Scan the N most common ports from the service pack.
    #[arg(long = "top", value_name = "N")]
    top: Option<usize>,
    /// Scan technique: connect, syn, fin, null, xmas, ack, udp, sctp, ip-proto, idle.
    #[arg(short = 's', long = "technique", value_name = "TECH")]
    techniques: Vec<String>,
    /// Timing template, 0 through 5.
    #[arg(long = "timing", value_name = "0-5")]
    timing: Option<u8>,
    /// Skip host discovery and scan every target.
    #[arg(long = "skip-discovery")]
    skip_discovery: bool,
    /// Host discovery mode: auto, arp, icmp, tcp, udp, all, none.
    #[arg(long = "discovery", value_name = "MODE")]
    discovery: Option<String>,
    /// TCP ports used for discovery.
    #[arg(long = "discovery-ports", value_name = "SPEC")]
    discovery_ports: Option<String>,
    /// Discovery only; do not scan ports.
    #[arg(long = "discovery-only")]
    discovery_only: bool,
    /// Transport backend: auto, async, raw, l2, afxdp, passive.
    #[arg(long = "transport", value_name = "NAME")]
    transport: Option<String>,
    /// Interface to use.
    #[arg(short = 'e', long = "interface", value_name = "NAME")]
    interface: Option<String>,
    /// Maximum packets per second.
    #[arg(long = "max-rate", value_name = "PPS")]
    max_rate: Option<u64>,
    /// Minimum packets per second.
    #[arg(long = "min-rate", value_name = "PPS")]
    min_rate: Option<u64>,
    /// Maximum concurrent probes.
    #[arg(long = "parallelism", value_name = "N")]
    parallelism: Option<usize>,
    /// Retry budget for unanswered probes.
    #[arg(long = "retries", value_name = "N")]
    retries: Option<u8>,
    /// Fixed delay between probes, such as `10ms`, `250ms`, `1s`.
    #[arg(long = "scan-delay", value_name = "DURATION")]
    scan_delay: Option<String>,
    /// Per-host scan deadline, such as `30s`.
    #[arg(long = "host-timeout", value_name = "DURATION")]
    host_timeout: Option<String>,
    /// Disable AIMD rate adaptation.
    #[arg(long = "no-adaptive")]
    no_adaptive: bool,
    /// Override the IP time-to-live.
    #[arg(long = "ttl", value_name = "TTL")]
    ttl: Option<u8>,
    /// Override the IP type-of-service byte.
    #[arg(long = "tos", value_name = "TOS")]
    tos: Option<u8>,
    /// Fragment probes at the given MTU (raw backend only).
    #[arg(long = "fragment", value_name = "MTU")]
    fragment: Option<u16>,
    /// IP identification strategy: random, zero, or increment.
    #[arg(long = "ip-id", value_name = "STRATEGY")]
    ip_id: Option<String>,
    /// Source-port strategy: random, a fixed port, or `start-end`.
    #[arg(long = "source-port", value_name = "SPEC")]
    source_port: Option<String>,
    /// Do not randomize target and port ordering.
    #[arg(long = "no-randomize")]
    no_randomize: bool,
    /// Deterministic seed for target/port permutation (reproducible scans).
    #[arg(long = "seed", value_name = "U64")]
    seed: Option<u64>,
    /// Jitter added after the configured delay.
    #[arg(long = "jitter", value_name = "DURATION")]
    jitter: Option<String>,
    /// Enable service and version detection (the default; `-sV`).
    #[arg(long = "service-detect")]
    service_detect: bool,
    /// Disable service and version detection.
    #[arg(long = "no-service-detect")]
    no_service_detect: bool,
    /// Include closed and filtered ports in the report.
    ///
    /// Reports show only open ports by default.
    #[arg(long = "show-all-ports", alias = "all-ports")]
    show_all_ports: bool,
    /// Promotion policy for the deep phase: on-any-response, on-open-only, never.
    #[arg(long = "promote", value_name = "MODE")]
    promote: Option<String>,
    /// Enable OS fingerprint matching.
    #[arg(long = "os", alias = "osscan")]
    os_detect: bool,
    /// AI payload mutation level, 0 through 3.
    #[arg(long = "mutate", value_name = "LEVEL")]
    mutate: Option<u8>,
    /// ONNX policy model path.
    #[arg(long = "ai-policy", value_name = "FILE")]
    ai_policy: Option<PathBuf>,
    /// Output sink, repeatable: normal, xml, json, csv, sarif, grep.
    #[arg(short = 'o', long = "output", value_name = "SINK")]
    output: Vec<String>,
    /// Write report output to a file instead of standard output.
    #[arg(long = "output-file", value_name = "FILE")]
    output_file: Option<PathBuf>,
    /// Buffer the whole report instead of streaming host records as they finish.
    #[arg(long = "buffer")]
    buffer: bool,
    /// Enrich results after the deep phase: shodan, osv, vulners, or all (repeatable).
    #[arg(long = "enrich", value_name = "PROVIDER")]
    enrich: Vec<String>,
    /// Enrichment request rate limit in requests per second (default 1.0).
    #[arg(long = "enrich-rate", value_name = "RPS")]
    enrich_rate: Option<f64>,
    /// Zombie host for idle scanning (`-s idle`); must have a predictable IP-ID.
    #[arg(long = "zombie", value_name = "IPV4")]
    zombie: Option<Ipv4Addr>,
    /// WASM script directory (repeatable); modules are discovered with sidecars.
    #[arg(long = "wasm", value_name = "DIR")]
    wasm_dirs: Vec<PathBuf>,
    /// Run a named WASM module after the deep phase (repeatable; default: all).
    #[arg(long = "script", value_name = "NAME")]
    wasm_scripts: Vec<String>,
    /// Emit JSON-lines output.
    #[arg(long = "json")]
    json: bool,
    /// Addresses in this range are never scanned.
    #[arg(long = "exclude", value_name = "TARGET")]
    exclude: Vec<String>,
}

/// Arguments for `packs`.
#[derive(Debug, Args)]
struct PacksArgs {
    /// Pack operation.
    #[command(subcommand)]
    command: PacksCommand,
}

/// Pack operations.
#[derive(Debug, Subcommand)]
enum PacksCommand {
    /// List every pack in the pack directory.
    List,
    /// Verify pack signatures and digests.
    Verify {
        /// Files to verify; defaults to every pack in the pack directory.
        files: Vec<PathBuf>,
    },
    /// Print the header and size of one pack.
    Show {
        /// Pack file to inspect.
        file: PathBuf,
    },
    /// Generate a signing key and write `manifest.toml`.
    Keygen {
        /// Directory that receives `manifest.toml`.
        #[arg(long = "dir", value_name = "DIR")]
        directory: Option<PathBuf>,
    },
}

/// Arguments for `tga`.
#[derive(Debug, Args)]
struct TgaArgs {
    /// IPv6 prefix to generate inside, such as `2001:db8::/32`.
    prefix: String,
    /// Known-live seed addresses.
    #[arg(long = "seed", value_name = "ADDR")]
    seeds: Vec<String>,
    /// File containing one known-live seed per line.
    #[arg(long = "seeds-file", value_name = "FILE")]
    seeds_file: Option<PathBuf>,
    /// Algorithm: scan6, rgen, or pmapd+scan6.
    #[arg(long = "algorithm", default_value = "scan6", value_name = "NAME")]
    algorithm: String,
    /// Number of addresses to generate.
    #[arg(long = "count", default_value_t = 64, value_name = "N")]
    count: usize,
    /// Scan generated addresses with the async engine.
    #[arg(long = "scan")]
    scan: bool,
    /// Ports to scan when `--scan` is set.
    #[arg(short = 'p', long = "ports", value_name = "SPEC")]
    ports: Option<String>,
    /// Timing template used when `--scan` is set.
    #[arg(long = "timing", value_name = "0-5")]
    timing: Option<u8>,
}

/// Arguments for `script`.
#[derive(Debug, Args)]
struct ScriptArgs {
    /// Script operation.
    #[command(subcommand)]
    command: ScriptCommand,
}

/// Script operations.
#[derive(Debug, Subcommand)]
enum ScriptCommand {
    /// List compiled-in and registered modules.
    List,
    /// Run one module against a host and port.
    Run {
        /// Module name.
        name: String,
        /// Target host.
        host: String,
        /// Target port.
        port: u16,
    },
}

/// Arguments for `explain`.
#[derive(Debug, Args)]
struct ExplainArgs {
    /// JSON-lines report file, or `-` for standard input.
    file: PathBuf,
    /// Filter to one host address.
    #[arg(long = "host", value_name = "ADDR")]
    host: Option<String>,
    /// Filter to one port.
    #[arg(long = "port", value_name = "PORT")]
    port: Option<u16>,
}

/// Entry point used by the binary.
pub async fn run() -> Result<()> {
    let args = normalize_args(std::env::args().collect());
    run_with_args(args).await
}

/// Run the CLI with an explicit argument vector, including the program name.
pub async fn run_with_args(args: Vec<String>) -> Result<()> {
    let cli = match parse_cli(&args) {
        Ok(cli) => cli,
        Err(error) => {
            let exit_code = error.exit_code();
            let _ = error.print();
            if exit_code == 0 {
                return Ok(());
            }
            return Err(anyhow!("invalid command line arguments"));
        }
    };
    if let Err(err) = nosk_common::logging::init(cli.verbose, cli.quiet, cli.no_color) {
        eprintln!("nosk: {err}");
    }
    let base = load_base_config(cli.config.as_deref())?;
    let context = Context {
        packs_dir: cli.packs_dir.clone(),
        allow_unsigned: cli.allow_unsigned_packs,
        explain: cli.explain,
        base,
    };
    match cli.command {
        Command::Scan(scan) => run_scan(&context, &scan).await,
        Command::Discover(scan) => run_discover(&context, &scan).await,
        Command::Packs(packs) => run_packs(&context, packs),
        Command::Tga(tga) => run_tga(&context, tga).await,
        Command::Script(script) => run_script(script).await,
        Command::Explain(explain) => run_explain(explain),
    }
}

/// Parse the command line, accepting Nmap-style invocations without a subcommand.
///
/// `nosk -sS -Pn -p80,443 192.0.2.10` is idiomatic Nmap syntax and is documented
/// in the README. When the first parse fails because the caller supplied scan
/// flags without the `scan` subcommand, retry with `scan` inserted immediately
/// after the program name; the global options are declared `global = true`, so
/// they still parse in that position. Genuine syntax errors are returned from
/// the retry so the reported error is the most relevant one.
fn parse_cli(args: &[String]) -> std::result::Result<Cli, clap::Error> {
    match Cli::try_parse_from(args.iter().cloned()) {
        Ok(cli) => Ok(cli),
        Err(error) => {
            if error.kind() != clap::error::ErrorKind::UnknownArgument
                || args.iter().any(|arg| is_subcommand(arg))
            {
                return Err(error);
            }
            let mut retried = Vec::with_capacity(args.len() + 1);
            if let Some(program) = args.first() {
                retried.push(program.clone());
            }
            retried.push("scan".to_string());
            retried.extend(args.iter().skip(1).cloned());
            Cli::try_parse_from(retried)
        }
    }
}

/// Return `true` when `token` names a subcommand.
fn is_subcommand(token: &str) -> bool {
    matches!(
        token,
        "scan" | "discover" | "packs" | "tga" | "script" | "explain" | "help"
    )
}

struct Context {
    packs_dir: Option<PathBuf>,
    allow_unsigned: bool,
    explain: bool,
    base: ScanConfig,
}

fn load_base_config(path: Option<&Path>) -> Result<ScanConfig> {
    match path {
        None => Ok(ScanConfig::default()),
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("cannot read config file {}", path.display()))?;
            let config: ScanConfig = toml::from_str(&text)
                .with_context(|| format!("invalid config file {}", path.display()))?;
            Ok(config)
        }
    }
}

fn normalize_args(args: Vec<String>) -> Vec<String> {
    let mut output: Vec<String> = Vec::with_capacity(args.len());
    let mut index = 0usize;
    while index < args.len() {
        let arg = &args[index];
        let next = args.get(index + 1);
        let (replacement, consumed_next) = match arg.as_str() {
            "-sS" => (Some("--technique=syn".to_string()), false),
            "-sT" => (Some("--technique=connect".to_string()), false),
            "-sU" => (Some("--technique=udp".to_string()), false),
            "-sF" => (Some("--technique=fin".to_string()), false),
            "-sN" => (Some("--technique=null".to_string()), false),
            "-sX" => (Some("--technique=xmas".to_string()), false),
            "-sA" => (Some("--technique=ack".to_string()), false),
            "-sI" => (Some("--technique=idle".to_string()), false),
            "-sV" => (Some("--service-detect".to_string()), false),
            "-O" => (Some("--os".to_string()), false),
            "-sn" => (Some("--discovery-only".to_string()), false),
            "-Pn" => (Some("--skip-discovery".to_string()), false),
            "-A" => (Some("--service-detect --os".to_string()), false),
            "-oS" => (Some("--output=sarif".to_string()), false),
            "-oN" | "-oX" | "-oJ" | "-oC" | "-oG" => {
                let sink = match arg.as_str() {
                    "-oN" => "normal",
                    "-oX" => "xml",
                    "-oJ" => "json",
                    "-oC" => "csv",
                    "-oG" => "grep",
                    _ => "normal",
                };
                match next {
                    // Nmap's `-oX -` writes the report to standard output.
                    Some(value) if value == "-" => (Some(format!("--output={sink}")), true),
                    Some(value) if !value.starts_with('-') => {
                        (Some(format!("--output={sink} --output-file={value}")), true)
                    }
                    _ => (Some(format!("--output={sink}")), false),
                }
            }
            _ if arg.len() > 3
                && arg.starts_with("-o")
                && matches!(arg.as_bytes()[2], b'N' | b'X' | b'J' | b'C' | b'G' | b'S') =>
            {
                let sink = match arg.as_bytes()[2] {
                    b'N' => "normal",
                    b'X' => "xml",
                    b'J' => "json",
                    b'C' => "csv",
                    b'G' => "grep",
                    _ => "sarif",
                };
                let file = &arg[3..];
                if file == "-" {
                    (Some(format!("--output={sink}")), false)
                } else {
                    (Some(format!("--output={sink} --output-file={file}")), false)
                }
            }
            _ if arg.starts_with("-T") && arg.len() == 3 => {
                let level = &arg[2..];
                if level.chars().all(|c| c.is_ascii_digit()) {
                    (Some(format!("--timing={level}")), false)
                } else {
                    (None, false)
                }
            }
            _ if arg.starts_with("-vv") && arg.chars().all(|c| c == '-' || c == 'v') => {
                let count = arg.chars().filter(|c| *c == 'v').count();
                (Some("-v ".repeat(count).trim_end().to_string()), false)
            }
            _ => (None, false),
        };
        if let Some(replacement) = replacement {
            output.extend(replacement.split_whitespace().map(ToString::to_string));
        } else if arg.starts_with("-o") && arg.len() == 3 {
            let sink = match &arg[2..] {
                "N" => "normal",
                "X" => "xml",
                "J" => "json",
                "C" => "csv",
                "G" => "grep",
                _ => "normal",
            };
            output.push(format!("--output={sink}"));
        } else if arg == "-Pn" {
            output.push("--skip-discovery".to_string());
        } else if arg == "-sn" {
            output.push("--discovery-only".to_string());
        } else {
            output.push(arg.clone());
        }
        index += if consumed_next { 2 } else { 1 };
    }
    output
}

fn parse_technique(value: &str) -> Result<ScanTechnique> {
    match value.to_ascii_lowercase().as_str() {
        "connect" | "tcp-connect" | "t" => Ok(ScanTechnique::Connect),
        "syn" | "s" => Ok(ScanTechnique::Syn),
        "fin" | "f" => Ok(ScanTechnique::Fin),
        "null" | "n" => Ok(ScanTechnique::Null),
        "xmas" | "x" => Ok(ScanTechnique::Xmas),
        "ack" | "a" => Ok(ScanTechnique::Ack),
        "udp" | "u" => Ok(ScanTechnique::Udp),
        "sctp" => Ok(ScanTechnique::Sctp),
        "ip-proto" | "ipproto" => Ok(ScanTechnique::IpProto),
        "idle" => Ok(ScanTechnique::Idle),
        other => bail!("unknown scan technique '{other}'"),
    }
}

fn parse_discovery(value: &str) -> Result<DiscoveryMode> {
    match value.to_ascii_lowercase().as_str() {
        "auto" => Ok(DiscoveryMode::All),
        "arp" => Ok(DiscoveryMode::Arp),
        "icmp" => Ok(DiscoveryMode::Icmp),
        "tcp" => Ok(DiscoveryMode::Tcp),
        "udp" => Ok(DiscoveryMode::Udp),
        "all" => Ok(DiscoveryMode::All),
        "none" | "off" => Ok(DiscoveryMode::None),
        other => bail!("unknown discovery mode '{other}'"),
    }
}

fn parse_transport(value: &str) -> Result<TransportChoice> {
    match value.to_ascii_lowercase().as_str() {
        "auto" => Ok(TransportChoice::Auto),
        "async" => Ok(TransportChoice::Async),
        "raw" => Ok(TransportChoice::Raw),
        "l2" | "af-packet" | "afpacket" => Ok(TransportChoice::L2),
        "afxdp" => Ok(TransportChoice::AfXdp),
        "passive" => Ok(TransportChoice::Passive),
        other => bail!("unknown transport '{other}'"),
    }
}

fn parse_sink(value: &str) -> Result<OutputSink> {
    match value.to_ascii_lowercase().as_str() {
        "normal" | "n" => Ok(OutputSink::Normal),
        "xml" | "x" => Ok(OutputSink::Xml),
        "json" | "jsonl" | "j" => Ok(OutputSink::Json),
        "csv" | "c" => Ok(OutputSink::Csv),
        "sarif" | "s" => Ok(OutputSink::Sarif),
        "grep" | "g" => Ok(OutputSink::Grep),
        other => bail!("unknown output sink '{other}'"),
    }
}

fn parse_promotion(value: &str) -> Result<PromotionMode> {
    match value.to_ascii_lowercase().as_str() {
        "on-any-response" | "any" => Ok(PromotionMode::OnAnyResponse),
        "on-open-only" | "open" => Ok(PromotionMode::OnOpenOnly),
        "never" | "off" => Ok(PromotionMode::Never),
        other => bail!("unknown promotion mode '{other}' (on-any-response, on-open-only, never)"),
    }
}

fn parse_ip_id(value: &str) -> Result<IpIdStrategy> {
    match value.to_ascii_lowercase().as_str() {
        "random" => Ok(IpIdStrategy::Random),
        "zero" => Ok(IpIdStrategy::Zero),
        "increment" | "inc" => Ok(IpIdStrategy::Increment),
        other => bail!("unknown IP-ID strategy '{other}' (random, zero, increment)"),
    }
}

fn parse_source_port(value: &str) -> Result<SourcePortStrategy> {
    if value.eq_ignore_ascii_case("random") {
        return Ok(SourcePortStrategy::Random);
    }
    if let Some((start, end)) = value.split_once('-') {
        let start: u16 = start.trim().parse().context("invalid source-port start")?;
        let end: u16 = end.trim().parse().context("invalid source-port end")?;
        if start > end {
            bail!("inverted source-port range {start}-{end}");
        }
        return Ok(SourcePortStrategy::Range(start, end));
    }
    let port: u16 = value.trim().parse().context("invalid source port")?;
    Ok(SourcePortStrategy::Fixed(port))
}

fn parse_duration(value: &str) -> Result<Duration> {
    humantime::parse_duration(value).with_context(|| format!("invalid duration '{value}'"))
}

fn build_config(context: &Context, args: &ScanArgs) -> Result<ScanConfig> {
    let mut config = context.base.clone();
    if !args.targets.is_empty() {
        config.targets = args
            .targets
            .iter()
            .map(|target| {
                target
                    .parse::<TargetSpec>()
                    .map_err(|err| anyhow!("invalid target '{target}': {err}"))
            })
            .collect::<Result<Vec<_>>>()?;
    }
    if let Some(spec) = &args.ports {
        config.ports = spec
            .parse::<PortSpec>()
            .map_err(|err| anyhow!("invalid port specification: {err}"))?;
    } else if let Some(top) = args.top {
        config.ports = format!("top:{top}")
            .parse::<PortSpec>()
            .map_err(|err| anyhow!("invalid top-N specification: {err}"))?;
    } else if args.fast {
        config.ports = "top:100"
            .parse::<PortSpec>()
            .map_err(|err| anyhow!("invalid fast port specification: {err}"))?;
    } else if config.ports.is_empty() {
        config.ports = "top:1000"
            .parse::<PortSpec>()
            .map_err(|err| anyhow!("invalid default port specification: {err}"))?;
    }
    if !args.techniques.is_empty() {
        config.techniques = args
            .techniques
            .iter()
            .map(|technique| parse_technique(technique))
            .collect::<Result<Vec<_>>>()?;
    }
    if let Some(level) = args.timing {
        let template = TimingTemplate::from_index(level)
            .ok_or_else(|| anyhow!("timing template must be 0 through 5"))?;
        config.timing = TimingProfile::for_template(template);
    }
    if let Some(rate) = args.max_rate {
        config.timing.max_rate = rate;
    }
    if let Some(rate) = args.min_rate {
        config.timing.min_rate = rate;
    }
    if let Some(parallelism) = args.parallelism {
        config.timing.parallelism = parallelism;
    }
    if let Some(retries) = args.retries {
        config.timing.retries = retries;
    }
    if let Some(delay) = &args.scan_delay {
        config.timing.scan_delay = DelayDistribution::Fixed {
            delay: parse_duration(delay)?,
        };
    }
    if let Some(timeout) = &args.host_timeout {
        config.timing.host_timeout = parse_duration(timeout)?;
    }
    if args.no_adaptive {
        config.timing.adaptive = false;
    }
    if let Some(transport) = &args.transport {
        config.transport = parse_transport(transport)?;
    }
    if let Some(interface) = &args.interface {
        config.interface = Some(interface.clone());
    }
    if args.skip_discovery {
        config.discovery.mode = DiscoveryMode::None;
    } else if let Some(mode) = &args.discovery {
        config.discovery.mode = parse_discovery(mode)?;
    }
    if let Some(ports) = &args.discovery_ports {
        let spec = ports
            .parse::<PortSpec>()
            .map_err(|err| anyhow!("invalid discovery ports: {err}"))?;
        config.discovery.tcp_ports = spec
            .explicit_ports()
            .into_iter()
            .map(|(_, port)| port)
            .collect();
    }
    if let Some(ttl) = args.ttl {
        config.stealth.ttl = Some(ttl);
    }
    if let Some(tos) = args.tos {
        config.stealth.tos = Some(tos);
    }
    if let Some(mtu) = args.fragment {
        config.stealth.fragment = Some(mtu);
    }
    if let Some(ip_id) = &args.ip_id {
        config.stealth.ip_id = parse_ip_id(ip_id)?;
    }
    if let Some(source_port) = &args.source_port {
        config.stealth.source_port = parse_source_port(source_port)?;
    }
    if args.no_randomize {
        config.stealth.randomize_order = false;
    }
    if let Some(mode) = &args.promote {
        config.promotion = parse_promotion(mode)?;
    }
    if let Some(seed) = args.seed {
        config.seed = Some(seed);
    }
    if !args.wasm_dirs.is_empty() {
        config.scripts.wasm_modules = args.wasm_dirs.clone();
    }
    if !args.wasm_scripts.is_empty() {
        config.scripts.scripts = args.wasm_scripts.clone();
    }
    if let Some(jitter) = &args.jitter {
        config.stealth.jitter = Some(parse_duration(jitter)?);
    }
    if let Some(level) = args.mutate {
        if !cfg!(feature = "ai") {
            bail!(
                "--mutate requires the `ai` feature, which is not compiled into this build; \
                 re-run `cargo build --features ai` (runtime wiring is tracked in docs/roadmap.md)"
            );
        }
        config.ai.mutate_level = level;
    }
    if let Some(path) = &args.ai_policy {
        if !cfg!(feature = "ai") {
            bail!(
                "--ai-policy requires the `ai` feature, which is not compiled into this build; \
                 re-run `cargo build --features ai`"
            );
        }
        if !cfg!(feature = "onnx") {
            bail!(
                "--ai-policy requires the `onnx` feature (ONNX Runtime), which is not compiled \
                 into this build; re-run `cargo build --features onnx`"
            );
        }
        config.ai.policy = Some(path.clone());
    }
    if args.json {
        add_sink(&mut config.output.sinks, OutputSink::Json);
    }
    if !args.output.is_empty() {
        config.output.sinks.clear();
        for sink in &args.output {
            add_sink(&mut config.output.sinks, parse_sink(sink)?);
        }
    }
    if let Some(file) = &args.output_file {
        config.output.file = Some(file.clone());
    }
    if args.buffer {
        config.output.buffer = true;
    }
    if context.explain {
        config.explain = true;
    }
    config.privilege_ok = nosk_transport::is_privileged();
    if !args.exclude.is_empty() {
        let mut excluded = Vec::new();
        for spec in &args.exclude {
            let target = spec
                .parse::<TargetSpec>()
                .map_err(|err| anyhow!("invalid exclude target '{spec}': {err}"))?;
            excluded.push(target);
        }
        config
            .targets
            .retain(|target| !is_excluded(target, &excluded));
    }
    Ok(config)
}

fn is_excluded(target: &TargetSpec, excludes: &[TargetSpec]) -> bool {
    excludes.iter().any(|exclude| match (exclude, target) {
        (TargetSpec::Cidr(exclude_net), TargetSpec::Cidr(target_net)) => {
            exclude_net.contains(&target_net.network())
                && exclude_net.contains(&target_net.broadcast())
        }
        (TargetSpec::Cidr(exclude_net), TargetSpec::Range { start, end }) => {
            exclude_net.contains(start) && exclude_net.contains(end)
        }
        (TargetSpec::Hostname(exclude_host), TargetSpec::Hostname(target_host)) => {
            exclude_host.eq_ignore_ascii_case(target_host)
        }
        (TargetSpec::Ipv6Pattern(exclude_pattern), TargetSpec::Ipv6Pattern(pattern)) => {
            exclude_pattern == pattern
        }
        _ => false,
    })
}

fn add_sink(sinks: &mut Vec<OutputSink>, sink: OutputSink) {
    if !sinks.contains(&sink) {
        sinks.push(sink);
    }
}

/// Resolve the pack directory, falling back to the workspace copy in development.
fn resolve_pack_dir(context: &Context, config: &ScanConfig) -> PathBuf {
    if let Some(directory) = &context.packs_dir {
        return directory.clone();
    }
    if config.packs.directory.exists() {
        return config.packs.directory.clone();
    }
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs");
    if workspace.exists() {
        return workspace;
    }
    config.packs.directory.clone()
}

fn load_service_pack(context: &Context, directory: &Path) -> Result<Option<ServicePack>> {
    let loader = match PackLoader::new(directory, context.allow_unsigned) {
        Ok(loader) => loader,
        Err(err) => {
            warn!("{err}");
            return Ok(None);
        }
    };
    match loader.load_service() {
        Ok(pack) => Ok(Some(pack)),
        Err(err) => {
            warn!("service pack unavailable: {err}");
            Ok(None)
        }
    }
}

fn load_os_pack(context: &Context, directory: &Path) -> Result<Option<OsPack>> {
    let loader = match PackLoader::new(directory, context.allow_unsigned) {
        Ok(loader) => loader,
        Err(err) => {
            warn!("{err}");
            return Ok(None);
        }
    };
    match loader.load_os() {
        Ok(pack) => Ok(Some(pack)),
        Err(err) => {
            warn!("OS pack unavailable: {err}");
            Ok(None)
        }
    }
}

/// Run the active Nmap-style probe suite against promoted IPv4 hosts.
///
/// Requires raw sockets (root or `CAP_NET_RAW`); the caller checks availability
/// first and falls back to evidence-based matching otherwise.
async fn active_os_fingerprints(
    hosts: &mut [HostResult],
    pack: &OsPack,
    promoted: &HashSet<IpAddr>,
    config: &ScanConfig,
    timeout: Duration,
) -> Result<usize> {
    let all_interfaces = nosk_transport::interfaces()
        .map_err(|err| anyhow!("interface enumeration failed: {err}"))?;
    let interface = nosk_transport::select_interface(&all_interfaces, config.interface.as_deref())
        .map_err(|err| anyhow!("interface selection failed: {err}"))?;
    let mut matched = 0usize;
    for host in hosts.iter_mut() {
        if host.os.is_some() || !promoted.contains(&host.addr) || !host.addr.is_ipv4() {
            continue;
        }
        match fingerprint_host(
            &interface,
            match host.addr {
                std::net::IpAddr::V4(v4) => v4,
                std::net::IpAddr::V6(_) => continue,
            },
            pack,
            timeout,
        )
        .await
        {
            Ok(Some(os)) => {
                debug!(host = %host.addr, os = %os.name, "active OS fingerprint matched");
                host.os = Some(os);
                matched += 1;
            }
            Ok(None) => {}
            Err(err) => {
                warn!(host = %host.addr, error = %err, "active OS fingerprint failed");
                break;
            }
        }
    }
    Ok(matched)
}

fn apply_os_matches(hosts: &mut [HostResult], pack: &OsPack, promoted: &HashSet<IpAddr>) -> usize {
    let mut matched = 0usize;
    for host in hosts.iter_mut() {
        if host.os.is_some() || !promoted.contains(&host.addr) {
            continue;
        }
        let mut observations: Vec<(String, String)> = Vec::new();
        for port in &host.ports {
            if let Some(ttl) = port.evidence.parsed.ttl {
                observations.push(("TTL".to_string(), ttl.to_string()));
            }
            if let Some(window) = port.evidence.parsed.tcp_window {
                observations.push(("WINDOW".to_string(), window.to_string()));
            }
            if !observations.is_empty() {
                break;
            }
        }
        if observations.is_empty() {
            continue;
        }
        if let Some(os) = nosk_probes::match_os(pack, &observations) {
            host.os = Some(os);
            matched += 1;
        }
    }
    matched
}

async fn run_scan(context: &Context, args: &ScanArgs) -> Result<()> {
    if (!args.wasm_dirs.is_empty() || !args.wasm_scripts.is_empty()) && !cfg!(feature = "wasm") {
        bail!(
            "--wasm/--script require the `wasm` feature, which is not compiled into this build; \
             re-run `cargo build --features wasm`"
        );
    }
    if !args.enrich.is_empty() && !cfg!(feature = "enrich") {
        bail!(
            "--enrich requires the `enrich` feature, which is not compiled into this build; \
             re-run `cargo build --features enrich`"
        );
    }
    let config = build_config(context, args)?;
    config.validate().map_err(|err| anyhow!(err.to_string()))?;
    #[cfg(feature = "onnx")]
    if let Some(path) = &config.ai.policy {
        // Fail fast on an unusable model instead of loading it mid-scan.
        let policy = nosk_ai::OnnxPolicy::load(path)
            .map_err(|err| anyhow!("cannot load ONNX policy {}: {err}", path.display()))?;
        info!(
            model = %policy.model_path().display(),
            "ONNX probe policy loaded"
        );
    }
    if args.discovery_only {
        return run_discover(context, args).await;
    }
    let pack_dir = resolve_pack_dir(context, &config);
    let pack = load_service_pack(context, &pack_dir)?;
    let top_limit = config.ports.top_limit();
    if top_limit.is_some() && pack.is_none() {
        bail!(
            "top:N requires a signed service pack in {}; run `cargo xtask packs` or pass --packs-dir",
            pack_dir.display()
        );
    }
    let top_ports = pack
        .as_ref()
        .map(|pack| pack.top_ports(top_limit.unwrap_or(1000)))
        .unwrap_or_default();
    let wants_idle = config.techniques.contains(&ScanTechnique::Idle);
    #[cfg(feature = "wasm")]
    let wasm_probe = build_wasm_probe_provider(&config)?;
    #[cfg(feature = "wasm")]
    let provider = wasm_probe
        .as_ref()
        .map(|provider| provider as &dyn nosk_core::ProbePayloadProvider);
    #[cfg(not(feature = "wasm"))]
    let provider: Option<&dyn nosk_core::ProbePayloadProvider> = None;
    let mut outcome = match (args.zombie, wants_idle) {
        (Some(zombie), true) => nosk_core::run_idle(&config, zombie, &top_ports).await,
        (Some(_), false) => bail!("--zombie is only valid together with -s idle"),
        (None, true) => bail!(
            "-s idle requires --zombie <IPv4> (a host with a predictable IP-ID); \
             use --zombie to supply one"
        ),
        (None, false) => {
            nosk_core::run_with_top_ports_and_provider(&config, &top_ports, provider).await
        }
    }
    .map_err(|err| anyhow!(err.to_string()))?;
    outcome.meta.args = std::env::args().skip(1).collect::<Vec<_>>().join(" ");

    let promoted: HashSet<IpAddr> = outcome
        .promotions
        .iter()
        .map(|event| event.target)
        .collect();
    info!(
        promoted = promoted.len(),
        mode = ?config.promotion,
        "promotion phase complete"
    );
    let deep_enabled = config.promotion != PromotionMode::Never;
    if !deep_enabled && (!args.no_service_detect || args.os_detect) {
        warn!("promotion mode 'never': skipping the deep service/OS phase");
    }
    if deep_enabled && !args.no_service_detect {
        if let Some(pack) = &pack {
            let timeout = config
                .timing
                .max_rtt
                .clamp(Duration::from_millis(200), Duration::from_secs(5));
            let identified = detect_services_where(&mut outcome.hosts, pack, timeout, |address| {
                promoted.contains(&address)
            })
            .await;
            info!(identified, "service detection complete");
        } else {
            warn!("service detection skipped: no service pack loaded");
        }
    }
    if deep_enabled && args.os_detect {
        if let Some(os_pack) = load_os_pack(context, &pack_dir)? {
            let os_timeout = config
                .timing
                .max_rtt
                .clamp(Duration::from_millis(500), Duration::from_secs(3));
            let mut active = 0usize;
            if nosk_core::raw_available() {
                match active_os_fingerprints(
                    &mut outcome.hosts,
                    &os_pack,
                    &promoted,
                    &config,
                    os_timeout,
                )
                .await
                {
                    Ok(count) => active = count,
                    Err(err) => warn!(error = %err, "active OS fingerprinting unavailable"),
                }
            }
            let fallback = apply_os_matches(&mut outcome.hosts, &os_pack, &promoted);
            info!(active, fallback, "OS fingerprint matching complete");
            if active + fallback == 0 && !promoted.is_empty() {
                warn!(
                    "no OS signatures matched; privileged raw scans with open ports give the richest fingerprints"
                );
            }
        } else {
            warn!("OS detection skipped: no OS pack loaded");
        }
    }
    if !args.enrich.is_empty() {
        apply_enrichment(&mut outcome.hosts, args)?;
    }
    #[cfg(feature = "wasm")]
    if !config.scripts.scripts.is_empty() || !config.scripts.wasm_modules.is_empty() {
        apply_wasm_scripts(&mut outcome.hosts, &config)?;
    }
    #[cfg(not(feature = "wasm"))]
    if !config.scripts.scripts.is_empty() || !config.scripts.wasm_modules.is_empty() {
        bail!("WASM scripts require the `wasm` feature");
    }
    if !args.show_all_ports {
        retain_open_ports(&mut outcome.hosts);
    }
    emit_report(&config, &outcome, context.explain)?;
    Ok(())
}

/// A probe-payload provider backed by WASM probe-builder modules.
#[cfg(feature = "wasm")]
struct WasmProbeProvider {
    runtime: nosk_wasm::Runtime,
    modules: Vec<nosk_wasm::LoadedModule>,
}

#[cfg(feature = "wasm")]
impl nosk_core::ProbePayloadProvider for WasmProbeProvider {
    fn probe_override(
        &self,
        context: &nosk_core::ProbeOverrideContext,
    ) -> Option<nosk_core::ProbeOverride> {
        let input = nosk_wasm::ProbeContext {
            host: context.target.to_string(),
            port: context.port,
            proto: context.proto.name().to_string(),
            technique: context.technique.as_str().to_string(),
            attempt: context.attempt,
            args: std::collections::BTreeMap::new(),
        };
        for module in &self.modules {
            let Ok(builder) = self.runtime.probe_builder(module) else {
                continue;
            };
            match builder.build(&input) {
                Ok(Some(payload)) => {
                    return Some(nosk_core::ProbeOverride {
                        payload: payload.bytes,
                        tcp_flags: Some(payload.flags as u8),
                    })
                }
                Ok(None) => continue,
                Err(err) => {
                    debug!(module = module.name(), error = %err, "probe builder declined");
                }
            }
        }
        None
    }
}

/// Load configured probe-builder modules, if any are requested.
#[cfg(feature = "wasm")]
fn build_wasm_probe_provider(config: &ScanConfig) -> Result<Option<WasmProbeProvider>> {
    if config.scripts.wasm_modules.is_empty() && config.scripts.scripts.is_empty() {
        return Ok(None);
    }
    let runtime = if config.scripts.wasm_modules.is_empty() {
        nosk_wasm::Runtime::open_default()
            .map_err(|err| anyhow!("cannot open WASM runtime: {err}"))?
    } else {
        let mut runtime =
            nosk_wasm::Runtime::new().map_err(|err| anyhow!("cannot open WASM runtime: {err}"))?;
        for directory in &config.scripts.wasm_modules {
            runtime.load_dir(directory).map_err(|err| {
                anyhow!("cannot load scripts from {}: {err}", directory.display())
            })?;
        }
        runtime
    };
    let requested = &config.scripts.scripts;
    let mut modules = Vec::new();
    for name in runtime.names().map(ToString::to_string).collect::<Vec<_>>() {
        if !requested.is_empty() && !requested.iter().any(|wanted| wanted == &name) {
            continue;
        }
        let Ok(module) = runtime.get(&name) else {
            continue;
        };
        if module.kind() == nosk_wasm::ModuleKind::ProbeBuilder && module.overrides_builtins() {
            modules.push(module);
        }
    }
    if modules.is_empty() {
        Ok(None)
    } else {
        info!(probe_builders = modules.len(), "WASM probe builders active");
        Ok(Some(WasmProbeProvider { runtime, modules }))
    }
}

/// Run configured WASM detectors and transformers over the deep-phase results.
#[cfg(feature = "wasm")]
fn apply_wasm_scripts(hosts: &mut [HostResult], config: &ScanConfig) -> Result<()> {
    let runtime = if config.scripts.wasm_modules.is_empty() {
        nosk_wasm::Runtime::open_default()
            .map_err(|err| anyhow!("cannot open WASM runtime: {err}"))?
    } else {
        let mut runtime =
            nosk_wasm::Runtime::new().map_err(|err| anyhow!("cannot open WASM runtime: {err}"))?;
        for directory in &config.scripts.wasm_modules {
            let loaded = runtime.load_dir(directory).map_err(|err| {
                anyhow!("cannot load scripts from {}: {err}", directory.display())
            })?;
            debug!(dir = %directory.display(), loaded, "WASM modules loaded");
        }
        runtime
    };

    let requested = &config.scripts.scripts;
    let selected: Vec<String> = runtime
        .names()
        .filter(|name| requested.is_empty() || requested.iter().any(|wanted| wanted == name))
        .map(ToString::to_string)
        .collect();
    if selected.is_empty() && !requested.is_empty() {
        bail!(
            "no matching WASM modules for {:?}; available: {:?}",
            requested,
            runtime.names().collect::<Vec<_>>()
        );
    }
    for missing in requested.iter().filter(|name| !selected.contains(name)) {
        warn!(module = %missing, "requested WASM module not found");
    }

    let mut detections = 0usize;
    let mut transforms = 0usize;
    for name in &selected {
        let module = runtime
            .get(name)
            .map_err(|err| anyhow!("cannot load module '{name}': {err}"))?;
        match module.kind() {
            nosk_wasm::ModuleKind::Detector => {
                let detector = runtime
                    .detector(&module)
                    .map_err(|err| anyhow!("cannot bind detector '{name}': {err}"))?;
                for host in hosts.iter_mut() {
                    for port in &host.ports {
                        let findings = detector
                            .detect(host.addr, port)
                            .map_err(|err| anyhow!("detector '{name}' failed: {err}"))?;
                        detections += findings.len();
                        host.scripts.extend(findings);
                    }
                }
            }
            nosk_wasm::ModuleKind::Transformer => {
                let transformer = runtime
                    .transformer(&module)
                    .map_err(|err| anyhow!("cannot bind transformer '{name}': {err}"))?;
                for host in hosts.iter_mut() {
                    *host = transformer
                        .transform(host)
                        .map_err(|err| anyhow!("transformer '{name}' failed: {err}"))?;
                    transforms += 1;
                }
            }
            nosk_wasm::ModuleKind::ProbeBuilder => {
                debug!(module = %name, "probe builder modules are used by --script run, not the post-scan phase");
            }
        }
    }
    info!(
        modules = selected.len(),
        detections, transforms, "WASM scripts applied"
    );
    Ok(())
}

/// Run the requested enrichment providers over the finished host results.
#[cfg(feature = "enrich")]
fn apply_enrichment(hosts: &mut [HostResult], args: &ScanArgs) -> Result<()> {
    use nosk_enrich::{EnrichOptions, Provider};
    let mut providers = Vec::new();
    for name in &args.enrich {
        if name.eq_ignore_ascii_case("all") {
            providers.extend([Provider::Shodan, Provider::Osv, Provider::Vulners]);
        } else {
            let provider = Provider::from_name(name)
                .ok_or_else(|| anyhow!("unknown enrichment provider '{name}'"))?;
            providers.push(provider);
        }
    }
    let options = EnrichOptions {
        providers,
        rate_limit: args.enrich_rate.unwrap_or(1.0),
        timeout: Duration::from_secs(10),
    };
    let report = nosk_enrich::enrich_hosts(hosts, &options)
        .map_err(|err| anyhow!("enrichment failed: {err}"))?;
    info!(
        requests = report.requests,
        enriched_hosts = report.enriched_hosts,
        errors = report.errors.len(),
        "enrichment complete"
    );
    for error in &report.errors {
        warn!(%error, "enrichment provider error");
    }
    Ok(())
}

#[cfg(not(feature = "enrich"))]
fn apply_enrichment(_hosts: &mut [HostResult], _args: &ScanArgs) -> Result<()> {
    bail!(
        "enrichment requires the `enrich` feature, which is not compiled into this build; \
         re-run `cargo build --features enrich`"
    )
}

/// Remove closed and filtered port results from every host.
///
/// Reports default to this view so a scan of a large port range does not bury
/// the open ports under hundreds of `closed` or `filtered` lines. Pass
/// `--show-all-ports` to keep every probed state.
pub fn retain_open_ports(hosts: &mut [HostResult]) {
    for host in hosts {
        host.ports.retain(|port| port.state == PortState::Open);
    }
}

async fn run_discover(context: &Context, args: &ScanArgs) -> Result<()> {
    let mut config = build_config(context, args)?;
    if config.discovery.mode == DiscoveryMode::None {
        config.discovery.mode = DiscoveryMode::Tcp;
    }
    config.validate().map_err(|err| anyhow!(err.to_string()))?;
    let hosts = nosk_core::discover_hosts(&config)
        .await
        .map_err(|err| anyhow!(err.to_string()))?;
    let mut stdout = std::io::stdout().lock();
    if config.output.sinks.contains(&OutputSink::Json) {
        let document = json!({
            "hosts": hosts
                .iter()
                .map(|host| {
                    let mut entry = json!({
                        "addr": host.addr.to_string(),
                        "state": "up",
                    });
                    if let Some(mac) = host.mac {
                        entry["mac"] = json!(mac.to_string());
                    }
                    entry
                })
                .collect::<Vec<_>>(),
        });
        writeln!(stdout, "{}", serde_json::to_string_pretty(&document)?)?;
    } else {
        writeln!(stdout, "Nosk discovery report")?;
        for host in &hosts {
            match host.mac {
                Some(mac) => writeln!(stdout, "Host {} is up (MAC {})", host.addr, mac)?,
                None => writeln!(stdout, "Host {} is up", host.addr)?,
            }
        }
        writeln!(stdout, "{} host(s) up", hosts.len())?;
    }
    Ok(())
}

fn emit_report(config: &ScanConfig, outcome: &ScanOutcome, explain: bool) -> Result<()> {
    let report = nosk_report::Report {
        meta: &outcome.meta,
        summary: &outcome.summary,
        hosts: &outcome.hosts,
        explain: explain || config.explain,
    };
    match &config.output.file {
        Some(path) => {
            let mut file = std::fs::File::create(path)
                .with_context(|| format!("cannot create {}", path.display()))?;
            if config.output.buffer {
                nosk_report::write_all(&report, &config.output.sinks, &mut file)
                    .map_err(|err| anyhow!(err.to_string()))?;
            } else {
                nosk_report::write_streaming(&report, &config.output.sinks, &mut file)
                    .map_err(|err| anyhow!(err.to_string()))?;
            }
            file.flush()?;
            info!(path = %path.display(), "report written");
        }
        None => {
            let mut stdout = std::io::stdout().lock();
            if config.output.buffer {
                nosk_report::write_all(&report, &config.output.sinks, &mut stdout)
                    .map_err(|err| anyhow!(err.to_string()))?;
            } else {
                nosk_report::write_streaming(&report, &config.output.sinks, &mut stdout)
                    .map_err(|err| anyhow!(err.to_string()))?;
            }
            stdout.flush()?;
        }
    }
    Ok(())
}

fn run_packs(context: &Context, args: PacksArgs) -> Result<()> {
    let directory = context
        .packs_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from("packs"));
    match args.command {
        PacksCommand::List => {
            let mut stdout = std::io::stdout().lock();
            writeln!(stdout, "Packs in {}", directory.display())?;
            for path in pack_files(&directory)? {
                let bytes = std::fs::read(&path)
                    .with_context(|| format!("cannot read {}", path.display()))?;
                match decode_container(&bytes) {
                    Ok((header, body)) => {
                        writeln!(
                            stdout,
                            "{:<28} kind={:<10} version={:<12} bytes={} sha256={}",
                            path.file_name()
                                .and_then(|name| name.to_str())
                                .unwrap_or("?"),
                            header.kind,
                            header.version,
                            body.len(),
                            header.body_sha256
                        )?;
                    }
                    Err(err) => writeln!(stdout, "{:<28} INVALID: {err}", path.display())?,
                }
            }
            Ok(())
        }
        PacksCommand::Verify { files } => {
            let loader = PackLoader::new(&directory, context.allow_unsigned)
                .map_err(|err| anyhow!(err.to_string()))?;
            let files = if files.is_empty() {
                pack_files(&directory)?
            } else {
                files
            };
            let mut failures = 0usize;
            for path in &files {
                match loader.verify_file(path) {
                    Ok(header) => {
                        info!(file = %path.display(), kind = %header.kind, "signature verified");
                        println!("verified {} ({})", path.display(), header.kind);
                    }
                    Err(err) => {
                        failures += 1;
                        eprintln!("failed {}: {err}", path.display());
                    }
                }
            }
            if failures > 0 {
                bail!("{failures} pack(s) failed verification");
            }
            Ok(())
        }
        PacksCommand::Show { file } => {
            let bytes =
                std::fs::read(&file).with_context(|| format!("cannot read {}", file.display()))?;
            let (header, body) =
                decode_container(&bytes).map_err(|err| anyhow!(err.to_string()))?;
            let document = json!({
                "format": header.format,
                "kind": header.kind,
                "version": header.version,
                "signature": header.signature,
                "body_sha256": header.body_sha256,
                "body_bytes": body.len(),
            });
            println!("{}", serde_json::to_string_pretty(&document)?);
            Ok(())
        }
        PacksCommand::Keygen { directory: target } => {
            let directory = target.unwrap_or(directory);
            std::fs::create_dir_all(&directory)
                .with_context(|| format!("cannot create {}", directory.display()))?;
            let mut seed = [0u8; 32];
            use rand::RngCore;
            rand::rngs::OsRng.fill_bytes(&mut seed);
            let key = nosk_packs::signing_key_from_seed(&seed);
            let manifest = format!(
                "# noskscan pack manifest\n[keys]\ndefault = \"{}\"\n",
                nosk_packs::public_key_hex(&key)
            );
            let path = directory.join("manifest.toml");
            std::fs::write(&path, manifest)
                .with_context(|| format!("cannot write {}", path.display()))?;
            println!("wrote signing manifest {}", path.display());
            println!("private seed (store securely): {}", hex(&seed));
            Ok(())
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn pack_files(directory: &Path) -> Result<Vec<PathBuf>> {
    let entries = std::fs::read_dir(directory)
        .with_context(|| format!("cannot read pack directory {}", directory.display()))?;
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) == Some("nosk") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

async fn run_tga(context: &Context, args: TgaArgs) -> Result<()> {
    let prefix: Ipv6Net = args
        .prefix
        .parse()
        .with_context(|| format!("invalid IPv6 prefix '{}'", args.prefix))?;
    let mut seeds: Vec<Ipv6Addr> = args
        .seeds
        .iter()
        .map(|seed| {
            seed.parse::<Ipv6Addr>()
                .with_context(|| format!("invalid IPv6 seed '{seed}'"))
        })
        .collect::<Result<Vec<_>>>()?;
    if let Some(path) = &args.seeds_file {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read seeds file {}", path.display()))?;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            seeds.push(
                line.parse::<Ipv6Addr>()
                    .with_context(|| format!("invalid IPv6 seed '{line}'"))?,
            );
        }
    }
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(1);
    let mut plugin = plugin_for(&args.algorithm, seed).map_err(|err| anyhow!(err.to_string()))?;
    plugin
        .init(&TgaSeed {
            prefix,
            seeds: seeds.clone(),
            region: None,
        })
        .map_err(|err| anyhow!(err.to_string()))?;
    let generated = plugin.next_batch(args.count);
    {
        let mut stdout = std::io::stdout().lock();
        for address in &generated {
            writeln!(stdout, "{address}")?;
        }
    }
    if args.scan && !generated.is_empty() {
        let ports = args.ports.unwrap_or_else(|| "top:100".to_string());
        let scan_args = ScanArgs {
            targets: generated.iter().map(ToString::to_string).collect(),
            ports: Some(ports),
            timing: args.timing,
            no_service_detect: true,
            ..ScanArgs::default()
        };
        run_scan(context, &scan_args).await?;
    }
    Ok(())
}

#[cfg(feature = "wasm")]
async fn run_script(args: ScriptArgs) -> Result<()> {
    use nosk_common::{PortState, Protocol};
    use nosk_core::{ParsedPacket, PortResult, Provenance, ResponseEvidence};
    use std::collections::BTreeMap;

    let runtime = nosk_wasm::Runtime::open_default()
        .map_err(|err| anyhow!("cannot open WASM runtime: {err}"))?;
    match args.command {
        ScriptCommand::List => {
            println!("WASM script API version {}", nosk_wasm::API_VERSION);
            println!("runtime: {}", runtime.runtime_name());
            let names: Vec<&str> = runtime.names().collect();
            if names.is_empty() {
                println!("no modules registered (set NOSK_SCRIPT_DIR or pass a scan --wasm DIR)");
            } else {
                for name in names {
                    if let Ok(module) = runtime.get(name) {
                        println!(
                            "  {name} [{}] priority={}{}",
                            module.kind(),
                            module.priority(),
                            if module.overrides_builtins() {
                                " (overrides built-ins)"
                            } else {
                                ""
                            }
                        );
                    }
                }
            }
            Ok(())
        }
        ScriptCommand::Run { name, host, port } => {
            let address: IpAddr = host
                .parse()
                .with_context(|| format!("invalid host '{host}'"))?;
            let module = runtime
                .get(&name)
                .map_err(|err| anyhow!("cannot load module '{name}': {err}"))?;
            match module.kind() {
                nosk_wasm::ModuleKind::Detector => {
                    let parsed =
                        ParsedPacket::synthetic(std::net::SocketAddr::new(address, port), 0);
                    let result = PortResult {
                        port,
                        proto: Protocol::Tcp,
                        state: PortState::Open,
                        service: None,
                        rtt: None,
                        evidence: ResponseEvidence::new(&parsed, "script.manual", Duration::ZERO),
                        provenance: Provenance::Active {
                            backend: "script".into(),
                            technique: "manual".into(),
                            shard: 0,
                        },
                    };
                    let findings = runtime
                        .detector(&module)
                        .map_err(|err| anyhow!("cannot bind detector: {err}"))?
                        .detect(address, &result)
                        .map_err(|err| anyhow!("detector failed: {err}"))?;
                    for finding in findings {
                        println!("{} [{}] {}", finding.name, finding.kind, finding.output);
                    }
                }
                nosk_wasm::ModuleKind::Transformer => {
                    let host_result = HostResult::new(address, HostState::Up);
                    let transformed = runtime
                        .transformer(&module)
                        .map_err(|err| anyhow!("cannot bind transformer: {err}"))?
                        .transform(&host_result)
                        .map_err(|err| anyhow!("transformer failed: {err}"))?;
                    println!(
                        "transformed {} (hostname={:?})",
                        transformed.addr, transformed.hostname
                    );
                }
                nosk_wasm::ModuleKind::ProbeBuilder => {
                    let context = nosk_wasm::ProbeContext {
                        host: host.clone(),
                        port,
                        proto: "tcp".into(),
                        technique: "syn".into(),
                        attempt: 1,
                        args: BTreeMap::new(),
                    };
                    let payload = runtime
                        .probe_builder(&module)
                        .map_err(|err| anyhow!("cannot bind probe builder: {err}"))?
                        .build(&context)
                        .map_err(|err| anyhow!("probe builder failed: {err}"))?;
                    match payload {
                        Some(payload) => println!(
                            "payload: {} bytes, flags=0x{:02x}, hex={}",
                            payload.bytes.len(),
                            payload.flags,
                            hex(&payload.bytes)
                        ),
                        None => {
                            println!("probe builder declined; the built-in probe would be used")
                        }
                    }
                }
            }
            Ok(())
        }
    }
}

#[cfg(not(feature = "wasm"))]
async fn run_script(_args: ScriptArgs) -> Result<()> {
    bail!(
        "WASM scripting is not compiled into this build (re-run `cargo build --features wasm`); \
         the runtime is tracked in docs/roadmap.md as a 0.4.0 feature"
    )
}

fn run_explain(args: ExplainArgs) -> Result<()> {
    let mut input: Box<dyn BufRead> = if args.file.as_os_str() == "-" {
        Box::new(std::io::BufReader::new(std::io::stdin()))
    } else {
        let file = std::fs::File::open(&args.file)
            .with_context(|| format!("cannot open {}", args.file.display()))?;
        Box::new(std::io::BufReader::new(file))
    };
    let mut line = String::new();
    let mut matched = 0usize;
    let mut stdout = std::io::stdout().lock();
    loop {
        line.clear();
        if input.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let value: serde_json::Value =
            serde_json::from_str(trimmed).context("invalid JSON-lines record")?;
        let host = value
            .get("host")
            .and_then(|host| host.get("addr"))
            .and_then(|addr| addr.as_str());
        if let Some(filter) = &args.host {
            if host != Some(filter.as_str()) {
                continue;
            }
        }
        if let Some(port) = args.port {
            let present = value
                .get("host")
                .and_then(|host| host.get("ports"))
                .and_then(|ports| ports.as_array())
                .map(|ports| {
                    ports.iter().any(|entry| {
                        entry.get("port").and_then(|value| value.as_u64()) == Some(u64::from(port))
                    })
                })
                .unwrap_or(false);
            if !present {
                continue;
            }
        }
        writeln!(stdout, "{}", serde_json::to_string_pretty(&value)?)?;
        matched += 1;
    }
    if matched == 0 {
        eprintln!("nosk: no matching records");
    }
    Ok(())
}

/// Build a result for a host that was discovered but had no open ports.
///
/// Exposed for integration tests that want to exercise report sinks without a
/// live network.
pub fn synthetic_host(address: IpAddr, ports: Vec<PortResult>) -> HostResult {
    let mut host = HostResult::new(address, HostState::Up);
    for port in ports {
        host.upsert_port(port);
    }
    host
}

/// A convenience wrapper used by tests to run a scan through the same code path
/// as the CLI without touching process-global arguments.
pub async fn scan_with(config: ScanConfig) -> Result<ScanOutcome> {
    config.validate().map_err(|err| anyhow!(err.to_string()))?;
    nosk_core::run(&config)
        .await
        .map_err(|err: Error| anyhow!(err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_nmap_style_flags() {
        let args = normalize_args(
            ["nosk", "-sS", "-Pn", "-T4", "-p80,443", "127.0.0.1"]
                .into_iter()
                .map(str::to_string)
                .collect(),
        );
        assert!(args.contains(&"--technique=syn".to_string()));
        assert!(args.contains(&"--skip-discovery".to_string()));
        assert!(args.contains(&"--timing=4".to_string()));
        assert!(args.contains(&"127.0.0.1".to_string()));
        assert!(args.contains(&"-p80,443".to_string()));
    }

    #[test]
    fn normalizes_output_flags_with_path() {
        let args = normalize_args(
            ["nosk", "-oX", "scan.xml", "127.0.0.1"]
                .into_iter()
                .map(str::to_string)
                .collect(),
        );
        assert!(args.contains(&"--output=xml".to_string()));
        assert!(args.contains(&"--output-file=scan.xml".to_string()));
    }

    #[test]
    fn normalizes_output_to_stdout_as_dash() {
        let cases: [&[&str]; 2] = [&["-oX", "-"], &["-oX-"]];
        for case in cases {
            let mut raw = vec!["nosk"];
            raw.extend_from_slice(case);
            raw.push("127.0.0.1");
            let args = normalize_args(raw.into_iter().map(str::to_string).collect());
            assert!(
                args.contains(&"--output=xml".to_string()),
                "case {case:?}: {args:?}"
            );
            assert!(
                !args.iter().any(|arg| arg == "-"),
                "stdout dash leaked into targets for {case:?}: {args:?}"
            );
            assert!(
                !args.iter().any(|arg| arg.starts_with("--output-file")),
                "stdout dash became a file for {case:?}: {args:?}"
            );
        }
    }

    #[test]
    fn normalizes_nmap_service_and_os_flags() {
        let args = normalize_args(
            ["nosk", "-sV", "-O", "127.0.0.1"]
                .into_iter()
                .map(str::to_string)
                .collect(),
        );
        assert!(args.contains(&"--service-detect".to_string()));
        assert!(args.contains(&"--os".to_string()));
        assert!(args.contains(&"127.0.0.1".to_string()));
    }

    #[test]
    fn parses_source_port_forms() {
        assert_eq!(
            parse_source_port("random").expect("random"),
            SourcePortStrategy::Random
        );
        assert_eq!(
            parse_source_port("40000").expect("fixed"),
            SourcePortStrategy::Fixed(40000)
        );
        assert_eq!(
            parse_source_port("40000-41000").expect("range"),
            SourcePortStrategy::Range(40000, 41000)
        );
        assert!(parse_source_port("10-1").is_err());
    }

    #[test]
    fn cli_parses_scan_subcommand() {
        let cli = Cli::try_parse_from([
            "nosk",
            "--packs-dir",
            "packs",
            "scan",
            "127.0.0.1",
            "-p",
            "80",
            "-s",
            "connect",
        ])
        .expect("parse");
        match cli.command {
            Command::Scan(args) => {
                assert_eq!(args.targets, vec!["127.0.0.1"]);
                assert_eq!(args.ports.as_deref(), Some("80"));
                assert_eq!(args.techniques, vec!["connect"]);
                assert!(!args.show_all_ports, "open-only output is the default");
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn open_port_filter_removes_closed_and_filtered_ports() {
        let mut host = HostResult::new("127.0.0.1".parse().expect("ip"), HostState::Up);
        let destination = "127.0.0.1:80".parse().expect("socket address");
        let parsed = nosk_core::ParsedPacket::synthetic(destination, 0);
        for (port, state) in [
            (22, PortState::Closed),
            (80, PortState::Open),
            (443, PortState::Filtered),
        ] {
            host.upsert_port(PortResult {
                port,
                proto: nosk_common::Protocol::Tcp,
                state,
                service: None,
                rtt: None,
                evidence: nosk_core::ResponseEvidence::new(&parsed, "test", Duration::ZERO),
                provenance: nosk_core::Provenance::Active {
                    backend: "async".into(),
                    technique: "connect".into(),
                    shard: 0,
                },
            });
        }
        retain_open_ports(std::slice::from_mut(&mut host));
        assert_eq!(host.ports.len(), 1);
        assert_eq!(host.ports[0].port, 80);
    }

    #[test]
    fn show_all_ports_flag_is_accepted() {
        let cli =
            Cli::try_parse_from(["nosk", "scan", "127.0.0.1", "--show-all-ports", "-p", "80"])
                .expect("parse");
        match cli.command {
            Command::Scan(args) => assert!(args.show_all_ports),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn cli_parses_packs_subcommands() {
        let cli = Cli::try_parse_from(["nosk", "packs", "list"]).expect("parse");
        assert!(matches!(
            cli.command,
            Command::Packs(PacksArgs {
                command: PacksCommand::List
            })
        ));
    }

    #[test]
    fn config_build_applies_flags() {
        let context = Context {
            packs_dir: None,
            allow_unsigned: false,
            explain: false,
            base: ScanConfig::default(),
        };
        let args = ScanArgs {
            targets: vec!["127.0.0.1".into()],
            ports: Some("22,80".into()),
            techniques: vec!["connect".into()],
            timing: Some(4),
            no_randomize: true,
            ..ScanArgs::default()
        };
        let config = build_config(&context, &args).expect("config");
        assert_eq!(config.targets.len(), 1);
        assert_eq!(config.techniques, vec![ScanTechnique::Connect]);
        assert_eq!(config.timing.parallelism, 256);
        assert!(!config.stealth.randomize_order);
    }

    /// Every user-visible flag must have a documented consumer.
    ///
    /// This test is the guardrail against inert flags: adding a flag without a
    /// consumption site makes the test fail, so the choice is explicit — wire
    /// it through, or remove it from the CLI. `--decoy`/`--decoy-ratio` were
    /// removed in 0.1.1 rather than left inert; the test pins that decision.
    #[test]
    fn every_cli_flag_has_a_consumer() {
        const CONSUMERS: &[(&str, &str)] = &[
            ("--config", "load_base_config"),
            ("--packs-dir", "pack loader"),
            ("--allow-unsigned-packs", "pack loader signature gate"),
            ("--explain", "config.explain -> report sinks"),
            ("--verbose", "logging::init"),
            ("--quiet", "logging::init"),
            ("--no-color", "logging::init"),
            ("--ports", "ScanConfig.ports / top:N expansion"),
            ("--fast", "ScanConfig.ports"),
            ("--top", "ScanConfig.ports / service pack"),
            ("--technique", "ScanConfig.techniques -> engine dispatch"),
            ("--timing", "TimingProfile::for_template"),
            ("--skip-discovery", "ScanConfig.discovery.mode"),
            ("--discovery", "ScanConfig.discovery.mode"),
            ("--discovery-ports", "ScanConfig.discovery.tcp_ports"),
            ("--discovery-only", "run_discover"),
            ("--transport", "ScanConfig.transport -> backend selection"),
            ("--interface", "interface selection"),
            ("--max-rate", "token bucket"),
            ("--min-rate", "AIMD controller"),
            ("--parallelism", "engine concurrency"),
            ("--retries", "probe retry budget"),
            ("--scan-delay", "DelaySampler"),
            ("--host-timeout", "probe_timeout"),
            ("--no-adaptive", "AIMD controller"),
            ("--ttl", "raw IP header ttl_override"),
            ("--tos", "raw IP header tos (validated config)"),
            ("--fragment", "raw IP fragmentation"),
            ("--ip-id", "raw IP identification strategy"),
            ("--source-port", "raw probe source port"),
            ("--no-randomize", "permutation ordering"),
            (
                "--seed",
                "permutation/sampler seed (scan) and TGA seed (tga)",
            ),
            ("--jitter", "DelaySampler"),
            ("--service-detect", "detection gate (default-on; -sV alias)"),
            ("--no-service-detect", "detection gate"),
            ("--show-all-ports", "retain_open_ports"),
            ("--promote", "promotion policy -> deep-phase gating"),
            ("--os", "OS signature matching"),
            ("--mutate", "AI feature gate + config.ai (runtime 0.4.0)"),
            ("--ai-policy", "AI feature gate + config.ai (runtime 0.4.0)"),
            ("--output", "sink selection"),
            ("--output-file", "report writer"),
            ("--buffer", "buffered vs streaming report sinks"),
            (
                "--enrich",
                "post-scan enrichment providers (enrich feature)",
            ),
            ("--enrich-rate", "enrichment request rate limiter"),
            ("--zombie", "idle scan zombie host -> run_idle"),
            ("--wasm", "WASM script directory (wasm feature)"),
            (
                "--script",
                "named WASM modules applied after the deep phase",
            ),
            ("--json", "sink selection"),
            ("--exclude", "target exclusion"),
            ("--algorithm", "TGA plugin selection"),
            ("--count", "TGA batch size"),
            ("--seeds-file", "TGA seed loading"),
            ("--scan", "TGA scan mode"),
            ("--dir", "pack keygen directory"),
            ("--host", "explain filter"),
            ("--port", "explain filter"),
        ];
        use clap::CommandFactory;
        let mut flags = std::collections::BTreeSet::new();
        collect_long_flags(&Cli::command(), &mut flags);
        let expected: std::collections::BTreeSet<String> = CONSUMERS
            .iter()
            .map(|(flag, _)| (*flag).to_string())
            .collect();
        assert_eq!(
            flags, expected,
            "CLI flags and consumer table diverged; every flag needs a consumer"
        );
        assert!(
            !flags.contains("--decoy"),
            "--decoy must not exist while inert"
        );
        assert!(
            !flags.contains("--decoy-ratio"),
            "--decoy-ratio must not exist while inert"
        );
        for (flag, consumer) in CONSUMERS {
            assert!(!consumer.is_empty(), "{flag} needs a documented consumer");
        }
    }

    fn collect_long_flags(
        command: &clap::Command,
        output: &mut std::collections::BTreeSet<String>,
    ) {
        for argument in command.get_arguments() {
            if let Some(long) = argument.get_long() {
                output.insert(format!("--{long}"));
            }
        }
        for subcommand in command.get_subcommands() {
            collect_long_flags(subcommand, output);
        }
    }
}
