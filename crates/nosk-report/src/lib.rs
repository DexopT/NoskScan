//! Report sinks: normal, XML, JSON-lines, CSV, SARIF, and grepable output.
//!
//! Every sink receives the same [`Report`] view of a scan. Sinks never mutate
//! results and never hide a port state: filtered, open|filtered, and unfiltered
//! are all printed.

#![deny(missing_docs)]

use std::fmt::Write as _;
use std::net::IpAddr;
use std::time::Duration;

use nosk_common::{OutputSink, PortState, Result};
use nosk_core::{HostResult, PortResult, ScanMeta, ScanSummary};
use serde_json::json;

/// A borrowed view of a finished scan.
pub struct Report<'a> {
    /// Scan metadata.
    pub meta: &'a ScanMeta,
    /// Scan summary.
    pub summary: &'a ScanSummary,
    /// Host results.
    pub hosts: &'a [HostResult],
    /// Include provenance and evidence in human-readable sinks.
    pub explain: bool,
}

/// Render a report to a string using one sink.
pub fn render(report: &Report<'_>, sink: OutputSink) -> Result<String> {
    match sink {
        OutputSink::Normal => Ok(render_normal(report)),
        OutputSink::Xml => Ok(render_xml(report)),
        OutputSink::Json => render_jsonl(report),
        OutputSink::Csv => Ok(render_csv(report)),
        OutputSink::Sarif => render_sarif(report),
        OutputSink::Grep => Ok(render_grep(report)),
    }
}

/// Render every requested sink to one writer, in order.
pub fn write_all<W: std::io::Write>(
    report: &Report<'_>,
    sinks: &[OutputSink],
    writer: &mut W,
) -> Result<()> {
    for (index, sink) in sinks.iter().enumerate() {
        if index > 0 {
            writer.write_all(b"\n")?;
        }
        let rendered = render(report, *sink)?;
        writer.write_all(rendered.as_bytes())?;
    }
    Ok(())
}

fn format_duration(duration: Duration) -> String {
    if duration.as_secs() >= 1 {
        format!("{:.2}s", duration.as_secs_f64())
    } else {
        format!("{}ms", duration.as_millis())
    }
}

fn service_line(port: &PortResult) -> String {
    match &port.service {
        Some(service) => {
            let mut text = service.name.clone();
            if let Some(product) = &service.product {
                let _ = write!(text, " {product}");
            }
            if let Some(version) = &service.version {
                let _ = write!(text, " {version}");
            }
            text
        }
        None => String::new(),
    }
}

fn render_normal(report: &Report<'_>) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Starting noskscan {} ({}) at {}",
        env!("CARGO_PKG_VERSION"),
        report.meta.backend,
        report
            .meta
            .started
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default()
    );
    for host in report.hosts {
        let _ = writeln!(out, "\nNosk scan report for {}", host.addr);
        if let Some(hostname) = &host.hostname {
            let _ = writeln!(out, "Hostname: {hostname}");
        }
        if let Some(mac) = &host.mac {
            let _ = writeln!(out, "MAC Address: {mac}");
        }
        if let Some(os) = &host.os {
            let _ = writeln!(out, "OS: {} ({}% accuracy)", os.name, os.accuracy);
        }
        let open_ports = host.open_ports().count();
        let _ = writeln!(
            out,
            "Host is {} ({} open port{})",
            host.state.as_str().to_uppercase(),
            open_ports,
            if open_ports == 1 { "" } else { "s" }
        );
        for port in &host.ports {
            let service = service_line(port);
            let rtt = port
                .rtt
                .map(|rtt| format!(" ({})", format_duration(rtt)))
                .unwrap_or_default();
            if service.is_empty() {
                let _ = writeln!(
                    out,
                    "{}/{}  {:<13}{}",
                    port.port,
                    port.proto,
                    port.state.as_str(),
                    rtt
                );
            } else {
                let _ = writeln!(
                    out,
                    "{}/{}  {:<13}{}  {}",
                    port.port,
                    port.proto,
                    port.state.as_str(),
                    service,
                    rtt.trim()
                );
            }
            if report.explain {
                let evidence = &port.evidence;
                let _ = writeln!(
                    out,
                    "  matched_on={} rtt={} evidence={} provenance={:?}",
                    evidence.matched_on,
                    format_duration(evidence.rtt),
                    evidence.kind.label(),
                    port.provenance
                );
            }
        }
        for finding in &host.scripts {
            let _ = writeln!(
                out,
                "| {} [{}] {}",
                finding.name, finding.kind, finding.output
            );
        }
    }
    let _ = writeln!(
        out,
        "\nNosk done: {} host{} up, {} open port{}, {} down in {}",
        report.summary.hosts_up,
        if report.summary.hosts_up == 1 {
            ""
        } else {
            "s"
        },
        report.summary.open_ports,
        if report.summary.open_ports == 1 {
            ""
        } else {
            "s"
        },
        report.summary.hosts_down,
        format_duration(report.summary.elapsed)
    );
    out
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn render_xml(report: &Report<'_>) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    let _ = writeln!(
        out,
        "<nmaprun scanner=\"nmap\" version=\"{}\" xmloutputversion=\"1.05\" args=\"{}\" start=\"{}\">",
        env!("CARGO_PKG_VERSION"),
        xml_escape(&report.meta.args),
        report
            .meta
            .started
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default()
    );
    // The Nmap DTD requires these elements even for an empty report.
    let _ = writeln!(out, "  <verbose level=\"0\"/>");
    let _ = writeln!(out, "  <debugging level=\"0\"/>");
    for host in report.hosts {
        let _ = writeln!(out, "  <host>");
        let _ = writeln!(
            out,
            "    <status state=\"{}\" reason=\"{}\" reason_ttl=\"0\"/>",
            host.state.as_str(),
            if host.state.as_str() == "up" {
                "echo-reply"
            } else {
                "no-response"
            }
        );
        let (addr, addr_type) = match host.addr {
            IpAddr::V4(_) => (host.addr.to_string(), "ipv4"),
            IpAddr::V6(_) => (host.addr.to_string(), "ipv6"),
        };
        let _ = writeln!(
            out,
            "    <address addr=\"{}\" addrtype=\"{}\"/>",
            xml_escape(&addr),
            addr_type
        );
        if let Some(mac) = &host.mac {
            let _ = writeln!(
                out,
                "    <address addr=\"{}\" addrtype=\"mac\"/>",
                xml_escape(&mac.to_string())
            );
        }
        if let Some(hostname) = &host.hostname {
            let _ = writeln!(
                out,
                "    <hostnames><hostname name=\"{}\"/></hostnames>",
                xml_escape(hostname)
            );
        }
        let _ = writeln!(out, "    <ports>");
        for port in &host.ports {
            let _ = writeln!(
                out,
                "      <port protocol=\"{}\" portid=\"{}\"><state state=\"{}\" reason=\"{}\" reason_ttl=\"0\"/>",
                xml_protocol(port.proto),
                port.port,
                port.state.as_str(),
                xml_escape(&port.evidence.matched_on)
            );
            match &port.service {
                Some(service) => {
                    let mut attributes = format!(" name=\"{}\"", xml_escape(&service.name));
                    if let Some(product) = &service.product {
                        attributes.push_str(&format!(" product=\"{}\"", xml_escape(product)));
                    }
                    if let Some(version) = &service.version {
                        attributes.push_str(&format!(" version=\"{}\"", xml_escape(version)));
                    }
                    if service.cpe.is_empty() {
                        let _ = writeln!(
                            out,
                            "        <service{attributes} method=\"probed\" conf=\"{}\"/>",
                            xml_service_conf(service.confidence)
                        );
                    } else {
                        let _ = writeln!(
                            out,
                            "        <service{attributes} method=\"probed\" conf=\"{}\">",
                            xml_service_conf(service.confidence)
                        );
                        for cpe in &service.cpe {
                            let _ = writeln!(out, "          <cpe>{}</cpe>", xml_escape(cpe));
                        }
                        let _ = writeln!(out, "        </service>");
                    }
                }
                None if port.state == PortState::Open => {
                    let _ = writeln!(
                        out,
                        "        <service name=\"unknown\" method=\"table\" conf=\"0\"/>"
                    );
                }
                None => {}
            }
            // Nmap's DTD has no per-port rtt child; timing is available in the
            // JSON/CSV/normal sinks and `--explain` output instead.
            let _ = writeln!(out, "      </port>");
        }
        let _ = writeln!(out, "    </ports>");
        if let Some(os) = &host.os {
            let _ = writeln!(
                out,
                "    <os><osmatch name=\"{}\" accuracy=\"{}\" line=\"0\"/></os>",
                xml_escape(&os.name),
                os.accuracy
            );
        }
        if !host.scripts.is_empty() {
            let _ = writeln!(out, "    <hostscript>");
            for finding in &host.scripts {
                let _ = writeln!(
                    out,
                    "      <script id=\"{}\" output=\"{}\"/>",
                    xml_escape(&finding.name),
                    xml_escape(&finding.output)
                );
            }
            let _ = writeln!(out, "    </hostscript>");
        }
        let _ = writeln!(out, "  </host>");
    }
    let _ = writeln!(
        out,
        "  <runstats><finished time=\"{}\" elapsed=\"{:.2}\"/><hosts up=\"{}\" down=\"{}\" total=\"{}\"/></runstats>",
        report
            .meta
            .started
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default(),
        report.summary.elapsed.as_secs_f64(),
        report.summary.hosts_up,
        report.summary.hosts_down,
        report.summary.hosts_up + report.summary.hosts_down
    );
    let _ = writeln!(out, "</nmaprun>");
    out
}

/// Map a transport protocol to the Nmap XML `protocol` enumeration.
fn xml_protocol(proto: nosk_common::Protocol) -> &'static str {
    match proto {
        nosk_common::Protocol::Tcp => "tcp",
        nosk_common::Protocol::Udp => "udp",
        nosk_common::Protocol::Sctp => "sctp",
        nosk_common::Protocol::Icmp | nosk_common::Protocol::IpProto(_) => "ip",
    }
}

/// Map internal confidence (0-100) to the Nmap service confidence range (0-10).
fn xml_service_conf(confidence: u8) -> u8 {
    (u32::from(confidence) / 10).min(10) as u8
}

fn host_json(host: &HostResult) -> serde_json::Value {
    let ports: Vec<serde_json::Value> = host
        .ports
        .iter()
        .map(|port| {
            let mut value = json!({
                "port": port.port,
                "proto": port.proto.name(),
                "state": port.state.as_str(),
                "matched_on": port.evidence.matched_on,
                "evidence_kind": port.evidence.kind.label(),
                "provenance": serde_json::to_value(&port.provenance).unwrap_or(serde_json::Value::Null),
            });
            if let Some(rtt) = port.rtt {
                value["rtt_ms"] = json!(rtt.as_secs_f64() * 1000.0);
            }
            if let Some(service) = &port.service {
                value["service"] = json!({
                    "name": service.name,
                    "product": service.product,
                    "version": service.version,
                    "cpe": service.cpe,
                    "confidence": service.confidence,
                });
            }
            value
        })
        .collect();
    json!({
        "addr": host.addr.to_string(),
        "mac": host.mac.as_ref().map(ToString::to_string),
        "state": host.state.as_str(),
        "hostname": host.hostname,
        "ports": ports,
        "os": host.os,
        "scripts": serde_json::to_value(&host.scripts).unwrap_or(serde_json::Value::Null),
    })
}

fn render_jsonl(report: &Report<'_>) -> Result<String> {
    let mut out = String::new();
    let meta = json!({
        "type": "meta",
        "version": report.meta.version,
        "args": report.meta.args,
        "backend": report.meta.backend,
        "interface": report.meta.interface,
    });
    let _ = writeln!(
        out,
        "{}",
        serde_json::to_string(&meta).map_err(|err| nosk_common::Error::Other(err.to_string()))?
    );
    for host in report.hosts {
        let value = json!({ "type": "host", "host": host_json(host) });
        let _ = writeln!(
            out,
            "{}",
            serde_json::to_string(&value)
                .map_err(|err| nosk_common::Error::Other(err.to_string()))?
        );
    }
    let summary = json!({
        "type": "summary",
        "hosts_up": report.summary.hosts_up,
        "hosts_down": report.summary.hosts_down,
        "open_ports": report.summary.open_ports,
        "elapsed_ms": report.summary.elapsed.as_millis() as u64,
        "exit_code": report.summary.exit_code,
    });
    let _ = writeln!(
        out,
        "{}",
        serde_json::to_string(&summary)
            .map_err(|err| nosk_common::Error::Other(err.to_string()))?
    );
    Ok(out)
}

fn csv_escape(input: &str) -> String {
    if input.contains([',', '"', '\n']) {
        format!("\"{}\"", input.replace('"', "\"\""))
    } else {
        input.to_string()
    }
}

fn render_csv(report: &Report<'_>) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "host,hostname,port,proto,state,service,product,version,rtt_ms,mac,os"
    );
    for host in report.hosts {
        for port in &host.ports {
            let service = port.service.as_ref();
            let _ = writeln!(
                out,
                "{},{},{},{},{},{},{},{},{:.3},{},{}",
                host.addr,
                csv_escape(host.hostname.as_deref().unwrap_or("")),
                port.port,
                port.proto,
                port.state.as_str(),
                csv_escape(service.map(|s| s.name.as_str()).unwrap_or("")),
                csv_escape(service.and_then(|s| s.product.as_deref()).unwrap_or("")),
                csv_escape(service.and_then(|s| s.version.as_deref()).unwrap_or("")),
                port.rtt
                    .map(|rtt| rtt.as_secs_f64() * 1000.0)
                    .unwrap_or(0.0),
                host.mac
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default(),
                csv_escape(host.os.as_ref().map(|os| os.name.as_str()).unwrap_or("")),
            );
        }
    }
    out
}

fn render_sarif(report: &Report<'_>) -> Result<String> {
    let mut results = Vec::new();
    for host in report.hosts {
        for finding in &host.scripts {
            results.push(json!({
                "ruleId": finding.name,
                "level": match finding.severity.as_deref() {
                    Some("critical") | Some("high") => "error",
                    Some("medium") => "warning",
                    _ => "note",
                },
                "message": { "text": finding.output },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": host.addr.to_string() },
                    }
                }],
                "properties": {
                    "cve": finding.cve,
                    "kind": finding.kind,
                }
            }));
        }
        for port in &host.ports {
            if port.state == PortState::Open {
                results.push(json!({
                    "ruleId": "open-port",
                    "level": "note",
                    "message": {
                        "text": format!(
                            "{} {}/{} is open{}",
                            host.addr,
                            port.port,
                            port.proto,
                            port.service
                                .as_ref()
                                .map(|service| format!(" ({})", service.name))
                                .unwrap_or_default()
                        )
                    },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": host.addr.to_string() },
                        }
                    }],
                }));
            }
        }
    }
    let document = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "noskscan",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://example.invalid/noskscan",
                    "rules": [],
                }
            },
            "results": results,
        }]
    });
    serde_json::to_string_pretty(&document)
        .map_err(|err| nosk_common::Error::Other(err.to_string()))
}

fn render_grep(report: &Report<'_>) -> String {
    let mut out = String::new();
    for host in report.hosts {
        let _ = writeln!(
            out,
            "Host: {} ()\tStatus: {}",
            host.addr,
            host.state.as_str()
        );
        for port in &host.ports {
            let service = port.service.as_ref();
            let _ = writeln!(
                out,
                "Ports: {}/{}/{}/{}//{}/",
                port.port,
                port.state.as_str(),
                port.proto,
                port.proto,
                csv_escape(service.map(|s| s.name.as_str()).unwrap_or(""))
            );
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Streaming sinks
// ---------------------------------------------------------------------------

/// Write a report to sinks incrementally: header, one host at a time, footer.
///
/// This is the default CLI path. Each host record is flushed immediately, so a
/// slow consumer (a pipe, a dashboard) sees results as the scan progresses
/// instead of after the whole document is assembled. Use [`write_all`] (and
/// `--buffer`) when a consumer needs a complete document before reading.
///
/// SARIF is the exception: its schema is a single JSON object containing a
/// `runs` array, so hosts are buffered until `finish`. The observable output is
/// identical to the batch renderer.
pub fn write_streaming<W: std::io::Write>(
    report: &Report<'_>,
    sinks: &[OutputSink],
    writer: &mut W,
) -> Result<()> {
    for (index, sink) in sinks.iter().enumerate() {
        if index > 0 {
            writer.write_all(b"\n")?;
        }
        let mut stream = StreamingSink::new(*sink, &mut *writer, report.explain);
        stream.begin(report.meta, report.summary)?;
        for host in report.hosts {
            stream.host(host)?;
        }
        stream.finish(report.summary)?;
    }
    Ok(())
}

/// An incremental writer for one output sink.
pub struct StreamingSink<W: std::io::Write> {
    sink: OutputSink,
    writer: W,
    explain: bool,
    buffered_hosts: Vec<HostResult>,
    buffered_meta: Option<ScanMeta>,
}

impl<W: std::io::Write> StreamingSink<W> {
    /// Create a streaming writer for `sink` over `writer`.
    pub fn new(sink: OutputSink, writer: W, explain: bool) -> Self {
        Self {
            sink,
            writer,
            explain,
            buffered_hosts: Vec::new(),
            buffered_meta: None,
        }
    }

    /// Write the report header (or nothing for headerless sinks).
    pub fn begin(&mut self, meta: &ScanMeta, summary: &ScanSummary) -> Result<()> {
        self.buffered_meta = Some(meta.clone());
        let chunk = match self.sink {
            OutputSink::Normal => normal_header(meta),
            OutputSink::Xml => xml_header(meta),
            OutputSink::Csv => csv_header(),
            OutputSink::Json => json_meta_line(meta)?,
            OutputSink::Grep => String::new(),
            OutputSink::Sarif => String::new(),
        };
        self.writer.write_all(chunk.as_bytes())?;
        let _ = summary;
        self.writer.flush()?;
        Ok(())
    }

    /// Write one host record and flush.
    pub fn host(&mut self, host: &HostResult) -> Result<()> {
        let chunk = match self.sink {
            OutputSink::Normal => normal_host(host, self.explain),
            OutputSink::Xml => xml_host(host),
            OutputSink::Csv => csv_host(host),
            OutputSink::Json => json_host_line(host)?,
            OutputSink::Grep => grep_host(host),
            OutputSink::Sarif => {
                self.buffered_hosts.push(host.clone());
                String::new()
            }
        };
        self.writer.write_all(chunk.as_bytes())?;
        self.writer.flush()?;
        Ok(())
    }

    /// Write the report footer and flush.
    pub fn finish(&mut self, summary: &ScanSummary) -> Result<()> {
        let chunk = match self.sink {
            OutputSink::Normal => normal_footer(summary),
            OutputSink::Xml => {
                let meta = self.buffered_meta.clone().unwrap_or_else(|| ScanMeta {
                    version: String::new(),
                    args: String::new(),
                    backend: String::new(),
                    interface: None,
                    started: std::time::SystemTime::UNIX_EPOCH,
                });
                xml_footer(&meta, summary)
            }
            OutputSink::Json => json_summary_line(summary)?,
            OutputSink::Csv | OutputSink::Grep => String::new(),
            OutputSink::Sarif => {
                let hosts = std::mem::take(&mut self.buffered_hosts);
                let meta = self.buffered_meta.take().unwrap_or_else(|| ScanMeta {
                    version: String::new(),
                    args: String::new(),
                    backend: String::new(),
                    interface: None,
                    started: std::time::SystemTime::UNIX_EPOCH,
                });
                let report = Report {
                    meta: &meta,
                    summary,
                    hosts: &hosts,
                    explain: self.explain,
                };
                render_sarif(&report)?
            }
        };
        self.writer.write_all(chunk.as_bytes())?;
        self.writer.flush()?;
        Ok(())
    }
}

fn normal_header(meta: &ScanMeta) -> String {
    format!(
        "Starting noskscan {} ({}) at {}\n",
        env!("CARGO_PKG_VERSION"),
        meta.backend,
        meta.started
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default()
    )
}

fn normal_host(host: &HostResult, explain: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "\nNosk scan report for {}", host.addr);
    if let Some(hostname) = &host.hostname {
        let _ = writeln!(out, "Hostname: {hostname}");
    }
    if let Some(mac) = &host.mac {
        let _ = writeln!(out, "MAC Address: {mac}");
    }
    if let Some(os) = &host.os {
        let _ = writeln!(out, "OS: {} ({}% accuracy)", os.name, os.accuracy);
    }
    let open_ports = host.open_ports().count();
    let _ = writeln!(
        out,
        "Host is {} ({} open port{})",
        host.state.as_str().to_uppercase(),
        open_ports,
        if open_ports == 1 { "" } else { "s" }
    );
    for port in &host.ports {
        let service = service_line(port);
        let rtt = port
            .rtt
            .map(|rtt| format!(" ({})", format_duration(rtt)))
            .unwrap_or_default();
        if service.is_empty() {
            let _ = writeln!(
                out,
                "{}/{}  {:<13}{}",
                port.port,
                port.proto,
                port.state.as_str(),
                rtt
            );
        } else {
            let _ = writeln!(
                out,
                "{}/{}  {:<13}{}  {}",
                port.port,
                port.proto,
                port.state.as_str(),
                service,
                rtt.trim()
            );
        }
        if explain {
            let evidence = &port.evidence;
            let _ = writeln!(
                out,
                "  matched_on={} rtt={} evidence={} provenance={:?}",
                evidence.matched_on,
                format_duration(evidence.rtt),
                evidence.kind.label(),
                port.provenance
            );
        }
    }
    for finding in &host.scripts {
        let _ = writeln!(
            out,
            "| {} [{}] {}",
            finding.name, finding.kind, finding.output
        );
    }
    out
}

fn normal_footer(summary: &ScanSummary) -> String {
    format!(
        "\nNosk done: {} host{} up, {} open port{}, {} down in {}\n",
        summary.hosts_up,
        if summary.hosts_up == 1 { "" } else { "s" },
        summary.open_ports,
        if summary.open_ports == 1 { "" } else { "s" },
        summary.hosts_down,
        format_duration(summary.elapsed)
    )
}

fn xml_header(meta: &ScanMeta) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    let _ = writeln!(
        out,
        "<nmaprun scanner=\"nmap\" version=\"{}\" xmloutputversion=\"1.05\" args=\"{}\" start=\"{}\">",
        env!("CARGO_PKG_VERSION"),
        xml_escape(&meta.args),
        meta.started
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default()
    );
    let _ = writeln!(out, "  <verbose level=\"0\"/>");
    let _ = writeln!(out, "  <debugging level=\"0\"/>");
    out
}

fn xml_host(host: &HostResult) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "  <host>");
    let _ = writeln!(
        out,
        "    <status state=\"{}\" reason=\"{}\" reason_ttl=\"0\"/>",
        host.state.as_str(),
        if host.state.as_str() == "up" {
            "echo-reply"
        } else {
            "no-response"
        }
    );
    let (addr, addr_type) = match host.addr {
        IpAddr::V4(_) => (host.addr.to_string(), "ipv4"),
        IpAddr::V6(_) => (host.addr.to_string(), "ipv6"),
    };
    let _ = writeln!(
        out,
        "    <address addr=\"{}\" addrtype=\"{}\"/>",
        xml_escape(&addr),
        addr_type
    );
    if let Some(mac) = &host.mac {
        let _ = writeln!(
            out,
            "    <address addr=\"{}\" addrtype=\"mac\"/>",
            xml_escape(&mac.to_string())
        );
    }
    if let Some(hostname) = &host.hostname {
        let _ = writeln!(
            out,
            "    <hostnames><hostname name=\"{}\"/></hostnames>",
            xml_escape(hostname)
        );
    }
    let _ = writeln!(out, "    <ports>");
    for port in &host.ports {
        let _ = writeln!(
            out,
            "      <port protocol=\"{}\" portid=\"{}\"><state state=\"{}\" reason=\"{}\" reason_ttl=\"0\"/>",
            xml_protocol(port.proto),
            port.port,
            port.state.as_str(),
            xml_escape(&port.evidence.matched_on)
        );
        match &port.service {
            Some(service) => {
                let mut attributes = format!(" name=\"{}\"", xml_escape(&service.name));
                if let Some(product) = &service.product {
                    attributes.push_str(&format!(" product=\"{}\"", xml_escape(product)));
                }
                if let Some(version) = &service.version {
                    attributes.push_str(&format!(" version=\"{}\"", xml_escape(version)));
                }
                if service.cpe.is_empty() {
                    let _ = writeln!(
                        out,
                        "        <service{attributes} method=\"probed\" conf=\"{}\"/>",
                        xml_service_conf(service.confidence)
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "        <service{attributes} method=\"probed\" conf=\"{}\">",
                        xml_service_conf(service.confidence)
                    );
                    for cpe in &service.cpe {
                        let _ = writeln!(out, "          <cpe>{}</cpe>", xml_escape(cpe));
                    }
                    let _ = writeln!(out, "        </service>");
                }
            }
            None if port.state == PortState::Open => {
                let _ = writeln!(
                    out,
                    "        <service name=\"unknown\" method=\"table\" conf=\"0\"/>"
                );
            }
            None => {}
        }
        let _ = writeln!(out, "      </port>");
    }
    let _ = writeln!(out, "    </ports>");
    if let Some(os) = &host.os {
        let _ = writeln!(
            out,
            "    <os><osmatch name=\"{}\" accuracy=\"{}\" line=\"0\"/></os>",
            xml_escape(&os.name),
            os.accuracy
        );
    }
    if !host.scripts.is_empty() {
        let _ = writeln!(out, "    <hostscript>");
        for finding in &host.scripts {
            let _ = writeln!(
                out,
                "      <script id=\"{}\" output=\"{}\"/>",
                xml_escape(&finding.name),
                xml_escape(&finding.output)
            );
        }
        let _ = writeln!(out, "    </hostscript>");
    }
    let _ = writeln!(out, "  </host>");
    out
}

fn xml_footer(meta: &ScanMeta, summary: &ScanSummary) -> String {
    format!(
        "  <runstats><finished time=\"{}\" elapsed=\"{:.2}\"/><hosts up=\"{}\" down=\"{}\" total=\"{}\"/></runstats>\n</nmaprun>\n",
        meta.started
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default(),
        summary.elapsed.as_secs_f64(),
        summary.hosts_up,
        summary.hosts_down,
        summary.hosts_up + summary.hosts_down
    )
}

fn csv_header() -> String {
    "host,hostname,port,proto,state,service,product,version,rtt_ms,mac,os\n".to_string()
}

fn csv_host(host: &HostResult) -> String {
    let mut out = String::new();
    for port in &host.ports {
        let service = port.service.as_ref();
        let _ = writeln!(
            out,
            "{},{},{},{},{},{},{},{},{:.3},{},{}",
            host.addr,
            csv_escape(host.hostname.as_deref().unwrap_or("")),
            port.port,
            port.proto,
            port.state.as_str(),
            csv_escape(service.map(|s| s.name.as_str()).unwrap_or("")),
            csv_escape(service.and_then(|s| s.product.as_deref()).unwrap_or("")),
            csv_escape(service.and_then(|s| s.version.as_deref()).unwrap_or("")),
            port.rtt
                .map(|rtt| rtt.as_secs_f64() * 1000.0)
                .unwrap_or(0.0),
            host.mac
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_default(),
            csv_escape(host.os.as_ref().map(|os| os.name.as_str()).unwrap_or("")),
        );
    }
    out
}

fn grep_host(host: &HostResult) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Host: {} ()\tStatus: {}",
        host.addr,
        host.state.as_str()
    );
    for port in &host.ports {
        let service = port.service.as_ref();
        let _ = writeln!(
            out,
            "Ports: {}/{}/{}/{}//{}/",
            port.port,
            port.state.as_str(),
            port.proto,
            port.proto,
            csv_escape(service.map(|s| s.name.as_str()).unwrap_or(""))
        );
    }
    out
}

fn json_meta_line(meta: &ScanMeta) -> Result<String> {
    let value = json!({
        "type": "meta",
        "version": meta.version,
        "args": meta.args,
        "backend": meta.backend,
        "interface": meta.interface,
    });
    Ok(format!(
        "{}\n",
        serde_json::to_string(&value).map_err(|err| nosk_common::Error::Other(err.to_string()))?
    ))
}

fn json_host_line(host: &HostResult) -> Result<String> {
    let value = json!({ "type": "host", "host": host_json(host) });
    Ok(format!(
        "{}\n",
        serde_json::to_string(&value).map_err(|err| nosk_common::Error::Other(err.to_string()))?
    ))
}

fn json_summary_line(summary: &ScanSummary) -> Result<String> {
    let value = json!({
        "type": "summary",
        "hosts_up": summary.hosts_up,
        "hosts_down": summary.hosts_down,
        "open_ports": summary.open_ports,
        "elapsed_ms": summary.elapsed.as_millis() as u64,
        "exit_code": summary.exit_code,
    });
    Ok(format!(
        "{}\n",
        serde_json::to_string(&value).map_err(|err| nosk_common::Error::Other(err.to_string()))?
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nosk_common::{HostState, Protocol};
    use nosk_core::{ResponseEvidence, Service};
    use std::net::Ipv4Addr;
    use std::time::SystemTime;

    fn report() -> (ScanMeta, ScanSummary, Vec<HostResult>) {
        let mut host = HostResult::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), HostState::Up);
        host.hostname = Some("localhost".into());
        host.ports.push(PortResult {
            port: 80,
            proto: Protocol::Tcp,
            state: PortState::Open,
            service: Some(Service {
                name: "http".into(),
                product: Some("Test".into()),
                version: Some("1.0".into()),
                cpe: Vec::new(),
                banner: None,
                confidence: 100,
            }),
            rtt: Some(Duration::from_millis(4)),
            evidence: ResponseEvidence::new(
                &nosk_core::ParsedPacket::default(),
                "connect.ok",
                Duration::from_millis(4),
            ),
            provenance: nosk_core::Provenance::Active {
                backend: "async".into(),
                technique: "connect".into(),
                shard: 0,
            },
        });
        let meta = ScanMeta {
            version: "noskscan 0.1.0".into(),
            args: "nosk 127.0.0.1 -p 80".into(),
            backend: "async".into(),
            interface: Some("lo0".into()),
            started: SystemTime::now(),
        };
        let summary = ScanSummary {
            hosts_up: 1,
            hosts_down: 0,
            open_ports: 1,
            elapsed: Duration::from_millis(20),
            exit_code: 0,
        };
        (meta, summary, vec![host])
    }

    #[test]
    fn normal_contains_service() {
        let (meta, summary, hosts) = report();
        let text = render(
            &Report {
                meta: &meta,
                summary: &summary,
                hosts: &hosts,
                explain: true,
            },
            OutputSink::Normal,
        )
        .expect("render");
        assert!(text.contains("http Test 1.0"));
        assert!(text.contains("matched_on=connect.ok"));
    }

    #[test]
    fn xml_escapes_arguments() {
        let (mut meta, summary, hosts) = report();
        meta.args = "<script>".into();
        let text = render(
            &Report {
                meta: &meta,
                summary: &summary,
                hosts: &hosts,
                explain: false,
            },
            OutputSink::Xml,
        )
        .expect("render");
        assert!(text.contains("&lt;script&gt;"));
        assert!(text.contains("<port protocol=\"tcp\" portid=\"80\">"));
    }

    #[test]
    fn xml_emits_structured_service_fields() {
        let (meta, summary, hosts) = report();
        let text = render(
            &Report {
                meta: &meta,
                summary: &summary,
                hosts: &hosts,
                explain: false,
            },
            OutputSink::Xml,
        )
        .expect("render");
        assert!(
            text.contains(
                "<service name=\"http\" product=\"Test\" version=\"1.0\" method=\"probed\" conf=\"10\"/>"
            ),
            "unexpected XML: {text}"
        );
        assert!(!text.contains("<service name=\"http Test 1.0\"/>"));
    }

    #[test]
    fn xml_marks_unidentified_open_ports_unknown() {
        let (meta, mut summary, mut hosts) = report();
        hosts[0].ports.push(PortResult {
            port: 12345,
            proto: Protocol::Tcp,
            state: PortState::Open,
            service: None,
            rtt: None,
            evidence: ResponseEvidence::new(
                &nosk_core::ParsedPacket::default(),
                "connect.ok",
                Duration::ZERO,
            ),
            provenance: nosk_core::Provenance::Active {
                backend: "async".into(),
                technique: "connect".into(),
                shard: 0,
            },
        });
        summary.open_ports = 2;
        let text = render(
            &Report {
                meta: &meta,
                summary: &summary,
                hosts: &hosts,
                explain: false,
            },
            OutputSink::Xml,
        )
        .expect("render");
        assert!(text.contains("<service name=\"unknown\" method=\"table\" conf=\"0\"/>"));
    }

    #[test]
    fn streaming_output_matches_batch_output() {
        let (meta, summary, hosts) = report();
        let report = Report {
            meta: &meta,
            summary: &summary,
            hosts: &hosts,
            explain: true,
        };
        for sink in [
            OutputSink::Normal,
            OutputSink::Xml,
            OutputSink::Json,
            OutputSink::Csv,
            OutputSink::Grep,
            OutputSink::Sarif,
        ] {
            let batch = render(&report, sink).expect("batch render");
            let mut streamed = Vec::new();
            write_streaming(&report, &[sink], &mut streamed).expect("streaming render");
            let streamed = String::from_utf8(streamed).expect("utf8");
            assert_eq!(batch, streamed, "sink {sink:?} streams differently");
        }
    }

    #[test]
    fn jsonl_has_one_object_per_line() {
        let (meta, summary, hosts) = report();
        let text = render(
            &Report {
                meta: &meta,
                summary: &summary,
                hosts: &hosts,
                explain: false,
            },
            OutputSink::Json,
        )
        .expect("render");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        for line in lines {
            serde_json::from_str::<serde_json::Value>(line).expect("valid json");
        }
    }

    #[test]
    fn csv_has_header_and_row() {
        let (meta, summary, hosts) = report();
        let text = render(
            &Report {
                meta: &meta,
                summary: &summary,
                hosts: &hosts,
                explain: false,
            },
            OutputSink::Csv,
        )
        .expect("render");
        assert!(text.starts_with("host,hostname,port"));
        assert!(text.contains("127.0.0.1,localhost,80,tcp,open,http,Test,1.0"));
    }

    #[test]
    fn sarif_is_valid_json() {
        let (mut meta, summary, mut hosts) = report();
        meta.backend = "async".into();
        hosts[0].scripts.push(nosk_core::ScriptFinding {
            kind: "vuln".into(),
            name: "demo".into(),
            output: "example finding".into(),
            cve: Some("CVE-0000-0000".into()),
            severity: Some("high".into()),
        });
        let text = render(
            &Report {
                meta: &meta,
                summary: &summary,
                hosts: &hosts,
                explain: false,
            },
            OutputSink::Sarif,
        )
        .expect("render");
        let document: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert_eq!(document["version"], "2.1.0");
        assert!(
            document["runs"][0]["results"]
                .as_array()
                .expect("results")
                .len()
                >= 2
        );
    }

    #[test]
    fn grep_is_one_line_per_port() {
        let (meta, summary, hosts) = report();
        let text = render(
            &Report {
                meta: &meta,
                summary: &summary,
                hosts: &hosts,
                explain: false,
            },
            OutputSink::Grep,
        )
        .expect("render");
        assert!(text.contains("Host: 127.0.0.1"));
        assert!(text.contains("Ports: 80/open/tcp/tcp//http/"));
    }
}
