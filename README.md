# NoskScan (`nosk`)

**A capability-aware network scanner written in Rust. Stateful when it matters,
stateless when it does not.**

A fast stateless sweep finds responsive hosts and ports; only the hosts that
fire the promotion policy are escalated to the deep service/version and OS
phase. Every verdict flows through one engine-wide channel, so provenance and
evidence are consistent regardless of transport.

[![CI](https://github.com/DexopT/NoskScan/actions/workflows/ci.yml/badge.svg)](https://github.com/DexopT/NoskScan/actions/workflows/ci.yml)
[![Release](https://github.com/DexopT/NoskScan/actions/workflows/release.yml/badge.svg)](https://github.com/DexopT/NoskScan/actions/workflows/release.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Rust 1.78+](https://img.shields.io/badge/rust-1.78%2B-orange.svg)](https://www.rust-lang.org/)

🇹🇷 [Türkçe sürüm için buraya tıklayın](README.tr.md)

NoskScan is a fast, modular network reconnaissance toolkit for **authorized**
security testing. It combines an unprivileged asynchronous connect/UDP scanner
with a raw IPv4 packet engine, native Linux layer-2/ARP discovery, ICMP echo
discovery, signed fingerprint packs, and six report formats — all behind one
`nosk` binary.

The pipeline is discovery → **sweep** → **promotion** → **deep phase**
(service/version and OS detection only for promoted hosts), with every phase
sharing the same capability-aware transport layer. Capabilities are always
declared explicitly by each backend, and missing capabilities produce a
descriptive error instead of silent emulation.

> ⚠️ **Use NoskScan only against systems you own or have explicit written
> permission to test.** Unauthorized port scanning may be illegal in your
> jurisdiction. See [Security & legal](#security--legal).

---

## Table of contents

- [Highlights](#highlights)
- [Platform support](#platform-support)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Scanning techniques](#scanning-techniques)
- [Host discovery](#host-discovery)
- [Service and version detection](#service-and-version-detection)
- [OS fingerprinting](#os-fingerprinting)
- [Enrichment](#enrichment)
- [WASM extensions](#wasm-extensions)
- [AI probe policy](#ai-probe-policy)
- [Output formats](#output-formats)
- [Configuration file](#configuration-file)
- [Signed packs](#signed-packs)
- [Architecture](#architecture)
- [Quality gates and testing](#quality-gates-and-testing)
- [Release process](#release-process)
- [Known limitations and roadmap](#known-limitations-and-roadmap)
- [Troubleshooting](#troubleshooting)
- [Security & legal](#security--legal)
- [Contributing](#contributing)
- [License](#license)

---

## Highlights

- **Promotion pipeline.** A unified `ScanVerdict` channel feeds one merger; the
  promotion policy (`--promote on-any-response|on-open-only|never`) decides which
  hosts receive slow service/version and OS probes. `--promote never` keeps the
  scan sweep-only.
- **Multiple transports behind one trait.** Async OS sockets, raw IPv4
  (`IPPROTO_RAW`), and Linux `AF_PACKET` layer 2, each declaring precise
  `TransportCaps` (raw, spoofing, layer-2, passive, batch size).
- **Linux layer-2 and ARP.** A native `AF_PACKET` backend performs ARP neighbor
  resolution and MAC-address collection during discovery; hosts learned over ARP
  carry their MAC into every report.
- **Cross-platform ICMP discovery.** Privileged ICMP echo discovery on macOS and
  Linux, with automatic TCP fallback when privileges are unavailable.
- **Pack-driven service/version detection.** 50 probes and 95 match rules
  shipped in a signed pack, covering HTTP, TLS, SSH, FTP, SMTP, POP3, IMAP,
  databases, message brokers, container/orchestration APIs, remote desktops,
  X11, and UDP DNS/NTP/SNMP/mDNS/SSDP. Concurrent (32 sessions) with hard/soft
  confidence and response caching.
- **OS fingerprinting.** A 16-probe Nmap-style suite (SEQ/OPS/WIN/ECN, T1–T7,
  U1, IE) extracts TTL/window/DF/IP-ID/MSS/option-order/sequence observations and
  matches them against an **83-signature signed corpus** spanning Linux, Windows,
  BSD, macOS, Solaris, Android, and embedded devices.
- **Post-scan enrichment (opt-in).** Shodan InternetDB, OSV and Vulners
  providers with a shared configurable rate limiter, real reverse DNS, and
  attributable findings that never overwrite active scan results.
- **WASM extensions (opt-in).** A real wasmtime runtime with manifest-driven,
  deny-by-default capabilities; separate probe-builder, detector, and
  transformer seams with fuel/memory/wall-clock budgets and three example
  modules.
- **ONNX probe policy (opt-in).** A 12-feature scan-state policy with ONNX
  Runtime inference, a shipped fixture model, session caching, and the
  heuristic policy as fallback.
- **Streaming reports.** Every sink writes each host record as it completes and
  flushes immediately (`--buffer` restores whole-document rendering); XML output
  is validated against the Nmap DTD in CI.
- **Broad transport/technique coverage.** Async TCP/UDP, raw IPv4
  SYN/FIN/NULL/XMAS/ACK/UDP, **SCTP INIT**, **IP-protocol**, **idle/zombie**,
  and a selectable Linux `AF_PACKET` layer-2 transport (`--transport l2`), with
  explicit capability degradation on every backend.
- **Signed external data.** No fingerprint regex, OS signature, port table, or
  policy model is compiled into the binary. Everything comes from Ed25519-signed
  packs with SHA-256 digests.
- **Six report sinks.** Normal text, Nmap-compatible XML, JSON-lines, CSV, SARIF
  for CI, and grepable output; provenance/evidence can be included with
  `--explain`.
- **Nmap-friendly CLI.** `-sV`, `-O`, `-Pn`, `-T4`, `-p80,443`, `-oX -`, and
  Nmap-style invocations without an explicit subcommand work as expected.
- **IPv6 target generation.** 6Scan, RGen, and PMAPD pre-filter algorithms are
  available through `nosk tga`.
- **Release ready.** One command produces versioned tarballs, standalone
  binaries, and SHA-256 checksums for macOS and Linux, attached automatically to
  GitHub Releases.

---

## Platform support

| Capability | macOS (arm64/x86_64) | Linux (x86_64/aarch64) | Windows |
| --- | --- | --- | --- |
| Async TCP connect scan | ✅ unprivileged | ✅ unprivileged | ✅ unprivileged |
| Async UDP scan | ✅ unprivileged | ✅ unprivileged | ✅ unprivileged |
| Raw IPv4 SYN/FIN/NULL/XMAS/ACK | ✅ root | ✅ root / `CAP_NET_RAW` | ❌ async-only build |
| SCTP INIT / IP-protocol scans | ✅ root | ✅ root / `CAP_NET_RAW` | ❌ |
| Idle (zombie) scan | ✅ root + zombie | ✅ root / `CAP_NET_RAW` + zombie | ❌ |
| ICMP echo discovery | ✅ root | ✅ root / `CAP_NET_RAW` | ❌ |
| `AF_PACKET` layer-2: ARP discovery + `--transport l2` scanning | ❌ (Linux-only backend) | ✅ root / `CAP_NET_RAW` | ❌ |
| Service/version detection | ✅ TCP + UDP | ✅ TCP + UDP | ✅ |
| Active OS fingerprinting | ✅ privileged | ✅ privileged | ❌ (needs raw) |
| AF_XDP transport | ❌ not compiled | ❌ not compiled | ❌ |
| Passive capture (pcap) | ❌ not compiled | ❌ not compiled | ❌ |
| WASM extension runtime | ⚠️ ABI seam only | ⚠️ ABI seam only | ⚠️ ABI seam only |
| ONNX AI policy | ⚠️ heuristic only | ⚠️ heuristic only | ⚠️ heuristic only |

Builds are exercised in CI on Ubuntu and macOS, and cross-checked for
`x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`. See
[docs/roadmap.md](docs/roadmap.md) for the honest gap analysis against the
original specification.

---

## Installation

### Prebuilt release artifacts

Every tagged release attaches, for **both macOS and Linux** and for both
architectures per OS:

- `noskscan-<version>-<target-triple>.tar.gz` — binary, signed packs, examples,
  README, license and `VERSION`
- `nosk-<version>-<target-triple>` — the standalone executable
- `*.sha256` — checksums for the archives

Download the file matching your platform from the
[Releases page](https://github.com/DexopT/NoskScan/releases), verify it, and put
`nosk` on your `PATH`:

```sh
# Example: macOS arm64
curl -LO https://github.com/DexopT/NoskScan/releases/latest/download/noskscan-0.4.0-aarch64-apple-darwin.tar.gz
shasum -a 256 -c noskscan-0.4.0-aarch64-apple-darwin.tar.gz.sha256
tar -xzf noskscan-0.4.0-aarch64-apple-darwin.tar.gz
sudo install -m 0755 noskscan-0.4.0-aarch64-apple-darwin/bin/nosk /usr/local/bin/nosk
nosk --version
```

### Build from source

Requirements: Rust stable (workspace `rust-version = "1.78"`), a C linker, and
no system libraries beyond `libc` for the default build.

```sh
git clone https://github.com/DexopT/NoskScan.git
cd NoskScan
cargo build --release --locked
./target/release/nosk --version
```

The binary is written to `target/release/nosk`.

### Feature flags

The default build is deliberately honest about what it can execute:

| Feature | Default | What it enables |
| --- | --- | --- |
| `raw` | ✅ | Raw IPv4 packet transport (SYN/FIN/NULL/XMAS/ACK), spoofing |
| `async` | ✅ | Tokio TCP connect / UDP scanning |
| `enrich` | ❌ | Post-scan Shodan/OSV/Vulners enrichment (links a TLS HTTP client) |
| `ai` | ❌ | Probe-policy seam: heuristic policy by default |
| `onnx` | ❌ | Enables `ai` + ONNX Runtime inference (`--ai-policy`) |
| `wasm` | ❌ | wasmtime runtime, capability linker and the three extension seams |
| `afxdp` | ❌ | AF_XDP zero-copy backend (0.5.0) |
| `passive` | ❌ | Passive capture backend (0.5.0) |

`nosk --version` prints the compiled feature set, for example:

```console
$ nosk --version
nosk 0.4.0 (features: raw,async)
```

The minimal build remains supported and is what CI verifies:

```sh
cargo build --release --locked --no-default-features --features async,raw
```

### What 0.4.0 adds

- **WASM runtime**: wasmtime-backed capability linker, separate probe-builder /
  detector / transformer seams, budgets, and example modules.
- **ONNX policy**: 12-feature state, ONNX Runtime inference, fixture model, and
  engine-loop application.
- Earlier 0.3.x: OS fingerprinting (16 probes, 83 signatures), SCTP/IP-proto/
  idle scanning, enrichment providers, streaming DTD-valid reports, Windows CI.

The engine-side deep phase still runs in the CLI (which owns the probe pack);
`nosk-core` emits promotions and the complete sweep results. See
[docs/roadmap.md](docs/roadmap.md) for the exact remaining gaps.

### Package a release locally

`scripts/package.sh` builds, stages, verifies and archives a release for the
current host or an explicit target:

```sh
./scripts/package.sh                       # host triple
./scripts/package.sh --target x86_64-unknown-linux-gnu
./scripts/package.sh --out /tmp/dist       # custom output directory
```

Output under `dist/`: a versioned tarball, a standalone `nosk` binary, and a
SHA-256 checksum file.

### Static Linux binary (musl)

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl
```

Cross-compiling from macOS (Docker or `cargo-zigbuild`) and Linux privilege
setup are documented in [docs/linux.md](docs/linux.md).

---

## Quick start

```sh
# 1. Verify the signed fingerprint packs ship intact.
nosk packs verify

# 2. Fast scan of the 100 most common ports (no discovery, connect scan).
nosk scan 127.0.0.1 -F --skip-discovery -T4 -s connect

# 3. Explicit ports; service/version detection runs automatically on open ports.
nosk scan 192.0.2.10 -p 22,80,443 -s connect

# 4. Include closed/filtered ports in the report (open-only is the default).
nosk scan 192.0.2.10 -p 22,80,443 -s connect --show-all-ports

# 4b. Promotion policy: deep probes only for hosts that fire the rule.
nosk scan 192.0.2.0/24 -p 22,80,443 --promote on-open-only
nosk scan 192.0.2.10 -p 22,80,443 --promote never   # sweep only

# 5. Nmap style is accepted; the `scan` subcommand is optional.
nosk -sV -Pn -T4 -p80,443 192.0.2.10 -oX -

# 6. JSON-lines to a file, then explain a stored record.
nosk scan 192.0.2.10 -p top:100 -o json --output-file scan.jsonl
nosk explain scan.jsonl --host 192.0.2.10 --port 80

# 7. SARIF for CI gating.
nosk scan 192.0.2.10 -p 22,80,443 -o sarif --output-file scan.sarif

# 8. Discovery only.
nosk discover 192.0.2.0/24 --discovery tcp
sudo nosk discover 192.168.1.0/24 --discovery arp   # Linux layer-2 + MACs

# 9. Raw SYN scan (root / CAP_NET_RAW).
sudo nosk scan 192.0.2.10 -p 1-1024 -s syn -e en0

# 9b. SCTP INIT and IP-protocol scans (raw).
sudo nosk scan 192.0.2.10 -p 1024-4096 -s sctp
sudo nosk scan 192.0.2.10 -s ip-proto

# 9b2. Layer-2 scanning over AF_PACKET (Linux, root/CAP_NET_RAW).
sudo nosk scan 192.0.2.10 -p 22,80,443 -s syn --transport l2 -e eth0

# 9c. Active OS fingerprinting of promoted hosts (raw).
sudo nosk scan 192.0.2.10 -p 22,80,443 -s syn --os --promote on-open-only

# 9c2. Idle (zombie) scan; the zombie must have a predictable IP-ID.
sudo nosk scan 192.0.2.10 -p 22,80,443 -s idle --zombie 192.0.2.50

# 9d0. WASM detector/transformer/scanner extensions (build with --features wasm).
nosk scan 192.0.2.10 -p 22,80,443 --wasm examples/wasm --script http-title --script redact-rfc1918

# 9d1. ONNX probe policy (build with --features onnx).
nosk scan 192.0.2.0/24 -p top:100 --ai-policy packs/rl-policies/policy.onnx

# 9d. Post-scan enrichment (build with --features enrich).
nosk scan 192.0.2.10 -p 22,80,443 --enrich shodan --enrich-rate 1

# 10. IPv6 target generation, optionally followed by a scan.
nosk tga 2001:db8::/32 --seed 2001:db8::1 --count 64
nosk tga 2001:db8::/32 --seed 2001:db8::1 --scan -p top:100
```

---

## Scanning techniques

| Technique | Flag / config | Backend | Notes |
| --- | --- | --- | --- |
| TCP connect | `-s connect` (`-sT`) | async | Unprivileged, full TCP handshake |
| UDP | `-s udp` | async, raw, L2 | ICMP error correlation; raw/L2 craft datagrams |
| SYN | `-s syn` (`-sS`) | raw IPv4 | Half-open, stateless correlation |
| FIN | `-s fin` (`-sF`) | raw IPv4 | RFC-correct `open\|filtered` |
| NULL | `-s null` (`-sN`) | raw IPv4 | No TCP flags |
| XMAS | `-s xmas` (`-sX`) | raw IPv4 | FIN+PSH+URG |
| ACK | `-s ack` (`-sA`) | raw IPv4 | Firewall mapping; never "open" |
| SCTP INIT | `-s sctp` (`-sY`) | raw IPv4 | INIT-ACK → open, ABORT → closed, silence → filtered |
| IP protocol | `-s ip-proto` (`-sO`) | raw IPv4 | Protocol-unreachable → closed; any response → open |
| Idle (zombie) | `-s idle` (`-sI`) + `--zombie <IP>` | raw IPv4 | IP-ID delta: +1 closed, +2 open, noise/filtered otherwise |

Raw techniques run one probe per target/port pair through the stateless
correlation store, honour TTL overrides, fragmentation, spoofed source
addresses, and source-port overrides. Raw scanning is **IPv4-only**.

---

## Host discovery

Discovery mode is selected with `--discovery <mode>` (also `nosk discover`):

| Mode | Behaviour |
| --- | --- |
| `arp` | Linux `AF_PACKET` broadcast ARP; captures MACs. Falls back to ICMP, then TCP |
| `icmp` | Raw ICMP echo; falls back to TCP when unprivileged |
| `tcp` | Connect probes to common ports (configurable with `--discovery-ports`) |
| `udp` | UDP supplement after TCP |
| `all` (default) | ARP (Linux, privileged) → ICMP (privileged) → TCP for remaining targets |
| `none` | Skip discovery and scan every target |

ARP/ICMP discovery requires root or `CAP_NET_RAW`. Linux privileges are detected
via euid 0 **or** the effective `CAP_NET_RAW` bit, so a `setcap`-installed binary
works without sudo:

```sh
sudo setcap cap_net_raw+ep /usr/local/bin/nosk
```

Discovery results include the MAC address where the backend can observe it, and
`nosk discover` prints MACs in both text and JSON output.

---

## Service and version detection

Detection runs automatically after every port scan (disable with
`--no-service-detect`; force on with `--service-detect` / `-sV`). It is entirely
data-driven:

1. For each **open** TCP/UDP port, look up probes by `(port, protocol)` in the
   signed service pack.
2. If the pack has no TCP probe for a port, try generic fallbacks: a NULL banner
   read, an HTTP request, and a TLS ClientHello.
3. Match responses against ordered regex rules with `$1`–`$9` capture
   substitution for products/versions.
4. Report hard matches immediately; keep soft matches only if no hard match is
   found. Confidence is 100 for specific hard matches, 90 for generic hard
   matches, and 55 for soft/informational matches.
5. Cache regexes and identical responses across the scan to avoid redundant
   work and probes.

The shipped pack contains **50 probes / 95 match rules**, including the most
common internet services, TLS-wrapped endpoints, database handshakes, container
APIs (Docker, Kubernetes), Elasticsearch/Kibana, remote desktop, X11, and UDP
DNS/NTP/SNMP/mDNS/SSDP. Detection is concurrent with a bounded 32-session
semaphore, so wide scans stay fast.

Example:

```console
$ nosk scan 192.0.2.10 -p 22,80,443 -s connect
Nosk scan report for 192.0.2.10
Host is UP (3 open ports)
22/tcp   open  ssh   OpenSSH 9.6p1                   (4ms)
80/tcp   open  http  nginx 1.24.0                    (5ms)
443/tcp  open  https TLS                             (6ms)
```

---

## OS fingerprinting

`--os` runs after the promotion deep phase, only for promoted hosts:

1. On a privileged host the **active suite** sends the 16 Nmap-style probes
   (TSEQ SEQ/OPS/WIN/ECN, T1–T7, U1, IE) and extracts per-response observations:
   TTL, TCP window, DF, IP-ID, MSS, TCP option order, timestamps, flags,
   sequence/acknowledgment numbers and ICMP type/code.
2. The observations are matched against the signed `packs/os.nosk` corpus
   (**83 signatures**, accuracy 60–98) and the highest-accuracy match becomes
   `HostResult.os`.
3. Unprivileged runs fall back to TTL/window observations already present in the
   port results, then report zero matches honestly.

Active fingerprinting is IPv4-only and targets TCP port 80 plus UDP 33434; hosts
with an open TCP port give the richest signatures, but closed-port RSTs and ICMP
still yield TTL/window matches. The signature corpus is external data — extend
it via `xtask` and signed packs, never in analyzer code.

---

## Enrichment

Enrichment runs after the deep phase and before reporting. It is opt-in: build
with `--features enrich` (release binaries do not enable it by default because
it links a TLS HTTP client).

```sh
nosk scan 192.0.2.10 -p 22,80,443 --enrich shodan
nosk scan 192.0.2.0/24 -p top:100 --enrich shodan --enrich osv --enrich-rate 2
```

| Provider | Input | Adds | Key |
| --- | --- | --- | --- |
| `shodan` | target IPv4 | passive port observations, hostnames, CPE/vuln findings (InternetDB, keyless) | none |
| `osv` | service CPE + version | CVE findings (`kind: "vuln"`) | none |
| `vulners` | service CPE + version | CVE findings | `NOSK_VULNERS_API_KEY` |

- Requests are rate-limited to `--enrich-rate` (default 1.0 req/s) and bounded by
  a 10 s timeout; individual provider failures are logged and never abort the
  report.
- Enriched fields are attributable (`PassiveObservation.source`,
  `ScriptFinding.name`) and **never overwrite** active ports, services or OS
  matches. Passive observations live in `HostResult.passive`.
- Reverse-DNS enrichment fills `hostname` only when discovery did not already
  provide one.

---

## WASM extensions

Build with `--features wasm` to link the wasmtime runtime. Modules are
`.wasm` (or `.wat` for development) files with a sidecar
`<name>.manifest.toml`; modules are discovered from `--wasm <DIR>` (repeatable),
`$NOSK_SCRIPT_DIR`, or `packs/scripts/`.

```sh
# List loaded modules and their seams/capabilities.
nosk script list

# Apply detectors and transformers after the deep phase.
nosk scan 192.0.2.10 -p 22,80,443 --wasm examples/wasm --script http-title
```

The runtime enforces, at **instantiation** time, the capabilities declared in
the manifest (`network = ["tcp"|"udp"|"dns"|"icmp"]`, `fs`, `secrets`,
`intrusive`). A module that imports an ungranted host function fails before any
instruction runs. Default budgets are 100M fuel, 64 MiB memory, 5 s
detector/transformer wall clock, and 30 s for probe builders; entry points and
the JSON ABI are documented in `crates/nosk-wasm`, with examples under
[`examples/wasm/`](examples/wasm/README.md).

- **Probe builder** (`build`): returns payload bytes + TCP flags. Only modules
  with manifest `priority > 100` override built-in probes; the raw engine
  consults them at dispatch.
- **Detector** (`detect`): receives a port result and appends
  `HostResult.scripts` findings.
- **Transformer** (`transform`): returns field patches (address, MAC, hostname,
  service/banner redaction) applied before reporting.

## AI probe policy

Build with `--features onnx` to link ONNX Runtime (the `ai`-only build ships the
heuristic policy). `--ai-policy <model.onnx>` loads a model with the documented
contract: input `[1,12]` scan-state features, output `[1,N]` action logits. The
session is cached and shared; the engine evaluates the policy periodically
during async dispatch, applying backoff, reduced concurrency, technique
switches, or a stop. Without a model the heuristic policy runs, and
`--mutate <0-3>` controls payload mutation.

A tiny fixture model ships at [`packs/rl-policies/policy.onnx`](packs/rl-policies/),
generated reproducibly by `packs/rl-policies/generate_policy.py`, together with
its action mapping in `policy.json`.

```sh
nosk scan 192.0.2.0/24 -p top:100 --ai-policy packs/rl-policies/policy.onnx
```

---

## Output formats

| Sink | Flag | Description |
| --- | --- | --- |
| Normal | `-o normal` (default) | Human-readable report |
| XML | `-o xml` / `-oX file.xml` | Nmap-compatible `<nmaprun>` with structured `<service>`/`<cpe>` elements |
| JSON-lines | `-o json` / `--json` | One JSON object per line; consumable by `nosk explain` |
| CSV | `-o csv` | Fixed columns: ip, hostname, port, proto, state, service, product, version, rtt, mac, os |
| SARIF | `-o sarif` / `-oS` | CI-security integration |
| Grepable | `-o grep` / `-oG` | One-line-per-host Nmap-style output |

Sinks stream incrementally by default: each host record is written and flushed
as soon as it is available. Pass `--buffer` when a consumer needs a complete
document before reading. The XML sink is validated against the bundled Nmap DTD
in the test suite (`tests/fixtures/nmap.dtd`).

Reports show **only open ports by default**; pass `--show-all-ports` to keep
closed and filtered states. `--explain` adds provenance and response evidence,
including the evidence kind: on the **raw transport** it shows the exact packet
bytes that decided each verdict (`evidence=captured`); on the **async transport**
it shows the syscall-derived verdict (`evidence=synthetic(connect)` or
`evidence=synthetic(sendto/recv)`), because the deciding packet is consumed by
the OS and never reaches the scanner. Use `--output-file <path>` (or Nmap's
`-oX file`, `-oX -` for stdout).

---

## Configuration file

Load a TOML configuration with `--config <file>`; CLI flags override file
values:

```toml
targets = ["192.0.2.0/28"]
ports = "22,80,443,8000-8100"

[timing]
template = "T4"
initial_rtt = "500ms"
max_rtt = "5s"
parallelism = 256
retries = 1

[discovery]
mode = "tcp"

[output]
sinks = ["normal", "json"]
```

The schema mirrors `ScanConfig` in `crates/nosk-common/src/config.rs`; see
[examples/noskscan.toml](examples/noskscan.toml) for a complete example.

Every CLI flag has a documented runtime consumer (enforced by
`every_cli_flag_has_a_consumer` in `crates/nosk-cli/src/lib.rs`). In 0.1.1 the
inert `--decoy` / `--decoy-ratio` flags were removed: they implied scan shaping
that never happened. `--ttl`, `--tos`, `--fragment`, `--ip-id`,
`--source-port`, `--no-randomize` and `--seed` are wired into the raw engine.

---

## Signed packs

Fingerprint data lives in signed external packs rather than in the binary:

- `packs/service.nosk` — service probes, match rules, and the `top:N` port table
- `packs/os.nosk` — OS signatures
- `packs/manifest.toml` — trusted Ed25519 public keys

Packs use the `NOSKPK01` container: a TOML header with the body SHA-256 and an
Ed25519 signature, followed by a bincode body. `PackLoader` verifies the digest
and signature before deserializing.

```sh
nosk packs list                  # list and inspect headers
nosk packs verify                # verify every pack
nosk packs show packs/service.nosk
cargo run -p xtask -- packs      # regenerate signed packs (dev workflow)
nosk packs keygen --dir mypack   # create a new signing key + manifest
```

`--allow-unsigned-packs` is available for local development and logs a warning.
The human-readable mirrors under `packs/src/` make review possible without
unpacking the binary containers.

---

## Architecture

Eleven library crates plus the CLI binary, with a strict dependency direction:

| Crate | Responsibility |
| --- | --- |
| `nosk-common` | Configuration, domain types, errors, logging, metrics |
| `nosk-transport` | `Transport` trait, async sockets, raw IPv4, Linux `AF_PACKET` L2/ARP, ICMP discovery, interface enumeration/binding |
| `nosk-core` | Planner, scheduler, correlation stores, unified verdict channel, promotion pipeline, async/raw engines, discovery |
| `nosk-probes` | Service/version detection and OS signature matching |
| `nosk-packs` | Signed pack format, Ed25519 verification, loader |
| `nosk-report` | Normal, XML, JSON-lines, CSV, SARIF, and grep sinks |
| `nosk-tga` | 6Scan, RGen, and PMAPD IPv6 target generation |
| `nosk-ai` | Heuristic policy, payload mutation, protocol selection, traffic mimicry |
| `nosk-wasm` | Stable WASM extension ABI seam |
| `nosk-enrich` | Post-scan enrichment provider seam |
| `nosk-cli` | The `nosk` binary |
| `xtask` | Pack generation and local quality-gate automation |

**Non-negotiable invariants:** capability-aware transports (no silent
degradation), interchangeable stateful/stateless correlation stores, signed
external data, and WASM as the single extension ABI. See
[docs/architecture.md](docs/architecture.md) for the data flow and details.

Data flow: target expansion → discovery (ARP/ICMP/TCP/UDP) → probe dispatch and
correlation → service/version detection → reporting.

---

## Quality gates and testing

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --locked
cargo build --release --locked --no-default-features --features async,raw
cargo run -p xtask -- packs && ./target/release/nosk packs verify
```

The suite contains 142 tests: unit tests for packet/checksum/ARP/correlation
logic, pack parsing and signing, configuration parsing, report sinks, discovery
planning and fallbacks, plus loopback integration tests for connect scans and
service detection. No test requires root, Linux, or external network access;
Linux-only runtime paths are gated/`#[ignore]`-d.

Linux cross-compilation checks (from any host with the targets installed):

```sh
cargo check --workspace --all-targets --target x86_64-unknown-linux-gnu
cargo check --workspace --all-targets --target aarch64-unknown-linux-gnu
```

---

## Release process

Releases are tag-driven by
[`.github/workflows/release.yml`](.github/workflows/release.yml):

1. Push a tag matching `v*` (for example `git tag v0.4.0 && git push origin v0.4.0`).
2. CI builds release binaries for **macOS arm64**, **macOS x86_64**, **Linux
   x86_64**, and **Linux arm64** (`gcc-aarch64-linux-gnu` cross-compile).
3. Each job packages a tarball, a standalone binary, and a SHA-256 checksum.
4. A GitHub Release is created and **all four binaries/archives are attached**
   automatically. `workflow_dispatch` can be used to dry-run the build without
   publishing.

Local packaging uses the same script:

```sh
./scripts/package.sh --target aarch64-apple-darwin
./scripts/package.sh --target x86_64-unknown-linux-gnu
```

---

## Known limitations and roadmap

NoskScan is honest about what is and is not implemented. The full, source-linked
gap analysis lives in [docs/roadmap.md](docs/roadmap.md). The main items:

- **Promotion pipeline**: wired end to end as of 0.2.0 (unified verdict channel,
  per-host promotion events, deep-phase gating). Remaining debt: the deep phase
  still uses async OS sockets rather than a `StatefulStore`-backed packet path,
  and `ScanPhase::Deep` is reserved but not emitted yet.
- **AF_XDP and passive pcap**: declared feature flags, no backends compiled.
- **WASM and ONNX are opt-in**: release binaries are built with the default
  features (`raw,async`) and do not link wasmtime or ONNX Runtime; build with
  `--features wasm`/`--features onnx` to enable them. ONNX policy evaluation is
  wired into the async dispatch loop; the raw sweep uses the heuristic only.
- **Engine-side deep phase**: promotions are consumed by the CLI, and
  `ScanPhase::Deep` is reserved but not emitted; the deep path still uses async
  OS sockets rather than `StatefulStore`-driven packets.
- **Enrichment**: implemented behind the opt-in `enrich` feature; Vulners needs
  `NOSK_VULNERS_API_KEY`. A signed vulnerability pack (`vuln.nosk`) is not part of
  this release — providers query live APIs.
- **Layer-2 as a scan transport**: `L2Transport` powers ARP discovery; the engine
  does not yet select it for port scanning.
- **Benchmarks**: permutation throughput, stateful-store cycles, promotion
  policy, a /8 bounded-memory acceptance test and 100k-host sink throughput are
  in place; 1M pps AF_XDP/raw packet-rate benchmarks still need the AF_XDP
  backend.

Linux runtime behaviour for `AF_PACKET`/ARP/ICMP is compile-verified in CI but
has not been exercised on physical Linux hardware in this development
environment; see the checklist in [docs/linux.md](docs/linux.md).

---

## Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| `insufficient privileges for raw transport` | Run with `sudo`, or grant `CAP_NET_RAW` (`setcap cap_net_raw+ep <path>` on Linux) |
| `no route to ... on interface` (L2) | Target is off-link and no default gateway exists for the selected interface |
| ARP discovery falls back to TCP | Not on Linux, no MAC/IPv4 on the interface, or missing privileges |
| `service pack unavailable` | Run from the repository or point `--packs-dir` at a directory containing signed packs |
| `top:N requires a signed service pack` | `top:N` needs `packs/service.nosk`; run `cargo run -p xtask -- packs` |
| Empty/odd service names | Detection is best-effort; tune the signed pack rather than the binary |
| macOS firewall drops raw replies | Allow the terminal/binary in System Settings → Network, or use connect scans |

Logging: `-v` increases verbosity, `--explain` adds evidence to the report,
`--no-color` disables ANSI colour.

---

## Security & legal

- **Only scan hosts you own or have explicit written permission to test.**
  Unauthorized scanning can violate computer-misuse laws, cloud terms of service,
  and network policies.
- Raw sockets require elevated privileges. Prefer `CAP_NET_RAW` over running as
  root where your platform supports it.
- Signed packs are verified before use; do not disable verification in
  production. The repository's development signing seed is not committed.
- Report security issues privately as described in [SECURITY.md](SECURITY.md).
  Do not open public issues for vulnerabilities.

---

## Contributing

Issues and pull requests are welcome. Please read
[CONTRIBUTING.md](CONTRIBUTING.md) for the workflow, code style, and the
mandatory quality gates before opening a PR. This project follows the
[Contributor Covenant](https://www.contributor-covenant.org/) code of conduct:
be respectful and constructive.

---

## License

Licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE) for
the full text. By contributing you agree that your contributions are licensed
under the same terms.

Copyright © 2026 NoskScan contributors.
