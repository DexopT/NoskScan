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

| Capability | macOS (arm64/x86_64) | Linux (x86_64/aarch64) |
| --- | --- | --- |
| Async TCP connect scan | ✅ unprivileged | ✅ unprivileged |
| Async UDP scan | ✅ unprivileged | ✅ unprivileged |
| Raw IPv4 SYN/FIN/NULL/XMAS/ACK | ✅ root | ✅ root or `CAP_NET_RAW` |
| ICMP echo discovery | ✅ root | ✅ root or `CAP_NET_RAW` |
| `AF_PACKET` layer-2 / ARP discovery | ❌ (Linux-only backend) | ✅ root or `CAP_NET_RAW` |
| Service/version detection | ✅ (TCP + UDP) | ✅ (TCP + UDP) |
| OS signature matching | ✅ (limited observations) | ✅ (limited observations) |
| AF_XDP transport | ❌ not compiled | ❌ not compiled |
| Passive capture (pcap) | ❌ not compiled | ❌ not compiled |
| WASM extension runtime | ⚠️ ABI seam only | ⚠️ ABI seam only |
| ONNX AI policy | ⚠️ heuristic only | ⚠️ heuristic only |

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
curl -LO https://github.com/DexopT/NoskScan/releases/latest/download/noskscan-0.2.0-aarch64-apple-darwin.tar.gz
shasum -a 256 -c noskscan-0.2.0-aarch64-apple-darwin.tar.gz.sha256
tar -xzf noskscan-0.2.0-aarch64-apple-darwin.tar.gz
sudo install -m 0755 noskscan-0.2.0-aarch64-apple-darwin/bin/nosk /usr/local/bin/nosk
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
| `enrich` | ❌ | Post-scan enrichment providers (wiring lands in 0.3.0) |
| `ai` | ❌ | AI policy seam; no ONNX runtime is linked yet (0.4.0) |
| `wasm` | ❌ | WASM extension ABI seam; no `wasmtime` runtime is linked yet (0.4.0) |
| `afxdp` | ❌ | AF_XDP zero-copy backend (0.5.0) |
| `passive` | ❌ | Passive capture backend (0.5.0) |

`nosk --version` prints the compiled feature set, for example:

```console
$ nosk --version
nosk 0.2.0 (features: raw,async)
```

The minimal build remains supported and is what CI verifies:

```sh
cargo build --release --locked --no-default-features --features async,raw
```

### What 0.2.0 adds

- **Unified verdict channel**: both the raw and async engines emit `ScanVerdict`
  events through one channel; a single merger assembles every `PortResult`, so
  provenance and evidence cannot drift between transports.
- **ZMap-style permutation** applied to both sweeps, reproducible with `--seed`.
- **Promotion pipeline**: `--promote on-any-response` (default),
  `--promote on-open-only`, or `--promote never`. The deep service/version and
  OS phase runs only for promoted hosts, and `nosk` logs the promoted count.
- **Evidence fidelity**: `Captured` (raw bytes seen on a socket) vs
  `Synthetic { syscall }` (OS verdict), surfaced by `--explain`.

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

# 10. IPv6 target generation, optionally followed by a scan.
nosk tga 2001:db8::/32 --seed 2001:db8::1 --count 64
nosk tga 2001:db8::/32 --seed 2001:db8::1 --scan -p top:100
```

---

## Scanning techniques

| Technique | Flag / config | Backend | Notes |
| --- | --- | --- | --- |
| TCP connect | `-s connect` (`-sT`) | async | Unprivileged, full TCP handshake |
| UDP | `-s udp` | async | ICMP error correlation |
| SYN | `-s syn` (`-sS`) | raw IPv4 | Half-open, stateless correlation |
| FIN | `-s fin` (`-sF`) | raw IPv4 | RFC-correct `open\|filtered` |
| NULL | `-s null` (`-sN`) | raw IPv4 | No TCP flags |
| XMAS | `-s xmas` (`-sX`) | raw IPv4 | FIN+PSH+URG |
| ACK | `-s ack` (`-sA`) | raw IPv4 | Firewall mapping; never "open" |
| SCTP / IP-proto / idle | — | — | Parsed but rejected with an explicit `TransportUnavailable` error |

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

## Output formats

| Sink | Flag | Description |
| --- | --- | --- |
| Normal | `-o normal` (default) | Human-readable report |
| XML | `-o xml` / `-oX file.xml` | Nmap-compatible `<nmaprun>` with structured `<service>`/`<cpe>` elements |
| JSON-lines | `-o json` / `--json` | One JSON object per line; consumable by `nosk explain` |
| CSV | `-o csv` | Fixed columns: ip, hostname, port, proto, state, service, product, version, rtt, mac, os |
| SARIF | `-o sarif` / `-oS` | CI-security integration |
| Grepable | `-o grep` / `-oG` | One-line-per-host Nmap-style output |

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

1. Push a tag matching `v*` (for example `git tag v0.2.0 && git push origin v0.2.0`).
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
- **OS fingerprinting**: the matcher works; the specification's 16-probe
  OS suite is not implemented, and the starter `os.nosk` has 5 signatures.
- **AF_XDP and passive pcap**: declared feature flags, no backends compiled.
- **WASM runtime and ONNX policy**: ABI/heuristic seams exist; no `wasmtime` or
  `ort` runtime is linked.
- **Technique coverage**: SCTP, IP-protocol, and idle scanning return explicit
  "unavailable" errors.
- **Layer-2 as a scan transport**: `L2Transport` powers ARP discovery; the engine
  does not yet select it for port scanning.
- **Performance targets** from the specification (1M pps AF_XDP, 100k pps raw)
  are not benchmarked in this repository.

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
