# noskscan architecture

This document is the maintainer-facing summary of how the workspace is put
together and which design contracts must not be broken. It describes the code as
it exists today; differences from the original specification are collected in
[roadmap.md](roadmap.md).

## Workspace and dependency direction

Every crate has one job and depends only on crates below it. Nothing depends on
`nosk-cli`, and the low-level crates never depend on the orchestration or output
layers.

```
                       nosk-cli (binary `nosk`)
             ┌───────────────┼──────────────────────────┐
             ▼               ▼                          ▼
        nosk-core       nosk-probes                 nosk-report
        ┌────┴────┐      ┌────┴─────┐                   │
        ▼         ▼      ▼          ▼                   ▼
  nosk-transport  nosk-common  nosk-packs        nosk-core + nosk-common
        │             ▲           │
        └─────────────┘           │
                                  ▼
                            nosk-common

  Leaves/side crates: nosk-tga, nosk-ai, nosk-wasm, nosk-enrich
  (each depends on nosk-common; nosk-ai also on nosk-transport,
   nosk-enrich also on nosk-core and nosk-packs)
```

| Crate | Responsibility | Source |
| --- | --- | --- |
| `nosk-common` | `ScanConfig`, domain types (`PortState`, `ScanTechnique`, `Interface`, …), typed errors, logging, metrics | `crates/nosk-common/src` |
| `nosk-transport` | `Transport` trait + `TransportCaps`, async sockets, raw IPv4 backend, Linux AF_PACKET L2/ARP transport, ICMP echo discovery, interface enumeration | `crates/nosk-transport/src` |
| `nosk-core` | Planner/target expansion, rate control, correlation stores, promotion policy, async and raw engines | `crates/nosk-core/src` |
| `nosk-packs` | Pack container, Ed25519 verification, loader | `crates/nosk-packs/src` |
| `nosk-probes` | Service/version detection and OS signature matching from signed packs | `crates/nosk-probes/src` |
| `nosk-report` | Normal, XML, JSON-lines, CSV, SARIF, grep sinks | `crates/nosk-report/src` |
| `nosk-tga` | Scan6, RGen, and PMAPD IPv6 target generation | `crates/nosk-tga/src` |
| `nosk-ai` | Policy trait, heuristic policy, payload mutator, protocol selector, mimicry | `crates/nosk-ai/src` |
| `nosk-wasm` | Stable WASM ABI seam (`ScriptHost`, registry, manifests) | `crates/nosk-wasm/src` |
| `nosk-enrich` | Attributable post-scan enrichment providers | `crates/nosk-enrich/src` |
| `nosk-cli` | Flag parsing/normalization, config assembly, phase ordering, reporting | `crates/nosk-cli/src` |
| `xtask` | Reproducible signed-pack generation and local quality gate | `xtask/src/main.rs` |

`nosk-cli` is the only crate that depends on the whole workspace. The engine
crates know nothing about report formats, and the transport crate knows nothing
about probes or packs.

## Non-negotiable invariants

### 1. Capability-aware `Transport`

Every backend declares what it can actually do; the engine never infers
capability from the platform or from a flag. The contract lives in
`crates/nosk-transport/src/traits.rs`:

```rust
pub struct TransportCaps {
    pub zero_copy: bool,
    pub raw: bool,
    pub spoofing: bool,
    pub l2: bool,
    pub passive: bool,
    pub max_batch: usize,
}
```

`TransportCaps::satisfies` is the compatibility check: a required capability
that is absent fails the check, and callers must report that failure rather than
emulate it. `Transport` is deliberately small (`caps`, `send_batch`,
`recv_batch`, `name`); backends own packet construction and checksums.

Current backends:

| Backend | Status | Declared capabilities |
| --- | --- | --- |
| `AsyncTransport` (`async_.rs`) | compiled on all targets | no raw/spoofing/L2/passive, `max_batch = 1024` |
| `RawTransport` (`raw.rs`) | compiled on macOS/Linux | `raw = true`, `spoofing = true`, `l2 = false`, `max_batch = 64` |
| `L2Transport` (`l2.rs`) | Linux only (`AF_PACKET`); stub on other platforms | `raw = true`, `spoofing = true`, `l2 = true`, `max_batch = 64` |
| AF_XDP | not compiled; `--transport afxdp` returns "not compiled into this build" | (would be `zero_copy`/`raw`/`spoofing`/`l2`) |
| passive pcap | not compiled; `--transport passive` returns an explicit error | `passive = true` |

The raw backend builds IPv4/TCP/UDP/ICMP headers in user space and writes them
through `IPPROTO_RAW`/`IP_HDRINCL`. It is IPv4-only, requires elevated
privileges, reports `l2 = false`, and therefore does not provide ARP or
Ethernet-layer addressing. Its sockets are best-effort bound to the selected
interface through `sys::bind_to_interface` (`SO_BINDTODEVICE` on Linux,
`IP_BOUND_IF` on macOS).

`L2Transport` is the Linux `AF_PACKET`/`SOCK_RAW`/`ETH_P_ALL` counterpart. It
builds complete Ethernet + IPv4 frames, resolves neighbors with ARP (with a
cache and default-gateway lookup), and reports `l2 = true`. The public API is
identical on non-Linux platforms, where every operation returns
`Error::TransportUnavailable`. The CLI/engine does not expose `L2Transport` as a
selectable scan transport; the engine currently uses the exported
`arp_discover(interface, targets, timeout)` helper for host discovery.
`icmp_echo_discover` in `discovery.rs` provides raw ICMP echo discovery on
macOS and Linux when privileged.

### 2. `CorrelationStore` duality

One trait, two interchangeable implementations, in
`crates/nosk-core/src/correlation/`:

- `StatelessStore` + `Permutation` (`stateless.rs`): a multiplicative-group
  pseudorandom permutation with cycle walking. It stores only in-flight probes,
  never the target set, so memory is O(in-flight). `Permutation` is unit-tested
  at small boundaries.
- `StatefulStore` (`stateful.rs`): hash map keyed by destination/destination
  port/source port/protocol, with RFC 6298 RTT estimation
  (`MIN_RTO = 250 ms`, EWMA `alpha = 0.125`, `beta = 0.25`), retransmission
  budget, and `reap`-driven expiry.

Both implement `CorrelationStore` (`register`, `on_packet`, `reap`,
`in_flight`), and both produce `Verdict`s carrying `ResponseEvidence` (raw bytes,
parsed view, `matched_on` rule name, RTT). The raw sweep in
`crates/nosk-core/src/engine.rs` drives `StatelessStore`; the async engine probes
through OS sockets and synthesizes evidence instead of replaying packets through
a store. The trait is the seam that lets a stateful packet path be added without
changing the result model.

### 3. WASM extension seams

`crates/nosk-wasm/src/lib.rs` defines the stable host ABI: `ScriptContext`,
`ScriptOutput`, `ModuleManifest`, `ScriptHost`, `Registry`, and
`API_VERSION = 1`. The rest of the workspace depends only on these types. In the
default build `host()` returns `Error::TransportUnavailable` ("WASM scripting is
not compiled into this build"), and `nosk script list` prints that the runtime is
unavailable. No WASM runtime dependency is compiled in, so a script invocation
fails loudly instead of silently doing nothing.

### 4. Fingerprint, seed, and policy data in signed packs

Pack data is not compiled into the binary. `packs/service.nosk`, `packs/os.nosk`,
and `packs/manifest.toml` are committed; `cargo xtask packs` regenerates them
from `xtask/src/main.rs`.

The container format (`crates/nosk-packs/src/format.rs`) is:

```
"NoskPK01" | u32-le header length | TOML PackHeader | bincode body
PackHeader { format, kind, version, signature: "ed25519:…", body_sha256 }
```

`PackLoader` (`crates/nosk-packs/src/loader.rs`) reads the manifest's
`[keys] default` public key, verifies the SHA-256 digest and Ed25519 signature
over the body, and only then deserialises with bincode. `--allow-unsigned-packs`
downgrades verification failures to warnings for local development. The service
pack supplies probe payloads, match rules, and the `top:N` port-frequency table;
the OS pack supplies signature tests and accuracy/CPE data. The only
scanner-visible protocol payloads still compiled into the engine are the small
UDP payload table in `engine.rs` and the generic HTTP fallback used when an open
port is outside the pack's table (`crates/nosk-probes/src/version.rs`).

## Data flow

The current CLI pipeline (`crates/nosk-cli/src/lib.rs`, `run_scan`) is:

1. **Parse and normalize.** Clap parses the command; Nmap-style flags are
   rewritten (`-sS`, `-Pn`, `-oX`, `-sV`, `-O`, …) and an invocation without a
   subcommand is retried as `scan`, so `nosk -sS -Pn -p80,443 192.0.2.10` works.
   `ScanConfig` is then assembled from the optional TOML file plus flags and
   validated.
2. **Load packs.** Resolve the pack directory (`--packs-dir`, config, then the
   workspace `packs/` fallback), load and verify the service pack (and the OS
   pack when `--os` is set).
3. **Backend selection.** `nosk_core::select_backend` rejects an explicit
   backend that is unavailable. `auto` selects the async backend. Raw-requiring
   techniques in `auto` degrade to `connect` with a warning; an explicit
   `--transport raw` without privilege is a hard error.
4. **Target expansion.** `TargetSet::expand` turns CIDR blocks, ranges, and
   hostnames into concrete addresses (default ceiling: 1,048,576 addresses).
   IPv6 pattern targets are rejected here and require the `tga` subcommand.
5. **Discovery.** The engine builds an ordered `discovery_plan` from the
   requested mode and locally available methods. ARP is available only on Linux
   with `AF_PACKET`, root, and an interface that has both an IPv4 address and a
   MAC (`arp_discovery_available`); ICMP echo needs root. Effective plans:
   `none` scans every target, `tcp` uses TCP connect, `udp` uses TCP then UDP,
   `icmp` uses ICMP then TCP, `arp` uses ARP then ICMP then TCP when a capability
   is missing, and `all` runs ARP, then ICMP, then TCP for the hosts still
   unaccounted for. Each step only sees the targets not yet found. Discovery
   returns `DiscoveredHost { addr, mac }`; ARP replies populate the MAC, which
   `run_async` copies onto `HostResult.mac`, and `nosk discover` prints it in
   normal and JSON output. The one-shot raw sweep does not run discovery.
6. **Port expansion and dispatch.** The port spec (`22,80`, `top:N`, …) expands
   to a set. The async engine spawns bounded tasks (semaphore = parallelism),
   meters them through a token bucket and AIMD controller, applies delay/jitter,
   and retries filtered probes up to the retry budget. Only `connect` and `udp`
   are supported by the async engine; the raw engine handles SYN/FIN/NULL/XMAS/
   ACK sweeps for IPv4.
7. **Unified verdict channel.** Raw packets are correlated through
   `StatelessStore`; async probes use the OS verdict and build synthetic
   `ParsedPacket` evidence. Both engines emit a `ScanVerdict { key, state,
   evidence, provenance, phase }` through one `mpsc` channel. A single merger
   (`merge_verdict`) assembles every `PortResult` and mutates host port state;
   probes never construct results directly. Provenance is
   `Active { backend, technique, shard }`, and `ResponseEvidence.kind` records
   whether the evidence is `Captured` (raw transport bytes) or
   `Synthetic { syscall }` (async OS verdict).
8. **Promotion.** After the sweep is merged, `build_promotions` maps
   `ScanConfig.promotion` (`on-any-response`, `on-open-only`, `never`) through
   `PromotionRule`/`PromotionPolicy`, and emits at most one `PromotionEvent` per
   host with the fastest firing verdict's evidence and `promoted_ports`. The
   events are advisory: `nosk-core` has no dependency on the probe pack. The CLI
   reads `ScanOutcome.promotions` and runs the deep phase only for those hosts.
   With `--promote never` the deep phase is skipped entirely; the sweep results
   stay complete in `ScanOutcome.hosts`.
9. **Service/version detection (deep phase).** `nosk_probes::detect_services_where`
   considers open, unidentified TCP or UDP ports only on hosts accepted by the
   promotion filter (UDP only when the pack has a matching probe). Candidates run concurrently with a 32-session semaphore and are
   applied back deterministically by index. Per port, the plan is the pack's
   probes for that `(port, protocol)` capped at four; for TCP with no pack probe
   it falls back to the pack's `null`, `http`, and `tls` probes. TCP sends the
   payload and reads with a bounded idle window to assemble split banners; UDP
   sends a datagram and waits for one reply. Responses are matched with pack
   regexes, `$1..$9` version templates are substituted, and confidence is 100
   (product/version hard match), 90 (generic hard match), or 55 (soft match).
   Matches and compiled regexes are cached for the scan. The result is
   `Service { name, product, version, cpe, banner, confidence }`; port state is
   never changed by detection.
10. **OS fingerprinting (optional, promoted hosts only).** On a privileged host,
    `--os` sends the 16-probe Nmap-style suite (TSEQ SEQ/OPS/WIN/ECN, T1–T7, U1,
    IE) through `RawTransport`. `nosk-probes/src/os/extract.rs` derives
    observations (TTL, TCP window, DF, IP-ID, MSS, option order, timestamps,
    flags, sequence/acknowledgment, ICMP type/code) and `match_os` ranks them
    against the signed 83-signature `os.nosk`. Unprivileged runs fall back to
    TTL/window evidence from existing port results and warn when nothing matches.
11. **Enrichment (opt-in).** When built with `--features enrich`, selected
    providers (Shodan InternetDB, OSV, Vulners) run after the deep phase on a
    blocking path with a shared rate limiter, per-request timeout, and
    attributable results (`PassiveObservation.source`, `ScriptFinding.name`)
    that never overwrite active scan data. Reverse DNS fills only empty
    hostnames.
12. **WASM extensions (opt-in).** A wasmtime runtime instantiates modules with
    manifest-granted capabilities only; probe builders override raw payloads
    above priority 100, detectors append findings after the deep phase, and
    transformers patch host fields before reporting. Budgets: 100M fuel, 64 MiB,
    5 s/30 s wall clock.
13. **AI policy (opt-in).** `nosk-ai` builds a 12-feature scan state; the engine
    loads `--ai-policy` through ONNX Runtime (or the heuristic), evaluates it
    periodically during async dispatch, and applies backoff/concurrency/stop
    actions. Raw sweeps use the heuristic only.
14. **Reporting.** By default only open ports are retained. `nosk-report`
    streams the same `Report` view through every requested sink (header → each
    host flushed immediately → footer, with `--buffer` restoring whole-document
    rendering) to stdout or `--output-file`. The XML sink is validated against
    `tests/fixtures/nmap.dtd`. `--explain` adds provenance/evidence to the
    human-readable sinks.

## Transport capability matrix and degradation rules

Scan backends:

| Request | Async backend | Raw backend | L2 backend |
| --- | --- | --- | --- |
| `connect` | yes | (not handled; async only) | (not handled) |
| `udp` | yes | yes | yes |
| `syn`/`fin`/`null`/`xmas`/`ack` | no | yes (IPv4) | yes |
| `sctp`, `ip-proto` | no — explicit `TransportUnavailable` | yes | yes |
| `idle` (+ `--zombie`) | no | yes | no |
| IPv6 targets | yes | no — explicit error | no |
| Spoofed source | no | yes (`spoof_src`) | yes |
| Layer-2 frame transport | no | no | yes (`--transport l2`) |
| AF_XDP / passive | no | no (not compiled) | no |

Discovery (`discovery_plan` in `engine.rs`):

| Mode | Plan | Requirements |
| --- | --- | --- |
| `none` / `--skip-discovery` | no discovery; scan every target | — |
| `tcp` | TCP connect to discovery ports | none |
| `udp` | TCP, then UDP ping | none |
| `icmp` | ICMP echo, TCP if unavailable | root for ICMP |
| `arp` | ARP, then ICMP, then TCP if unavailable | Linux + root + AF_PACKET + IPv4/MAC interface for ARP |
| `all` (default) | ARP if available, ICMP if root, then TCP for the rest | as above |

Only the ARP step yields a MAC address; ICMP/TCP/UDP discovery yields the
address only.

Rules enforced in `engine.rs`:

- `TransportChoice::Auto` never silently pretends: unsupported raw techniques
  fall back to `connect` and log a warning.
- Explicitly requesting an unavailable backend/technique returns a descriptive
  error (`Error::Privilege` or `Error::TransportUnavailable`).
- Privilege is checked before a raw path runs. `is_privileged()` accepts
  `geteuid() == 0`; on Linux it also accepts an effective `CAP_NET_RAW`
  capability read from `/proc/self/status` (`CapEff` bit 13), so file
  capabilities work for raw, ICMP, and `AF_PACKET` paths. This also gates ARP
  and ICMP discovery.
- Discovery degrades in the documented order with a warning when a requested
  method is unavailable, and only falls back to TCP after a raw discovery
  failure.
- Interface selection (`interfaces::select_interface`) uses `--interface` when
  given, otherwise the first non-loopback interface with IPv4, then loopback.
  ARP additionally requires a MAC and IPv4 address on the interface.
- `L2Transport`/`arp_discover`/`icmp_echo_discover` are compiled on macOS too,
  but the L2 implementation is an explicit `TransportUnavailable` stub outside
  Linux.

## Report sinks

`crates/nosk-report/src/lib.rs` renders one borrowed `Report` view into:

| Sink | Shape |
| --- | --- |
| `normal` | Nmap-style host/port blocks, open ports by default |
| `xml` | `<nmaprun>` with `host`, `ports`, `port`, `state`, structured `service` elements (`name`/`product`/`version`/`method="probed"`/`conf`, with `<cpe>` children when known), `os`, `script`, `runstats`; a compatible subset, not DTD-validated |
| `json` | JSON-lines: one `meta` record, one `host` record per host, one `summary` record |
| `csv` | fixed header `host,hostname,port,proto,state,service,product,version,rtt_ms,mac,os` |
| `sarif` | SARIF 2.1.0 with one result per open port and per script finding |
| `grep` | `Host: …` / `Ports: …` lines |

Sinks never mutate results and never drop filtered/open-filtered/unfiltered
states once those results reach them; the CLI's open-only default is applied
before rendering.

## Quality gates

Local:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --no-default-features --features async,raw
cargo run -p xtask -- check     # fmt + clippy + tests
```

CI (`.github/workflows/ci.yml`) runs fmt/clippy/test, the minimal-feature
release build, pack regeneration + verification on Ubuntu and macOS, plus an
aarch64 Linux cross `cargo check`. Release packaging is
`scripts/package.sh`; `.github/workflows/release.yml` runs it per target on tag
pushes and attaches the tarballs and SHA-256 files to a GitHub Release.

Verification status: the workspace passes `cargo fmt`, `cargo clippy
--workspace --all-targets -- -D warnings`, and `cargo test --workspace`, and the
Linux `x86_64`/`aarch64` targets compile. Linux L2/ARP and raw-ICMP runtime
behavior is compile-checked only in this environment (no Linux host/root was
available to execute it); validate it on hardware you own using the
[docs/linux.md](linux.md) checklist.

See [linux.md](linux.md) for Linux build, privilege, and verification details,
and [roadmap.md](roadmap.md) for the gap analysis against the specification.
