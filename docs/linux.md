# Building and running noskscan on Linux

noskscan is a normal Cargo workspace: the async (`connect`/`udp`) path is
unprivileged, while the raw IPv4, ICMP discovery, and Linux `AF_PACKET`/ARP
paths need elevated privileges (`root` or `CAP_NET_RAW`). This guide covers
native builds, static/musl builds, cross-compilation from macOS, privilege and
firewall setup, and a verification checklist.

Targets exercised by CI and the release workflow:

| Target | Where it is built |
| --- | --- |
| `x86_64-unknown-linux-gnu` | `ubuntu-22.04` CI/release runner |
| `aarch64-unknown-linux-gnu` | cross-compiled on `ubuntu-22.04` with `gcc-aarch64-linux-gnu` + `libc6-dev-arm64-cross` |
| `aarch64-apple-darwin`, `x86_64-apple-darwin` | macOS runners (see the main README) |

## Prerequisites

- Rust stable. `rust-toolchain.toml` pins the `stable` channel with `rustfmt` and
  `clippy`; the workspace's `rust-version` is 1.78.
- A C toolchain/linker (`gcc` or `clang`; on Debian/Ubuntu
  `build-essential`). All Rust dependencies are pure Rust plus the `libc` crate,
  so there is no OpenSSL, pcap, or pkg-config dependency in the default build.
- No root access to build. `root`/`CAP_NET_RAW` is only needed to *use* raw,
  ICMP, and AF_PACKET/ARP sockets at scan time.

On Debian/Ubuntu:

```sh
sudo apt-get update
sudo apt-get install -y build-essential
rustup toolchain install stable --component rustfmt clippy
```

## Native build

From the repository root:

```sh
cargo build --release --locked
./target/release/nosk --version
```

Default features are `raw,async`. Optional runtime seams (`ai`, `wasm`,
`enrich`, `afxdp`, `passive`) are opt-in and are not linked by default; run
`nosk --version` to see the compiled set. The minimal feature set is also
supported:

```sh
cargo build --release --locked --no-default-features --features async,raw
```

Artifacts can be packaged with the shared packager, which creates
`dist/noskscan-<version>-<triple>/` plus a tarball and SHA-256 file:

```sh
./scripts/package.sh --target x86_64-unknown-linux-gnu
```

When the target triple differs from the build host, the packager skips executing
the packaged binary to verify packs; the release workflow verifies packs on
native jobs instead.

## Static (musl) build

A fully static binary is useful in containers and on minimal distributions. The
`libc` crate compiles cleanly against musl, and the workspace has no C-library
dependencies that block a static link.

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl
file target/x86_64-unknown-linux-musl/release/nosk   # should say "statically linked"
```

The `x86_64-unknown-linux-musl` target ships its own libc and CRT; a host `cc`
is normally enough to link. Install `musl-tools` only if your distribution's
default linker cannot produce a static binary. Package it with:

```sh
./scripts/package.sh --target x86_64-unknown-linux-musl
```

Note: with an explicit `--target` the packager cannot assume the binary runs on
the build host (it is comparing triples, not ABIs), so it skips pack
verification. Verify manually when the binary is runnable:

```sh
./dist/noskscan-<version>-x86_64-unknown-linux-musl/bin/nosk \
  --packs-dir ./dist/noskscan-<version>-x86_64-unknown-linux-musl/packs packs verify
```

For `aarch64-unknown-linux-musl`, add the target and a cross linker
(`aarch64-linux-musl-gcc`, provided by `musl-tools` on some distributions or by
the `cross`/zig toolchains).

## Cross-compiling from macOS

Two options are commonly used; neither is required for development.

**Docker** (builds in a Linux environment, no cross linker on the host):

```sh
docker run --rm -it \
  -v "$PWD":/src -w /src \
  rust:1-bookworm \
  bash -c 'cargo build --release --locked --target x86_64-unknown-linux-gnu && ./scripts/package.sh --target x86_64-unknown-linux-gnu'
```

**cargo-zigbuild** (uses Zig as the cross linker):

```sh
rustup target add x86_64-unknown-linux-gnu
cargo install cargo-zigbuild        # one-time, downloads from crates.io
cargo zigbuild --release --locked --target x86_64-unknown-linux-gnu.2.17
./scripts/package.sh --target x86_64-unknown-linux-gnu
```

cargo-zigbuild's output lives in `target/<triple>/release/nosk`, which is the
path `scripts/package.sh` uses. Cross-built binaries cannot be executed on
macOS; run the pack-verification step on Linux (or under the container) instead.

## Privileges

| Path | Privileges |
| --- | --- |
| `-s connect`, `-s udp` (`--transport async`) | none — ordinary unprivileged sockets |
| `--transport raw`, `-s syn`, `-s fin`, `-s null`, `-s xmas`, `-s ack` | `root` or `CAP_NET_RAW` |
| `--discovery icmp` (ICMP echo) | `root` or `CAP_NET_RAW` |
| `--discovery arp` (Linux `AF_PACKET`) | `root` or `CAP_NET_RAW`, plus an interface with an IPv4 address and MAC |

The raw backend opens `IPPROTO_RAW` sockets (`crates/nosk-transport/src/raw.rs`),
ICMP discovery opens a raw ICMP socket
(`crates/nosk-transport/src/discovery.rs`), and the Linux L2 backend opens
`AF_PACKET` sockets (`crates/nosk-transport/src/l2.rs`). Everything is gated by
`nosk_transport::is_privileged` (used by `nosk_core::raw_available`). On Linux it
returns true for euid 0 **or** when the effective capability set in
`/proc/self/status` contains `CAP_NET_RAW` (bit 13), so a file capability is a
supported least-privilege alternative to running the scanner as root:

```sh
# install the binary somewhere stable first; a rebuild wipes target/ binaries
sudo install -m 0755 target/release/nosk /usr/local/bin/nosk
sudo setcap cap_net_raw+ep /usr/local/bin/nosk
getcap /usr/local/bin/nosk
/usr/local/bin/nosk scan 127.0.0.1 -p 80 --skip-discovery -s syn
```

Use a copy outside `target/` as shown: rebuilding the binary drops the file
capability. macOS has no file-capability equivalent in this codebase, so raw,
ICMP, and (nonexistent) L2 paths there require `sudo`.

Inside Docker, add `--cap-add=NET_RAW` for raw, ICMP, and AF_PACKET sockets; the
container runtime exposes the capability in the effective set, which
`is_privileged` detects. Layer-2 ARP also needs a real interface (typically
`--network host`) and may need `NET_ADMIN` depending on runtime restrictions.

Do not run build/package workflows under `sudo`. `scripts/package.sh` builds and
packages as the invoking user and never escalates.

## Interface selection

- `-e, --interface NAME` selects an interface explicitly.
- Without it, the first non-loopback interface with an IPv4 address wins, then
  any interface with an address, then loopback
  (`crates/nosk-transport/src/interfaces.rs`).
- Raw scans and ICMP discovery need an interface with an IPv4 address; the raw
  backend has no IPv6 path. Raw sockets are best-effort bound to the selected
  interface (`SO_BINDTODEVICE` on Linux).
- ARP discovery additionally requires an interface with a MAC address and a
  configured IPv4 subnet; the Linux `L2Transport` binds `AF_PACKET` to the
  interface index.
- List interfaces with `ip -brief address` (or `ifconfig`).

Loopback (`lo`) is fine for functional checks of the async path; raw and ARP
scans are most meaningful against a network you own.

## Layer-2 / ARP and discovery

Linux has a real layer-2 backend: `crates/nosk-transport/src/l2.rs` implements
`L2Transport` over `AF_PACKET`/`SOCK_RAW`/`ETH_P_ALL`, bound to the selected
interface index. It builds and parses complete Ethernet frames (IPv4 TCP, UDP,
and ICMP), performs ARP neighbor resolution with a cache, and reports
`raw = true`, `spoofing = true`, `l2 = true`, `max_batch = 64`. On non-Linux
platforms the same type exists but every operation returns
`Error::TransportUnavailable`.

Host discovery uses that backend through `arp_discover(interface, targets,
timeout)`; the engine's discovery plan is:

| Mode | Plan | Notes |
| --- | --- | --- |
| `tcp` | TCP connect to discovery ports | unprivileged |
| `udp` | TCP, then a UDP ping | unprivileged |
| `icmp` | raw ICMP echo, falling back to TCP | needs `root`/`CAP_NET_RAW` |
| `arp` | ARP, falling back to ICMP, then TCP | Linux + privileges + IPv4/MAC interface |
| `all` (default) | ARP (if possible), ICMP (if privileged), then TCP for the rest | combines MAC capture with coverage |

Each method only receives the targets not yet found, and ARP replies populate
the MAC address on the result; `nosk discover` prints it in normal and JSON
output, and scans carry it into XML/JSON/CSV output. A missing capability
degrades with a warning rather than failing: `arp` → ICMP → TCP, `icmp` → TCP.
`L2Transport` is exposed as a `Transport` implementation for library consumers
but is not selectable through `--transport`; `--transport` still accepts
`auto`, `async`, `raw`, `afxdp`, and `passive`.

The Linux L2/ARP and raw-ICMP paths are compile-checked by CI
(`aarch64-unknown-linux-gnu` cross-check), but their runtime behavior has not
been executed on a real Linux host in this environment. Run the privileged steps
in the verification checklist on hardware you own before relying on ARP
discovery in production.

## Firewall, SELinux, and container notes

- The async backend uses ordinary TCP/UDP sockets and is subject to the host's
  outbound firewall and conntrack rules like any other process.
- Raw probes are crafted packets: incoming resets/ICMP errors can still be
  filtered or rate-limited by `nftables`/`iptables`, which shows up as
  `filtered` ports. Inspect with `sudo nft list ruleset` or
  `sudo iptables-save`.
- ICMP-based discovery and UDP error correlation depend on ICMP being permitted
  by the network path and by the host firewall. ICMP rate limiting can make
  discovery noisy or slow.
- SELinux may deny raw sockets to confined domains, and no noskscan-specific
  policy ships in this repository. Run from an unconfined domain (or add a
  policy) if `socket(AF_INET, SOCK_RAW, ...)` is denied; check with
  `sudo ausearch -m avc -ts recent`.
- Containers need `CAP_NET_RAW` for raw, ICMP, and AF_PACKET sockets; the default
  Docker/bridge network allows the connect/UDP path without it. This build does
  not include the passive capture or AF_XDP backends, so no pcap/BPF-specific
  capabilities are needed.

## Backends that are not compiled in

- **AF_XDP**: `--transport afxdp` fails with an explicit
  "AF_XDP is Linux-only and is not compiled into this build" error. The transport
  crate has an empty `afxdp` feature; there is no aya/XDP code yet.
- **Passive capture (pcap)**: `--transport passive` fails with
  "passive capture is not compiled into this build". No `pcap` dependency is
  present, on Linux or macOS.
- **WASM scripting**: `nosk script list` reports the runtime as unavailable;
  there is no WASM runtime dependency in the default build.

Linux interface enumeration additionally reports a MAC address and the
`supports_xdp` flag (`crates/nosk-transport/src/interfaces.rs`). The MAC is used
by the ARP backend; `supports_xdp` is informational groundwork for a future
AF_XDP backend.

## Verification checklist

Run these in order on a Linux host. Ports 22/80 may be closed on a minimal
system, so the HTTP listener step gives a deterministic open port.

```sh
# 0. Build and inspect the binary
cargo build --release --locked
./target/release/nosk --version
file ./target/release/nosk

# 1. Pack integrity (the packs are data, not compiled-in fingerprints)
./target/release/nosk packs list
./target/release/nosk packs verify
# expected: verified packs/os.nosk (os) / verified packs/service.nosk (service)

# 2. Unprivileged connect scan of loopback against a known listener
python3 -m http.server 8000 --bind 127.0.0.1 &
server_pid=$!
./target/release/nosk scan 127.0.0.1 -p 8000 --skip-discovery -s connect
./target/release/nosk scan 127.0.0.1 -p 8000 --skip-discovery -s connect --show-all-ports -o json
kill "$server_pid"
# expected: 8000/tcp open, service detected as http (structured XML <service>
# with name/product/version/method/conf, and <cpe> when known)

# 3. UDP scan (loopback, unprivileged)
./target/release/nosk scan 127.0.0.1 -p 53 --skip-discovery -s udp --show-all-ports

# 4. Raw SYN needs privileges (root or CAP_NET_RAW)
sudo ./target/release/nosk scan 127.0.0.1 -p 1-100 -s syn --skip-discovery --show-all-ports
# expected: no privilege error; closed/open/filtered states appear with --show-all-ports

# 4b. Least-privilege check: file capability instead of sudo
sudo install -m 0755 target/release/nosk /usr/local/bin/nosk
sudo setcap cap_net_raw+ep /usr/local/bin/nosk
getcap /usr/local/bin/nosk
/usr/local/bin/nosk scan 127.0.0.1 -p 1-100 -s syn --skip-discovery --show-all-ports
# expected: no privilege error

# 5. Raw scan on a network you own (replace with your subnet)
sudo ./target/release/nosk scan 192.168.1.0/24 -p 22,80,443 -s syn --show-all-ports

# 6. ICMP and ARP discovery on a network you own (Linux, privileged)
sudo ./target/release/nosk discover 192.168.1.0/24 --discovery icmp
sudo ./target/release/nosk discover 192.168.1.0/24 --discovery arp -o json
# expected: live hosts; the ARP/JSON output includes a "mac" field per host.
# If ARP is unavailable the engine warns and degrades to ICMP, then TCP.

# 7. Report sinks
./target/release/nosk scan 127.0.0.1 -p 8000 --skip-discovery -s connect -o xml
./target/release/nosk scan 127.0.0.1 -p 8000 --skip-discovery -s connect -o sarif
```

Expects: `packs verify` succeeds; the connect scan reports an open 8000/tcp with
an `http` service; the raw scan reports no privilege error under `sudo` or with
`cap_net_raw`; XML is a well-formed `<nmaprun>` document with structured
`<service>`/`<cpe>` elements; ARP discovery prints MAC addresses on Linux. A raw
or ARP scan of a network you do not own is out of scope and must not be run.

Note on verification scope: CI compiles the Linux targets, but this repository's
L2/ARP/ICMP *runtime* behavior has not been exercised on real Linux hardware
here. The privileged steps above are the intended validation and require your
own Linux host and network.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| `raw sockets require root on this platform` | raw path without root or `CAP_NET_RAW`; use `sudo` or `setcap cap_net_raw+ep` (see Privileges) |
| `the async engine supports connect and UDP scans only` | asked for `syn`/`fin`/… with `--transport async`; use `--transport raw` |
| `ARP discovery needs Linux layer-2 support and root; degrading to …` | expected fallback on non-Linux, without `CAP_NET_RAW`, or on an interface without IPv4/MAC; the engine then uses ICMP/TCP |
| `ICMP echo discovery needs root; falling back to TCP discovery` | expected fallback without `root`/`CAP_NET_RAW` |
| `passive capture is not compiled into this build` | passive backend is not implemented in this build |
| `AF_XDP is Linux-only and is not compiled into this build` | AF_XDP is not implemented in this build |
| all ports `filtered` | host firewall or upstream filtering; check nftables/iptables |
| `top:N requires a signed service pack` | pass `--packs-dir packs` or run from the repository root |

See [architecture.md](architecture.md) for the backend/capability model and
[roadmap.md](roadmap.md) for what is still missing relative to the specification.
