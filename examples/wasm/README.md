# Example WASM extension modules

Three reference modules for the `nosk-wasm` extension ABI. Each module is a
freestanding `wasm32` module written in WAT (WebAssembly text) plus a TOML
sidecar manifest:

| file | seam | what it demonstrates |
|------|------|----------------------|
| `syn-payload.wat` | probe builder | replaces the empty TCP SYN payload with an HTTP/1.0 `GET` request (`priority = 150` overrides built-ins) |
| `http-title.wat` | detector | scans the captured response for `<title>…</title>` and emits an informational finding |
| `redact-rfc1918.wat` | transformer | detects RFC1918 private host addresses and returns a field patch that redacts `addr` and `hostname` |

The `.wat` files are compiled directly by the runtime when it is built with the
`wat` feature (enabled by `nosk-wasm/runtime`); a production module would ship a
compiled `.wasm` file instead.

These examples are compiled and executed by
`crates/nosk-wasm/tests/examples.rs`, so they cannot drift from the ABI.

## Manifest

Every module needs `<stem>.manifest.toml`:

```toml
[module]
name = "http-title"           # registry name and --script value
kind = "detector"             # probe_builder | detector | transformer
abi_version = 1
description = "Extracts the HTML <title> from a captured HTTP response."
priority = 0                  # probe builders only; > 100 overrides built-ins
# sha256 = "..."              # optional: the host refuses a mismatch

[capabilities]
network = ["tcp"]             # tcp | udp | dns | icmp
fs = false                    # alias: filesystem
secrets = false
intrusive = false
max_fuel = 5000000            # optional, wasmtime fuel units (default 100M)
max_memory = 2097152          # optional, bytes (default 64 MiB)
wall_clock_ms = 1000          # optional, per invocation (default 5 s / 30 s)

[author]
name = "NoskScan examples"
signature = "ed25519:..."     # carried for pack tooling; not verified here
```

Capabilities are **deny-by-default**. A module that imports a host function the
manifest did not grant fails at instantiation with an error naming the
capability; it never executes. Unknown manifest keys are rejected so typos fail
loudly.

## ABI in one screen

A guest exports `memory` and exactly one entry point:

| seam | entry point | input JSON document | output JSON document |
|------|-------------|---------------------|----------------------|
| probe builder | `build() -> i32` | `ProbeContext` | `null` (decline) or `ProbePayload` |
| detector | `detect() -> i32` | `DetectorInput` | `DetectorOutput` |
| transformer | `transform() -> i32` | `TransformInput` | `TransformOutput` |

The entry point returns `0` on success. Input and output are exchanged through
host imports in module `nosk`:

| import | signature | capability |
|--------|-----------|------------|
| `nosk_abi_version` | `() -> i32` | — |
| `nosk_input_len` | `() -> i32` | — |
| `nosk_input` | `(ptr: i32) -> i32` | — |
| `nosk_banner_len` | `() -> i32` | — |
| `nosk_banner` | `(ptr: i32) -> i32` | — |
| `nosk_emit` | `(ptr: i32, len: i32) -> i32` | — |
| `nosk_log` | `(level: i32, ptr: i32, len: i32)` | — |
| `nosk_tcp_connect` | `(host_ptr, host_len, port, tls) -> i32` | `network = ["tcp"]` |
| `nosk_udp_send` | `(host_ptr, host_len, port, data_ptr, data_len) -> i32` | `network = ["udp"]` |
| `nosk_dns_lookup` | `(name_ptr, name_len) -> i32` | `network = ["dns"]` |
| `nosk_fs_read` | `(path_ptr, path_len, buf_ptr, buf_len) -> i32` | `fs = true` |

The gated network/filesystem imports are capability gates reserved for the
engine: they are audited and currently return `-3`
(`NOSK_ERR_UNSUPPORTED`), because the scanner engine owns transport I/O and
filesystem access. Enforcement itself is real: without the grant the module does
not instantiate.

Bytes are JSON arrays of integers, which keeps hand-written modules writable
without a JSON encoder:

```json
{"bytes":[71,69,84,32,47,32,72,84,84,80,47,49,46,48,13,10,13,10],"flags":1}
```

`flags` bit 0 (`PROBE_FLAG_REPLACE_DEFAULT`) replaces the built-in payload; bit 1
appends to it.

## Running an example

With the runtime feature enabled (`cargo test -p nosk-wasm --features runtime`
exercises all three), a host program does:

```rust,no_run
use nosk_wasm::Runtime;

let runtime = Runtime::new()?;
let module = runtime.load_module("examples/wasm/http-title.wat".as_ref())?;
let detector = runtime.detector(&module)?;
let findings = detector.detect(host_ip, &port_result)?;
# Ok::<(), nosk_common::Error>(())
```

or, for the CLI, the front end wires `--script`/`--wasm` to `Runtime::load_module`
and `Runtime::get`; today `nosk script run` uses the `ScriptHost` compatibility
method.

## Limits

* fuel: 100M instructions (probe builder / detector default)
* linear memory: 64 MiB
* wall clock: 5 s detectors/transformers, 30 s probe builders (manifest
  override, capped at 60 s)
* published JSON: 4 MiB

The runtime provides no WASI: extension modules must be freestanding and use the
`nosk_*` imports above. The `<title>` example copies the title bytes into the
response verbatim, so a title containing a quote or control character produces
invalid JSON; a real detector should escape it.
