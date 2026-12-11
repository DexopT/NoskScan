# RL probe policies (ONNX fixtures)

This directory ships the ONNX probe-policy model used by `nosk-ai`'s optional
`onnx` feature and the Rust tests that exercise it. It is not a signed pack; it
is a plain model file consumed through `--ai-policy <FILE>` (CLI wiring owned by
the engine) or the `nosk_ai::OnnxPolicy` API.

| file | purpose |
|------|---------|
| `policy.onnx` | primary fixture, output `logits` shape `[1, 4]` |
| `policy_vec.onnx` | identical graph with output shape `[4]`, exercised by the shape-tolerance test |
| `policy.json` | machine-readable contract: feature order, weights, action mapping |
| `generate_policy.py` | deterministically regenerates both `.onnx` files |

Both models are tiny (a single `Gemm` node plus an `Identity`/`Reshape`) and are
checked into the repository as binaries so `cargo test -p nosk-ai --features onnx`
needs no Python toolchain at test time.

## Model contract

```text
input   "state"   float32[1, 12]   -- nosk_ai::ScanState::feature_vector() order
output  "logits"  float32[1, N]    -- action logits (probabilities work too)
```

The parser takes the first graph input and first graph output, accepts any
`N >= 1`, and tolerates both `[1, N]` and `[N]` output shapes. Decision =
`argmax(logits)` mapped through the table below; ties and NaN resolve to the
lowest index. Inference is deterministic for a fixed state.

### Action indices

| index | action |
|-------|--------|
| 0 | `Continue` |
| 1 | `Retry` |
| 2 | `Backoff { delay_ms: 250 }` |
| 3 | `SwitchTechnique(ScanTechnique::Fin)` |
| 4 | `ReduceConcurrency { factor: 0.5 }` (reserved for larger models) |
| 5 | `Stop` (reserved for larger models) |

Indices outside this table map to `Continue`; the shipped 4-logit fixture can
only emit indices 0-3.

### Feature vector

Ratios are `0.0..=1.0`; durations are encoded as seconds (`f32`); attempts,
levels and modes are widened to `f32`.

| index | feature | meaning |
|-------|---------|---------|
| 0 | `open_ratio` | fraction of ports observed open |
| 1 | `closed_ratio` | fraction of ports observed closed |
| 2 | `filtered_ratio` | fraction of ports observed filtered / silent |
| 3 | `rst_rate` | fraction of probes answered with RST |
| 4 | `mean_rtt_secs` | mean round-trip time, seconds |
| 5 | `rtt_variance_secs` | RTT variance, seconds |
| 6 | `attempt` | zero-based decision round / retry counter |
| 7 | `timing_level` | timing template level, `0..=5` |
| 8 | `transport_mode` | `0=Tcp, 1=Udp, 2=Quic, 3=Dns, 4=IcmpTunnel, 5=Ipv6ExtHdr` |
| 9 | `loss_rate` | observed packet-loss rate |
| 10 | `target_type` | `Server=1, Client=-1, Firewall=2, Unknown=0` |
| 11 | `hour_of_day` | local hour, `0..=23` |

## Heuristic agreement

The weights are hand-tuned so the fixture model reproduces the `nosk-ai`
heuristic (`heuristic_decide`) on four canonical scan states; the tests assert
this agreement. Only features the heuristic inspects carry weight: RTT, timing
level, transport mode, target type and hour of day are inert so the model does
not drift with clock or context noise.

| canonical state | expected action |
|-----------------|-----------------|
| clean scan (some open/closed, low RST) | `Continue` |
| heavy filtering (`filtered_ratio > 0.5`, `attempt > 1`) | `SwitchTechnique(Fin)` |
| high RST (`rst_rate > 0.3`) | `Backoff { delay_ms: 250 }` |
| no observations yet (`attempt == 0`, all ratios zero) | `Retry` |

## Regenerating

```sh
python3 -m pip install --user onnx numpy
python3 packs/rl-policies/generate_policy.py
```

`generate_policy.py` validates the graph with `onnx.checker`, runs shape
inference, and writes both files deterministically from the fixed weights in the
script. Re-running on the same `onnx` release yields byte-identical models.

## Build behavior of the `onnx` feature

Enabling `onnx` (`cargo build -p nosk-ai --features onnx`, or the CLI feature the
engine adds on top) pulls `ort = 2.0.0-rc.10`, which:

* downloads the official ONNX Runtime 1.22 prebuilt library for the host target
  from the pyke CDN on the first build (network access required), caching it
  under the platform cache directory;
* links it into the test/binary artifacts and, via `copy-dylibs`, copies the
  runtime library next to them so `cargo test` can load it.

The default `nosk-ai` build has no `ort` dependency and needs no network. For
offline builds of the `onnx` feature, point `ORT_LIB_LOCATION` at a local ONNX
Runtime installation (see the `ort-sys` build script), or pre-warm the download
cache. Set `ORT_SKIP_DOWNLOAD=1`/`CARGO_NET_OFFLINE=true` to fail fast instead of
attempting a download.
