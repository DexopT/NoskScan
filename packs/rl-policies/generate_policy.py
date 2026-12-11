#!/usr/bin/env python3
"""Regenerate the deterministic ONNX probe-policy fixtures shipped in this directory.

The generated models are tiny (a single Gemm: ``logits = W^T * state + b``) and
deterministic: running this script twice produces byte-identical files on the
same ``onnx`` release. They intentionally mirror the hand-written heuristic in
``crates/nosk-ai/src/policy.rs`` on a handful of canonical scan states so the
Rust tests can assert that the ONNX path and the heuristic fallback agree.

Contract
--------
input  ``state``  float32[1, 12]  -- ``ScanState::feature_vector()`` order
output ``logits`` float32[1, 4]   -- action logits, argmax -> action index

action index -> action (see README.md):

    0 Continue
    1 Retry
    2 Backoff { delay_ms: 250 }
    3 SwitchTechnique(ScanTechnique::Fin)

``policy_vec.onnx`` is the same graph with the logits reshaped to float32[4];
it exists to exercise the parser's tolerance for one-dimensional outputs.

Usage:
    python3 -m pip install --user onnx numpy
    python3 packs/rl-policies/generate_policy.py
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import onnx
from onnx import TensorProto, helper, numpy_helper

HERE = Path(__file__).resolve().parent

# Feature order (crates/nosk-ai/src/policy.rs, ScanState::feature_vector):
#   0 open_ratio       1 closed_ratio     2 filtered_ratio
#   3 rst_rate         4 mean_rtt_s       5 rtt_variance_s
#   6 attempt          7 timing_level     8 transport_mode
#   9 loss_rate       10 target_type     11 hour_of_day
#
# Weight of each feature in each action logit. Rows are features, columns are
# action indices. Only the features the baseline heuristic actually inspects get
# a non-zero weight; mean RTT, timing level, transport mode, target type and
# hour of day are deliberately inert so that the model cannot drift with clock
# or context noise.
WEIGHTS = np.array(
    [
        # 0 Continue, 1 Retry, 2 Backoff, 3 SwitchTechnique(Fin)
        [0.20, -5.00, 0.00, -0.50],  # open_ratio
        [0.20, -5.00, 0.00, 0.00],  # closed_ratio
        [-1.00, -5.00, 0.00, 3.00],  # filtered_ratio
        [-1.00, -5.00, 3.00, 0.00],  # rst_rate
        [0.00, 0.00, 0.00, 0.00],  # mean_rtt_secs
        [0.00, 0.00, 0.00, 0.00],  # rtt_variance_secs
        [-0.05, -0.10, 0.00, 0.50],  # attempt
        [0.00, 0.00, 0.00, 0.00],  # timing_level
        [0.00, 0.00, 0.00, 0.00],  # transport_mode
        [-1.00, 0.00, 2.00, 0.00],  # loss_rate
        [0.00, 0.00, 0.00, 0.00],  # target_type
        [0.00, 0.00, 0.00, 0.00],  # hour_of_day
    ],
    dtype=np.float32,
)

BIAS = np.array([0.70, 0.90, 0.20, 0.20], dtype=np.float32)


def build_model(vec_output: bool) -> onnx.ModelProto:
    """Build the single-Gemm policy graph, optionally with a 1-D logits output."""
    weight_initializer = numpy_helper.from_array(WEIGHTS, name="weights")
    bias_initializer = numpy_helper.from_array(BIAS, name="bias")

    nodes = [
        helper.make_node(
            "Gemm",
            inputs=["state", "weights", "bias"],
            outputs=["logits_2d"],
            alpha=1.0,
            beta=1.0,
            transA=0,
            transB=0,
            name="policy_gemm",
        )
    ]
    initializers = [weight_initializer, bias_initializer]
    if vec_output:
        initializers.append(
            numpy_helper.from_array(np.array([4], dtype=np.int64), name="logits_shape")
        )
        nodes.append(
            helper.make_node(
                "Reshape",
                inputs=["logits_2d", "logits_shape"],
                outputs=["logits"],
                name="flatten_logits",
            )
        )
        output_shape = [4]
    else:
        nodes.append(
            helper.make_node(
                "Identity",
                inputs=["logits_2d"],
                outputs=["logits"],
                name="name_logits",
            )
        )
        output_shape = [1, 4]

    graph = helper.make_graph(
        nodes,
        "nosk_probe_policy",
        inputs=[
            helper.make_tensor_value_info("state", TensorProto.FLOAT, [1, 12]),
        ],
        outputs=[
            helper.make_tensor_value_info("logits", TensorProto.FLOAT, output_shape),
        ],
        initializer=initializers,
    )
    model = helper.make_model(
        graph,
        producer_name="noskscan-policy-fixture",
        producer_version="0.3.0",
        opset_imports=[helper.make_opsetid("", 17)],
        ir_version=8,
    )
    onnx.checker.check_model(model)
    onnx.shape_inference.infer_shapes(model)
    return model




# ---------------------------------------------------------------------------
# Machine-readable contract documentation (policy.json)
# ---------------------------------------------------------------------------

FEATURES = [
    ("open_ratio", "fraction of ports observed open, 0.0..=1.0"),
    ("closed_ratio", "fraction of ports observed closed, 0.0..=1.0"),
    ("filtered_ratio", "fraction of ports observed filtered/silent, 0.0..=1.0"),
    ("rst_rate", "fraction of probes answered with RST, 0.0..=1.0"),
    ("mean_rtt_secs", "mean round-trip time in seconds"),
    ("rtt_variance_secs", "round-trip time variance in seconds"),
    ("attempt", "zero-based decision round / retry counter, 0..=255"),
    ("timing_level", "timing template level, 0..=5"),
    ("transport_mode", "0=Tcp 1=Udp 2=Quic 3=Dns 4=IcmpTunnel 5=Ipv6ExtHdr"),
    ("loss_rate", "observed packet-loss rate, 0.0..=1.0"),
    ("target_type", "Server=1.0 Client=-1.0 Firewall=2.0 Unknown=0.0"),
    ("hour_of_day", "local hour of day, 0..=23"),
]

ACTIONS = [
    {"index": 0, "action": "continue"},
    {"index": 1, "action": "retry"},
    {"index": 2, "action": "backoff", "delay_ms": 250},
    {"index": 3, "action": "switch_technique", "technique": "fin"},
    {"index": 4, "action": "reduce_concurrency", "factor": 0.5},
    {"index": 5, "action": "stop"},
]

#: Canonical states the fixture is tuned to agree with `heuristic_decide` on.
#: Feature order matches ``ScanState::feature_vector()`` above.
FIXTURES = [
    (
        "continue",
        [0.6, 0.4, 0.0, 0.1, 0.005, 0.001, 1.0, 3.0, 0.0, 0.0, 1.0, 12.0],
    ),
    (
        "switch_technique_fin",
        [0.0, 0.2, 0.8, 0.0, 0.02, 0.005, 2.0, 3.0, 0.0, 0.0, 2.0, 12.0],
    ),
    (
        "backoff",
        [0.2, 0.3, 0.1, 0.5, 0.02, 0.001, 1.0, 3.0, 0.0, 0.0, 0.0, 12.0],
    ),
    (
        "retry",
        [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 3.0, 0.0, 0.0, 0.0, 0.0],
    ),
]


def write_contract() -> None:
    """Write ``policy.json``, the human/machine-readable model contract."""
    fixtures = []
    for name, features in FIXTURES:
        logits = (np.asarray(features, dtype=np.float32) @ WEIGHTS + BIAS).tolist()
        argmax = int(np.argmax(logits))
        fixtures.append(
            {
                "name": name,
                "features": features,
                "logits": [round(float(value), 6) for value in logits],
                "argmax": argmax,
                "action": ACTIONS[argmax]["action"],
            }
        )
    contract = {
        "schema": 1,
        "producer": "noskscan-policy-fixture",
        "model": {
            "file": "policy.onnx",
            "opset": 17,
            "input": {"name": "state", "dtype": "float32", "shape": [1, 12]},
            "output": {"name": "logits", "dtype": "float32", "shape": [1, 4]},
            "decision": "argmax",
        },
        "features": [
            {"index": index, "name": name, "description": description}
            for index, (name, description) in enumerate(FEATURES)
        ],
        "actions": ACTIONS,
        "weights": {
            "shape": list(WEIGHTS.shape),
            "feature_major": WEIGHTS.tolist(),
        },
        "bias": BIAS.tolist(),
        "fixtures": fixtures,
    }
    destination = HERE / "policy.json"
    destination.write_text(json.dumps(contract, indent=2) + "\n")
    print(f"wrote {destination} ({destination.stat().st_size} bytes)")


def main() -> None:
    for filename, vec_output in (("policy.onnx", False), ("policy_vec.onnx", True)):
        model = build_model(vec_output)
        destination = HERE / filename
        destination.write_bytes(model.SerializeToString())
        print(f"wrote {destination} ({destination.stat().st_size} bytes)")
    write_contract()


if __name__ == "__main__":
    main()
