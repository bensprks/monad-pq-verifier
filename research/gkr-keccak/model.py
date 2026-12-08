#!/usr/bin/env python3
"""Experiment 14: cost model for GKR-proved Keccak-f on Monad.

Every figure this script prints is an ESTIMATE built from three kinds of inputs, each labeled:

- measured kernels: `results/kernels.json`, execution gas of sumcheck rounds and KoalaBear^5
  arithmetic on this repository's libraries (GkrKernels.t.sol);
- measured anchors: experiment 12's Monad gas and calldata for the `state-floor` and
  `keccak-air-reshaped` AIRs (tag `research-archive-exp12`, `research/lean-zk/results/gas.json`),
  which calibrate experiment 12's proof-size and verifier-kernel model (`exp12/`, vendored
  unchanged from that tag) for the committed part of a hybrid;
- projections: operation counts from the protocol descriptions cited in docs/RESEARCH.md §8, and
  the GF(2^128) multiply cost scaled from experiment 02's measured GF(2^192) multiply.

Designs (20 Keccak-f permutations, padded to 32, as one proof):

- `prime-3layer`: a port of GKR-Keccak to KoalaBear^5. Bits in +-1 encoding, so XOR is a product.
  Per Keccak round three layers: column parities P (degree 5), theta (degree 3), chi (degree 3).
- `prime-2layer`: the same with theta and chi fused into one degree-9 layer.
- `binary-rmfe`: leanVM's Keccak GKR (Hashcaster 2 packing, one layer per round), as its verifier
  runs it, priced with a projected EVM GF(2^128) multiply. GKR part only: its PCS is not modeled.

A hybrid commits every k-th Keccak state with the existing FRI stack and proves the k rounds
between commitments by GKR, all 24/k segments in one batched GKR of depth k. k = 24 commits only
inputs and output digests. The committed part is priced with experiment 12's model at the
`state-floor` anchor's FRI parameters (same constraint degree, 2), at the cheapest trace height not
above the anchor's, and scaled by measured/model ratios of the anchors. Left out, all in GKR's
favor: zero-knowledge masking of the GKR (Libra mask commitments and openings), padding of 20
instances to 32 and of 25 lanes to 32, and the constraints that build the eq columns.

Usage: python3 model.py  (writes results/estimates.json and results/estimates.csv)
"""

from __future__ import annotations

import csv
import json
import math
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
sys.path.insert(0, str(HERE / "exp12"))
import lean_model as lm  # noqa: E402
import model10 as m10  # noqa: E402

ROUNDS = 24
PERMUTATIONS = 20
INSTANCE_VARS = math.ceil(math.log2(PERMUTATIONS))  # 32 slots
LANE_VARS, SLICE_VARS, COLUMN_VARS = 5, 6, 3
STATE_BITS = 1600
EF5_BYTES = 20
GF128_BYTES = 16
TX_BASE = 21_000
CALLDATA_NONZERO = 16

# Keccak-f rho offsets (FIPS 202), for the count of distinct rotation lags in a layer's weights.
RHO = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14]
RHO_LAGS = len({r for r in RHO if r})

# PROJECTION. Multiplications to evaluate the MLE of "rotate a 6-bit slice index by a constant"
# at a pair of points, by a two-state carry recursion over the six bits: at least 2 per bit
# (LOW) and 4 per bit (HIGH).
LAG_MULS = {"low": 12, "high": 24}

# PROJECTION. GF(2^128) multiply in the EVM without a carry-less multiply opcode. Experiment 02
# measured 1,717 gas for GF(2^192) with Monad memory lookup tables; schoolbook scaling by
# (128/192)^2 gives about 760. Addition is XOR.
GF128_MUL = round(1717 * (128 / 192) ** 2)
GF128_ADD = 3

# MEASURED anchors: experiment 12's `cheapest_avg_15s` picks (cheapest charged gas with average
# projected browser proving under a RELAXED 15 s cap), one proof each on anvil --network monad.
# `variant` is experiment 12's layout name for the PCS: `baseline` is this repository's
# HidingFriPcs, `lean` the LeanZK layout. FRI: (log_blowup, queries, max_log_arity), fold_bits 12,
# cap 0. state-floor commits the 1,600-bit state once per round, degree 2; keccak-air-reshaped is
# a real AIR (63,192 cells per permutation, degree 3, one LogUp bus).
FOLD_BITS, CAP, EXT = 12, 0, 5
ANCHORS = {
    ("HidingFriPcs", "100"): {
        "variant": "baseline",
        "floor": {"h": 14, "fri": (7, 22, 3), "bytes": 89_540, "charged": 6_148_556, "exec": 4_702_176},
        "real": {"h": 14, "fri": (6, 25, 2), "bytes": 131_908, "charged": 8_881_501, "exec": 6_759_105},
    },
    ("HidingFriPcs", "128"): {
        "variant": "baseline",
        "floor": {"h": 14, "fri": (7, 30, 3), "bytes": 117_700, "charged": 8_120_826, "exec": 6_225_722},
        "real": {"h": 14, "fri": (6, 35, 2), "bytes": 174_628, "charged": 11_860_440, "exec": 9_056_924},
    },
    ("LeanZK", "100"): {
        "variant": "lean",
        "floor": {"h": 15, "fri": (8, 19, 3), "bytes": 64_708, "charged": 4_291_866, "exec": 3_241_526},
        "real": {"h": 15, "fri": (7, 22, 3), "bytes": 86_596, "charged": 5_865_376, "exec": 4_465_584},
    },
    ("LeanZK", "128"): {
        "variant": "lean",
        "floor": {"h": 15, "fri": (8, 26, 3), "bytes": 86_308, "charged": 5_769_214, "exec": 4_373_958},
        "real": {"h": 15, "fri": (7, 30, 3), "bytes": 111_684, "charged": 7_715_020, "exec": 5_915_344},
    },
}
AIR_DESIGN = {"floor": "state-floor", "real": "keccak-air-reshaped"}

# The hybrid's committed trace: segment-input states and output digest lanes, booleanity
# constraints (degree 2), and per evaluation point an eq column and a running-sum column (two
# extension columns) for the multilinear-evaluation argument; two points (GKR input and output).
EVAL_POINTS = 2


def load_kernels() -> dict:
    k = json.loads((RESULTS / "kernels.json").read_text())["measured"]
    pts = [(int(d), g) for d, g in k["sumcheck_round_by_degree"].items()]
    n = len(pts)
    mx = sum(d for d, _ in pts) / n
    my = sum(g for _, g in pts) / n
    slope = sum((d - mx) * (g - my) for d, g in pts) / sum((d - mx) ** 2 for d, _ in pts)
    k["round_fixed"] = my - slope * mx
    k["round_per_coefficient"] = slope
    return k


def round_gas(k: dict, degree: int) -> float:
    """Measured-kernel fit: one sumcheck round of `degree` (degree coefficients sent)."""
    return k["round_fixed"] + k["round_per_coefficient"] * degree


def fri_model(variant: str, design: dict, h: int, fri: tuple) -> dict:
    """Experiment 12's model: proof bytes and verifier-kernel gas of one committed layout."""
    log_blowup, q, arity = fri
    width = m10.width_for(design, h) if variant == "baseline" else 0
    lay = lm.layout(variant, design, width, h, EXT, q)
    if variant != "baseline":
        width = lay["width"]
    log_lde = lay["log_degree"] + log_blowup
    sz = lm.size(lay, EXT, q, log_lde, FOLD_BITS, arity, CAP)
    g = lm.gas(sz, lay, EXT, design, width, q, log_lde, FOLD_BITS, arity, CAP)
    return {"bytes": sz["bytes"], "kernels": g["verifier_kernels"], "width": width}


def calibration(layout: str, profile: str) -> dict:
    """Measured/model ratios at both anchors, and the measured calldata gas per byte."""
    a = ANCHORS[(layout, profile)]
    out = {}
    for which in ("floor", "real"):
        x = a[which]
        m = fri_model(a["variant"], m10.DESIGNS[AIR_DESIGN[which]], x["h"], x["fri"])
        out[which] = {
            "bytes_ratio": x["bytes"] / m["bytes"],
            "exec_ratio": x["exec"] / m["kernels"],
            "calldata_gas_per_byte": (x["charged"] - x["exec"] - TX_BASE) / x["bytes"],
        }
    return out


def fri_part(layout: str, profile: str, segments: int) -> dict:
    """Committed part of a hybrid, calibrated to the measured anchors. Low/high use the two
    anchors' ratios; the trace height is the cheapest at or below the floor anchor's."""
    a = ANCHORS[(layout, profile)]
    cal = calibration(layout, profile)
    design = {"cells": (segments + 4 / 25) * STATE_BITS, "degree": 2, "aux": 2 * EVAL_POINTS, "preprocessed": 0}
    best = None
    for h in range(10, a["floor"]["h"] + 1):
        m = fri_model(a["variant"], design, h, a["floor"]["fri"])
        # Column-weight vectors and the two weighted sums in the evaluation constraints.
        m["kernels"] += 2 * EVAL_POINTS * m["width"] * m10.KERNELS[EXT]["mul"]
        est = []
        for which in ("floor", "real"):
            c = cal[which]
            nbytes = m["bytes"] * c["bytes_ratio"]
            exec_gas = m["kernels"] * c["exec_ratio"]
            est.append({"bytes": nbytes, "exec": exec_gas, "charged": TX_BASE + exec_gas + c["calldata_gas_per_byte"] * nbytes})
        lo, hi = sorted(est, key=lambda e: e["charged"])
        cand = {"h": h, "width": m["width"], "lo": lo, "hi": hi}
        if best is None or lo["charged"] < best["lo"]["charged"]:
            best = cand
    return best


def prime_layers(variant: str, segment_vars: int) -> list[dict]:
    pos = LANE_VARS + SLICE_VARS
    col = COLUMN_VARS + SLICE_VARS
    base = INSTANCE_VARS + segment_vars
    if variant == "prime-3layer":
        return [
            {"name": "P", "vars": base + col, "degree": 6, "terminal": 5, "gate_muls": 6},
            {"name": "theta", "vars": base + pos, "degree": 4, "terminal": 3, "gate_muls": 4},
            {"name": "chi", "vars": base + pos, "degree": 4, "terminal": 3, "gate_muls": 4},
        ]
    if variant == "prime-2layer":
        return [
            {"name": "P", "vars": base + col, "degree": 6, "terminal": 5, "gate_muls": 6},
            {"name": "chi-theta", "vars": base + pos, "degree": 10, "terminal": 9, "gate_muls": 16},
        ]
    raise ValueError(variant)


def prime_weight_muls(variant: str, bound: str) -> int:
    """Multiplications per Keccak round to evaluate the claims' position weights at each layer's
    sumcheck point.

    low/high: factored evaluation (lane table times per-lag slice term), the construction a
    verifier would need; rotation lags from rho, at LAG_MULS each.
    materialized: build the 1,600 (or 320) weights and dot them with the eq table, as leanVM's
    verifier does (crates/verifier/src/keccak.rs)."""
    lanes = 25
    lane_eq = 2 * (1 << LANE_VARS)
    if bound == "materialized":
        per_state = 2 * STATE_BITS + (1 << LANE_VARS) + (1 << SLICE_VARS)
        parities = 2 * 320 + 8 + (1 << SLICE_VARS)
        return (2 if variant == "prime-3layer" else 1) * per_state + parities
    m = LAG_MULS[bound]
    chi = 2 * m + 3 * lanes * 2  # eq(.) of two incoming points, s-claims via lanes
    rho = RHO_LAGS * m + 3 * lanes * 2 + lane_eq  # chi's three inputs through pi and rho
    parity = 2 * m + 2 * 5 * 2 + 16  # P[x-1, z], P[x+1, z-1]
    if variant == "prime-3layer":
        return chi + rho + parity
    return rho + 6 * lanes * 2 + parity  # fused layer: three s-inputs and six P-inputs through rho


def gkr_prime(k: dict, variant: str, depth: int, zk: bool = False) -> dict:
    """zk: Libra's low-degree masking, each layer value V + Z*R with Z = prod x_i(1 - x_i), so
    every factor of a layer's gate has degree 2 per variable and a layer of `terminal` factors has
    round degree 2*terminal + 1; the verifier also evaluates Z at each claim. The mask polynomial's
    commitment and opening are not counted."""
    segments = ROUNDS // depth
    seg_vars = math.ceil(math.log2(segments)) if segments > 1 else 0
    layers = prime_layers(variant, seg_vars)
    if zk:
        layers = [dict(l, degree=2 * l["terminal"] + 1, gate_muls=l["gate_muls"] + 2 * l["vars"] * l["terminal"]) for l in layers]
    elements = sum(l["vars"] * l["degree"] + l["terminal"] for l in layers) * depth
    rounds_gas = sum(l["vars"] * round_gas(k, l["degree"]) for l in layers) * depth
    terminal_gas = sum(l["terminal"] * k["round_per_coefficient"] + l["gate_muls"] * k["ef5_mul"] for l in layers)
    batching_gas = len(layers) * k["round_fixed"]  # one batching challenge per layer
    fixed = (terminal_gas + batching_gas) * depth
    out = {
        "segments": segments,
        "layers": len(layers) * depth,
        "sumcheck_rounds": sum(l["vars"] for l in layers) * depth,
        "bytes": elements * EF5_BYTES,
        "exec_sumcheck": rounds_gas + fixed,
    }
    for bound in ("low", "high", "materialized"):
        out[f"exec_weights_{bound}"] = prime_weight_muls(variant, bound) * k["ef5_mul"] * depth
    return out


def gkr_binary(k: dict) -> dict:
    """leanVM's layer (doc/leanvm/body/c-keccak-gkr.tex, crates/verifier/src/keccak.rs at ca09ce8):
    47 coefficients of the packed chi polynomial, normalized pack and segment rounds at two
    elements, 11 position rounds at three, three evaluations; middle state committed, so 12 layers
    prove both halves."""
    depth, pack_vars, seg_vars = 12, INSTANCE_VARS - 4, 1
    norm_rounds = pack_vars + seg_vars
    elements_per_layer = 47 + 2 * norm_rounds + 3 * (LANE_VARS + SLICE_VARS) + 3
    rounds = norm_rounds + LANE_VARS + SLICE_VARS + 1  # + the RMFE point
    transcript = rounds * k["round_fixed"]
    algebra_muls = 47 + 47 + 23 + 2 * norm_rounds + 3 * (LANE_VARS + SLICE_VARS) + 8
    algebra = algebra_muls * GF128_MUL + elements_per_layer * 2 * GF128_ADD
    materialized = (2 * STATE_BITS + (1 << LANE_VARS) + (1 << SLICE_VARS)) * GF128_MUL
    out = {
        "segments": 2,
        "layers": depth,
        "sumcheck_rounds": rounds * depth,
        "bytes": elements_per_layer * GF128_BYTES * depth,
        "exec_sumcheck": (transcript + algebra) * depth,
    }
    for bound in ("low", "high"):
        m = LAG_MULS[bound]
        factored = RHO_LAGS * m + 3 * 25 * 2 + 2 * (1 << LANE_VARS) + 5 * 2 * m
        out[f"exec_weights_{bound}"] = factored * GF128_MUL * depth
    out["exec_weights_materialized"] = materialized * depth
    return out


def charged(exec_gas: float, nbytes: float) -> float:
    return max(exec_gas + CALLDATA_NONZERO * nbytes, 40 * nbytes)


def main() -> None:
    k = load_kernels()
    rows = []
    depths = (24, 12, 8, 6, 4, 3, 2, 1)
    for variant, zk in (("prime-3layer", False), ("prime-2layer", False), ("prime-3layer", True)):
        for depth in depths:
            g = gkr_prime(k, variant, depth, zk)
            for layout in ("HidingFriPcs", "LeanZK"):
                for profile in ("100", "128"):
                    a = ANCHORS[(layout, profile)]
                    f = fri_part(layout, profile, g["segments"])
                    for bound in ("low", "high", "materialized"):
                        gkr_exec = g["exec_sumcheck"] + g[f"exec_weights_{bound}"]
                        gkr_charged = gkr_exec + CALLDATA_NONZERO * g["bytes"]
                        rows.append(
                            {
                                "design": variant,
                                "gkr_zk_masking": "libra-degree" if zk else "none",
                                "gkr_depth": depth,
                                "segments": g["segments"],
                                "layout": layout,
                                "profile": profile,
                                "weights": bound,
                                "committed_states_per_permutation": round(g["segments"] + 4 / 25, 2),
                                "trace_log_height": f["h"],
                                "trace_width": f["width"],
                                "gkr_layers": g["layers"],
                                "gkr_sumcheck_rounds": g["sumcheck_rounds"],
                                "gkr_bytes": round(g["bytes"]),
                                "gkr_exec_sumcheck": round(g["exec_sumcheck"]),
                                "gkr_exec_weights": round(g[f"exec_weights_{bound}"]),
                                "gkr_charged_increment": round(gkr_charged),
                                "fri_bytes_lo": round(f["lo"]["bytes"]),
                                "fri_charged_lo": round(f["lo"]["charged"]),
                                "fri_charged_hi": round(f["hi"]["charged"]),
                                "total_bytes": round(f["lo"]["bytes"] + g["bytes"]),
                                "total_charged_lo": round(f["lo"]["charged"] + gkr_charged),
                                "total_charged_hi": round(f["hi"]["charged"] + gkr_charged),
                                "air_floor_bytes": a["floor"]["bytes"],
                                "air_floor_charged": a["floor"]["charged"],
                                "air_real_bytes": a["real"]["bytes"],
                                "air_real_charged": a["real"]["charged"],
                                "label": "estimate",
                            }
                        )
    binary = gkr_binary(k)
    per_round = {}
    for variant in ("prime-3layer", "prime-2layer"):
        g = gkr_prime(k, variant, ROUNDS)
        per_round[variant] = {
            "bytes": g["bytes"] / ROUNDS,
            "exec_sumcheck": g["exec_sumcheck"] / ROUNDS,
            "exec_weights_low": g["exec_weights_low"] / ROUNDS,
            "exec_weights_high": g["exec_weights_high"] / ROUNDS,
        }
    cal = {f"{lay}-{prof}": calibration(lay, prof) for lay, prof in ANCHORS}
    out = {
        "about": __doc__.split("\n\n")[0],
        "labels": {
            "measured": "results/kernels.json; experiment 12 anchors (relaxed 15 s cap picks)",
            "estimate": "operation counts priced with measured kernels; committed part from experiment 12's model calibrated to the anchors",
            "projection": "GF(2^128) multiply cost; rotation-lag multiply counts",
        },
        "kernels": {
            "round_fixed": round(k["round_fixed"]),
            "round_per_coefficient": round(k["round_per_coefficient"]),
            "ef5_mul": k["ef5_mul"],
        },
        "projections": {"gf128_mul": GF128_MUL, "lag_muls": LAG_MULS, "rho_lags": RHO_LAGS},
        "calibration": {n: {w: {kk: round(v, 3) for kk, v in d.items()} for w, d in c.items()} for n, c in cal.items()},
        "gkr_per_keccak_round": {v: {kk: round(x) for kk, x in d.items()} for v, d in per_round.items()},
        "binary_rmfe_gkr_only": {kk: round(v) if isinstance(v, float) else v for kk, v in binary.items()},
        "rows": "results/estimates.csv (one row per configuration)",
        "cheapest_per_layout_profile": [
            min(
                (r for r in rows if r["layout"] == lay and r["profile"] == prof and r["weights"] == "low" and r["gkr_zk_masking"] == zk),
                key=lambda r: r["total_charged_lo"],
            )
            for lay, prof in ANCHORS
            for zk in ("none", "libra-degree")
        ],
    }
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "estimates.json").write_text(json.dumps(out, indent=2) + "\n")
    with open(RESULTS / "estimates.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    print("kernels: round = %.0f + %.0f*d gas, EF5 mul %d gas" % (k["round_fixed"], k["round_per_coefficient"], k["ef5_mul"]))
    print("calibration (measured / experiment 12 model):")
    for n, c in cal.items():
        print("  %-17s " % n + "  ".join(f"{w}: bytes {d['bytes_ratio']:.3f} exec {d['exec_ratio']:.2f}" for w, d in c.items()))
    print("GKR per Keccak round of depth (estimate):")
    for v, d in per_round.items():
        print(
            f"  {v:13s} {d['bytes']:6.0f} B  sumcheck {d['exec_sumcheck']:8.0f}  weights {d['exec_weights_low']:8.0f}-{d['exec_weights_high']:8.0f} gas"
        )
    print("binary-rmfe GKR only (projection):", {kk: (round(v) if isinstance(v, float) else v) for kk, v in binary.items()})
    print()
    print("design        depth layout       prof  h  GKR KB  GKR Mgas lo-hi  FRI KB  FRI Mgas  total KB  total Mgas      AIR floor / real (measured)")
    for variant, zk in (("prime-3layer", "none"), ("prime-2layer", "none"), ("prime-3layer", "libra-degree")):
        if zk != "none":
            print("with Libra masking degrees (mask commitments and openings not counted):")
        for depth in depths:
            for layout in ("HidingFriPcs", "LeanZK"):
                prof = "100"
                sel = [r for r in rows if r["design"] == variant and r["gkr_zk_masking"] == zk and r["gkr_depth"] == depth and r["layout"] == layout and r["profile"] == prof]
                lo = next(r for r in sel if r["weights"] == "low")
                hi = next(r for r in sel if r["weights"] == "high")
                print(
                    f"{variant:13s} {depth:5d} {layout:12s} {prof:4s} {lo['trace_log_height']:2d} {lo['gkr_bytes']/1000:6.1f}  "
                    f"{lo['gkr_charged_increment']/1e6:5.2f}-{hi['gkr_charged_increment']/1e6:5.2f}   {lo['fri_bytes_lo']/1000:6.1f}  "
                    f"{lo['fri_charged_lo']/1e6:4.2f}-{lo['fri_charged_hi']/1e6:4.2f}  {lo['total_bytes']/1000:7.1f}  "
                    f"{lo['total_charged_lo']/1e6:5.2f}-{hi['total_charged_hi']/1e6:5.2f}     "
                    f"{lo['air_floor_charged']/1e6:.2f} / {lo['air_real_charged']/1e6:.2f}"
                )


if __name__ == "__main__":
    main()
