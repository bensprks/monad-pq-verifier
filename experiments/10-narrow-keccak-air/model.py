#!/usr/bin/env python3
"""Proof-size model for a narrow Keccak-f[1600] AIR under Plonky3's hiding FRI.

    python3 model.py sweep     # every design, profile and FRI setting; writes results/model.json
    python3 model.py measure   # proves the proxy at the configurations results/model.json names
    python3 model.py check     # the model against every measured proof
    python3 model.py tables    # the README's tables, from results/

The model mirrors, part by part, the proof that Plonky3's uni-stark (0d80373)
produces with `HidingFriPcs`, salted Keccak-256 Merkle trees and a Keccak-256
transcript (prover/src/stark.rs, experiment 04's configuration). `check`
compares it with proofs of the shape-equivalent proxy AIR (prover/src/proxy.rs).

Query counts come from Plonky3's own proven-security report (`narrow-fri
queries`): the fewest queries that reach the profile, in the better of unique
decoding and Johnson-regime list decoding. Prover time and memory are
projections from measurements in experiments 03 and 04 (see PROJECTION).
"""

from __future__ import annotations

import argparse
import itertools
import json
import math
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
PROVER = os.path.join(HERE, "prover", "target", "release", "narrow-fri")
RESULTS = os.path.join(HERE, "results")
MODEL_JSON = os.path.join(RESULTS, "model.json")
MEASURED_JSONL = os.path.join(RESULTS, "measured.jsonl")
EVALS_JSONL = os.path.join(RESULTS, "multi_evals.jsonl")

ELEMENT = 4  # bytes per KoalaBear element, little-endian
DIGEST = 32  # Keccak-256
SALT = 5  # salt elements per opened matrix row (prover/src/stark.rs SALT_ELEMS)
P = 2**31 - 2**24 + 1

# qp-withdraw-v0: about 20 Keccak-f permutations (charter decision 7).
PERMUTATIONS = 20

# Cells (trace entries) per Keccak-f[1600] permutation, and the rest of each design.
# `aux` is the number of extension-field LogUp columns a narrow layout needs to move
# state between rows (Plonky3's batch-stark: one per lookup, plus a running sum).
DESIGNS = {
    "state-floor": {
        "cells": 1600 * 24,
        "degree": 2,
        "aux": 0,
        "preprocessed": 0,
        "about": "A lower bound no AIR reaches: the 1,600-bit state once per round and nothing else, "
        "degree 2 (χ), no columns to route state between rows, no preprocessed columns.",
    },
    "keccak-air-reshaped": {
        "cells": 2633 * 24,
        "degree": 3,
        "aux": 2,
        "preprocessed": 0,
        "about": "Plonky3 keccak-air's 63,192 cells per permutation (2,633 columns × 24 rows) folded into "
        "fewer columns, with the smallest LogUp bus (one lookup: two extension columns) to carry "
        "state between rows; round constants as periodic columns.",
    },
    "zisk-narrow": {
        "cells": 89775,
        "degree": 3,
        "aux": 2,
        "preprocessed": 0,
        "about": "ZisK's narrowest published Keccak-f layout (89,775 cells per permutation, 266 columns, "
        "degree 3), with the same one-lookup bus in place of its multi-row openings.",
    },
}

# Proven profiles (docs/security.md) and the challenge fields tried at each.
# KoalaBear: degree 4 (123 bits), quintic X^5 + X^2 - 1 (154), degree 8 (247).
PROFILES = [("128", 8), ("128", 5), ("100", 5), ("100", 8), ("100", 4)]

LOG_BLOWUPS = range(1, 11)
POW_BITS = (16, 20, 22, 24, 26, 28)
# Grinding at the other sites, as (bits at the out-of-domain and batching challenges,
# bits before each folding challenge). Degree 8 needs none. In the smaller fields the
# batching and folding errors are divided by a smaller field, so the Johnson regime
# needs grinding there: always in degree 4, at 128 bits in the quintic.
SIDE_AND_COMMIT_BITS = {8: [(0, 0)], 5: [(0, 0), (20, 20), (24, 20)], 4: [(20, 20), (24, 20)]}
ARITIES = (1, 2, 3, 4, 5)
FINAL_LOGS = range(0, 11)
CAPS = range(0, 5)
LOG_HEIGHTS = range(10, 19)

# Client budget (charter decision 6): Chromium with 8 threads, mean time.
TARGET_S = 10.0
STRETCH_S = 5.0
# The roadmap's stop for track A: about 140 KB and 8.85M gas at the 128 profile.
STOP_BYTES = 140_000
WASM32_BYTES = 4 * 2**30

# PROJECTION. Prover time and memory per committed base-field element, from
# measured provers (all on Apple M3 Max):
# - experiment 04, plonky3-uni-r4 at N = 20 (same uni-stark and hiding FRI;
#   experiments/04-keccak-circuit/results/summary.json):
#   540.2 ms in wasm-chromium-1t and 71,041,024 B of WASM memory for 11,436,032
#   committed elements (4,096 rows × 2,792 columns) -> 47.2 ns and 6.2 B each;
# - experiment 03: Chromium with 8 threads is 2.8-6.9× faster than with one, and
#   67.3M (8 threads) and 10.3M (1 thread) Keccak-256 grinding attempts per second.
EXP04_MS_1T = 540.2
EXP04_MEMORY = 71_041_024
EXP04_ELEMENTS = 4096 * (2637 + 8 + 128 + 16 + 3)
NS_1T = EXP04_MS_1T * 1e6 / EXP04_ELEMENTS
BYTES_PER_ELEMENT = EXP04_MEMORY / EXP04_ELEMENTS
SPEEDUP_8T = (6.9, 2.8)  # best and worst measured in experiment 03
HASHES_8T = 67.3e6
HASHES_1T = 10.3e6

# GAS. Experiment 01: max(21,000 + 16·nz + 4·z + execution, 21,000 + 40·nz + 10·z).
# Charter: Quantum Pools' withdrawal today, the same proof system, 110-114 KB proof,
# 5.59M verifier gas, 8.85M per withdrawal.
QP_PROOF_BYTES = (110_000, 114_000)
QP_VERIFIER_GAS = 5_590_000
QP_WITHDRAWAL_GAS = 8_850_000
TX_BASE = 21_000
# Experiment 02 (Monad, execution gas): KoalaBear⁸ and KoalaBear⁵ kernels, Merkle step, leaf.
KERNELS = {
    8: {"mul": 2444.8, "mul_base": 302.5, "add": 44.8, "load": 56.9},
    5: {"mul": 684.8, "mul_base": 191.5, "add": 44.8, "load": 62.9},
    4: {"mul": 433.8, "mul_base": 150.5, "add": 44.8, "load": 62.9},
}
MERKLE_STEP = 121.0  # 2-to-1 Keccak-256 compression, sibling from calldata
LEAF_PER_ELEMENT = 164.0 / 16  # range-check and hash a 16-element base leaf


# ---------------------------------------------------------------- structure


def quotient_chunks(degree: int) -> int:
    """uni-stark under zero knowledge (p3_security::shape::StarkAirParams::from_air)."""
    return (1 << math.ceil(math.log2(max(degree, 2)))) * 2


def arities(fold_bits: int, max_arity: int) -> list[int]:
    out = []
    while fold_bits > 0:
        out.append(min(max_arity, fold_bits))
        fold_bits -= out[-1]
    return out


def siblings_expected(queries: int, depth: int, cap: int) -> float:
    """Expected sibling digests in a pruned multiproof for `queries` uniform leaf
    indices (with replacement) in a tree of 2^depth leaves with a 2^cap cap."""
    total = 0.0
    for m in range(cap + 1, depth + 1):
        total += 2**m * ((1 - 2.0**-m) ** queries - (1 - 2.0 ** (1 - m)) ** queries)
    return total


def compressions_expected(queries: int, depth: int, cap: int) -> float:
    """Expected 2-to-1 hashes a verifier computes for the same multiproof."""
    total = 0.0
    for m in range(cap, depth):
        total += 2**m * (1 - (1 - 2.0**-m) ** queries)
    return total


def layout(width: int, log_height: int, degree: int, aux: int, preprocessed: int, ext: int) -> list[dict]:
    """The committed matrices: widths in base-field columns and opening points.
    Hiding FRI appends `ext` random codewords to every matrix it commits for the
    prover; preprocessed columns are committed at setup, salted but not masked."""
    r = ext
    trees = [
        {"name": "random", "widths": [ext + r], "points": 1, "in_proof": True},
        {"name": "trace", "widths": [width + r], "points": 2, "in_proof": True},
    ]
    if aux:
        trees.append({"name": "lookup", "widths": [aux * ext + r], "points": 2, "in_proof": True})
    trees.append({"name": "quotient", "widths": [ext + r] * quotient_chunks(degree), "points": 1, "in_proof": True})
    if preprocessed:
        trees.append({"name": "preprocessed", "widths": [preprocessed], "points": 1, "in_proof": False})
    return trees


def proof_size(design: dict, width: int, log_height: int, ext: int, fri: dict, queries: int) -> dict:
    """Flat bytes (4 per element, 32 per digest) of one proof, by part, in expectation."""
    b, a, L, cap = fri["log_blowup"], fri["max_log_arity"], fri["log_final_poly_len"], fri["cap_height"]
    trees = layout(width, log_height, design["degree"], design["aux"], design["preprocessed"], ext)
    n0 = log_height + 1 + b
    q = queries
    part = {}
    for t in trees:
        part[f"{t['name']} rows"] = q * sum(t["widths"]) * ELEMENT
    part["salts"] = sum(q * len(t["widths"]) * SALT for t in trees) * ELEMENT
    part["input paths"] = len(trees) * siblings_expected(q, n0, cap) * DIGEST
    rounds = arities(log_height + 1 - L, a)
    depth, fri_sib, fri_salt, fri_path = n0, 0, 0, 0.0
    for ar in rounds:
        depth -= ar
        fri_sib += q * (2**ar - 1) * ext * ELEMENT
        fri_salt += q * SALT * ELEMENT
        fri_path += siblings_expected(q, depth, min(cap, depth)) * DIGEST
    part["fri siblings"] = fri_sib
    part["fri salts"] = fri_salt
    part["fri paths"] = fri_path
    ood = sum(sum(t["widths"]) * t["points"] for t in trees)
    part["out-of-domain values"] = ood * ext * ELEMENT
    commits = sum(t["in_proof"] for t in trees) + len(rounds)
    part["commitments"] = commits * 2**cap * DIGEST
    part["final polynomial"] = 2**L * ext * ELEMENT
    part["proof-of-work witnesses"] = (3 + len(rounds)) * ELEMENT
    part["degree bits"] = 8
    committed = sum(sum(t["widths"]) for t in trees if t["in_proof"]) * 2**n0
    fri_codewords = 0
    depth = n0
    for ar in rounds[:-1]:
        depth -= ar
        fri_codewords += ext * 2**depth
    return {
        "bytes": sum(part.values()),
        "parts": part,
        "rounds": rounds,
        "trees": [t["name"] for t in trees],
        "ood_values": ood,
        "committed_elements": committed + fri_codewords,
        "preprocessed_elements": design["preprocessed"] * 2**n0,
    }


def zero_bytes(size: dict) -> float:
    """Expected zero bytes: a canonical element's low three bytes are zero with
    probability 1/256 each and its top byte with about 1/128; a digest byte 1/256."""
    parts = size["parts"]
    digest_bytes = parts["input paths"] + parts["fri paths"] + parts["commitments"]
    element_bytes = size["bytes"] - digest_bytes - parts["degree bits"]
    return element_bytes / ELEMENT * (3 / 256 + 1 / 128) + digest_bytes / 256 + 7


# ---------------------------------------------------------------- prover projection


def projection(size: dict, fri: dict) -> dict:
    elements = size["committed_elements"]
    side, commit = fri["side_pow_bits"], fri["commit_pow_bits"]
    # Expected attempts: 2^bits at each grinding site (one when it grinds no bits).
    hashes = 2 ** fri["pow_bits"] + 2 * 2**side + len(size["rounds"]) * 2**commit
    grind_8t, grind_1t = hashes / HASHES_8T, hashes / HASHES_1T
    base_1t = elements * NS_1T * 1e-9
    return {
        "committed_elements": elements,
        "memory_bytes": (elements + size["preprocessed_elements"]) * BYTES_PER_ELEMENT,
        "grinding_hashes": hashes,
        "chromium_8t_s": [base_1t / SPEEDUP_8T[0] + grind_8t, base_1t / SPEEDUP_8T[1] + grind_8t],
        "chromium_1t_s": base_1t + grind_1t,
    }


def within(proj: dict, seconds: float, case: int) -> bool:
    return proj["chromium_8t_s"][case] <= seconds and proj["memory_bytes"] <= WASM32_BYTES


# ---------------------------------------------------------------- gas estimate


def gas(size: dict, ext: int, design: dict, width: int, log_height: int, fri: dict) -> dict:
    """Estimates of the withdrawal's gas; none is measured.

    - Floor: experiment 01's calldata floor for the proof bytes, exact for a given size.
    - Scaled: Quantum Pools' verifier (charter: 5.59M gas for 110-114 KB of the same proof
      system) scaled by proof bytes.
    - Kernels: the verifier's field arithmetic and hashing counted with experiment 02's
      per-operation gas, with no memory, control-flow or transcript overhead, so a
      lower bound on a real verifier's execution.
    Both withdrawal figures add the part of Quantum Pools' 8.85M that is neither its
    verifier, nor its proof's calldata, nor the 21,000 base cost."""
    nbytes = size["bytes"]
    z = zero_bytes(size)
    nz = nbytes - z
    floor = TX_BASE + 40 * nz + 10 * z
    calldata = 16 * nz + 4 * z
    rest = [QP_WITHDRAWAL_GAS - QP_VERIFIER_GAS - TX_BASE - 16 * x for x in reversed(QP_PROOF_BYTES)]
    scaled = [nbytes * QP_VERIFIER_GAS / x for x in reversed(QP_PROOF_BYTES)]

    k = KERNELS[ext]
    q = fri["num_queries"]
    trees = layout(width, log_height, design["degree"], design["aux"], design["preprocessed"], ext)
    n0 = log_height + 1 + fri["log_blowup"]
    cap = fri["cap_height"]
    part = {}
    part["leaf hashes"] = sum(q * (sum(t["widths"]) + SALT * len(t["widths"])) for t in trees) * LEAF_PER_ELEMENT
    part["input paths"] = len(trees) * compressions_expected(q, n0, cap) * MERKLE_STEP
    columns_points = sum(sum(t["widths"]) * t["points"] for t in trees)
    matrix_points = sum(len(t["widths"]) * t["points"] for t in trees)
    part["DEEP quotients"] = q * (
        columns_points * (k["mul_base"] + k["add"]) + matrix_points * (k["mul"] + k["add"]) + 3 * k["mul"]
    )
    fri_work, depth = 0.0, n0
    for ar in arities(log_height + 1 - fri["log_final_poly_len"], fri["max_log_arity"]):
        depth -= ar
        fri_work += q * ((2**ar - 1) * k["load"] + (2**ar * ext + SALT) * LEAF_PER_ELEMENT)
        fri_work += compressions_expected(q, depth, min(cap, depth)) * MERKLE_STEP
        fri_work += q * (2**ar - 1) * (k["mul"] + 2 * k["add"] + k["mul_base"])
    part["FRI rounds"] = fri_work
    part["final polynomial"] = q * 2 ** fri["log_final_poly_len"] * (k["mul"] + k["add"])
    part["out-of-domain values"] = size["ood_values"] * (k["load"] + k["mul"] + k["add"])
    part["constraints at the out-of-domain point"] = width * (design["degree"] + 1) * k["mul"]
    kernels = sum(part.values())
    return {
        "zero_bytes": round(z),
        "calldata_floor": round(floor),
        "verifier_scaled": [round(x) for x in scaled],
        "verifier_kernels": round(kernels),
        "withdrawal_scaled": [round(max(floor, TX_BASE + calldata + s + r)) for s, r in zip(scaled, rest)],
        "withdrawal_kernels": [round(max(floor, TX_BASE + calldata + kernels + r)) for r in rest],
        "kernel_parts": {name: round(v) for name, v in part.items()},
    }


# ---------------------------------------------------------------- query counts


def solve(requests: list[dict]) -> list[dict]:
    """Run `narrow-fri queries` over the requests, in parallel chunks."""
    if not os.path.exists(PROVER):
        sys.exit(f"{PROVER} is missing: build it with cargo build --release in prover/")
    chunk = max(1, len(requests) // (4 * (os.cpu_count() or 4)) + 1)
    batches = [requests[i : i + chunk] for i in range(0, len(requests), chunk)]

    def run(batch):
        text = "\n".join(json.dumps(r) for r in batch)
        out = subprocess.run([PROVER, "queries"], input=text, capture_output=True, text=True, check=True).stdout
        return [json.loads(line) for line in out.splitlines()]

    with ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
        return [a for batch in pool.map(run, batches) for a in batch]


def width_for(design: dict, log_height: int) -> int:
    """Main-trace width that fits the workload into 2^log_height rows."""
    return math.ceil(PERMUTATIONS * design["cells"] / 2**log_height)


def request(
    design: dict, log_height: int, ext: int, target: int, b: int, pow_: int, side: int, commit: int, a: int, L: int
) -> dict:
    width = width_for(design, log_height)
    return {
        "log_height": log_height,
        # Lookup columns are opened like trace columns: the report counts them as batched functions.
        "width": width + design["aux"] * ext,
        "preprocessed_width": design["preprocessed"],
        "degree": design["degree"],
        "constraints": width,
        "ext": ext,
        "log_blowup": b,
        "pow_bits": pow_,
        "side_pow_bits": side,
        "commit_pow_bits": commit,
        "max_log_arity": a,
        "log_final_poly_len": L,
        "target": float(target),
    }


# ---------------------------------------------------------------- sweep

FRI_KEYS = [
    "log_blowup",
    "num_queries",
    "pow_bits",
    "side_pow_bits",
    "commit_pow_bits",
    "max_log_arity",
    "log_final_poly_len",
    "cap_height",
]
PROJECTION_KEYS = ["committed_elements", "memory_mib", "chromium_8t_s_optimistic", "chromium_8t_s_conservative", "chromium_1t_s"]
# The fields reported in full at each profile (grids, gas, measured proofs).
GAS_PROFILES = (("128", 8), ("128", 5), ("100", 5), ("100", 4))


def compact(c: dict | None) -> dict | None:
    if c is None:
        return None
    p = c["projection"]
    return {
        "log_height": c["log_height"],
        "width": c["width"],
        "fri": [c["fri"][k] for k in FRI_KEYS],
        "bytes": round(c["size"]["bytes"]),
        "proven_bits": c["proven_bits"],
        "projection": [
            p["committed_elements"],
            round(p["memory_bytes"] / 2**20),
            round(p["chromium_8t_s"][0], 2),
            round(p["chromium_8t_s"][1], 2),
            round(p["chromium_1t_s"], 1),
        ],
    }


def full(c: dict | None) -> dict | None:
    if c is None:
        return None
    out = compact(c)
    out["regime"] = c["regime"]
    out["binding_term"] = c["binding_term"]
    report = c["report"]["ldr" if c["regime"].startswith("ListDecoding") else "udr"]
    out["security_terms"] = {t["label"]: round(t["bits"], 2) for t in report["terms"]}
    out["trees"] = c["size"]["trees"]
    out["rounds"] = c["size"]["rounds"]
    out["parts"] = {k: round(v) for k, v in c["size"]["parts"].items()}
    out["gas"] = c.get("gas") or gas(c["size"], c["ext"], DESIGNS[c["design"]], c["width"], c["log_height"], c["fri"])
    return out


# Name: (seconds, projection case, most grinding bits). A b-bit search takes an
# exponentially distributed time, so at 28 bits its 95th percentile (3× the mean)
# alone is about 12 s with 8 threads; the last budget keeps to 24 bits.
BUDGETS = {
    "within_10s_optimistic": (TARGET_S, 0, 28),
    "within_10s_conservative": (TARGET_S, 1, 28),
    "within_5s_optimistic": (STRETCH_S, 0, 28),
    "within_10s_optimistic_24_bits": (TARGET_S, 0, 24),
}


def sweep() -> dict:
    grid = []
    for name, design in DESIGNS.items():
        for h in LOG_HEIGHTS:
            width = width_for(design, h)
            if width < 2 * design["degree"] or width > 4096:
                continue
            for (target, ext), b, pow_, a, L in itertools.product(PROFILES, LOG_BLOWUPS, POW_BITS, ARITIES, FINAL_LOGS):
                if L > h:
                    continue
                for side, commit in SIDE_AND_COMMIT_BITS[ext]:
                    grid.append((name, h, width, ext, target, b, pow_, side, commit, a, L))
    answers = solve([request(DESIGNS[g[0]], g[1], g[3], int(g[4]), *g[5:]) for g in grid])

    best: dict = {}

    def offer(key, c, value):
        if key not in best or value < best[key][0]:
            best[key] = (value, c)

    empty_design = {"degree": 2, "aux": 0, "preprocessed": 0}
    for g, ans in zip(grid, answers):
        name, h, width, ext, target, b, pow_, side, commit, a, L = g
        q = ans["num_queries"]
        if q is None:
            continue
        rounds = arities(h + 1 - L, a)
        for cap in CAPS:
            if cap > h + 1 + b - sum(rounds):
                continue
            fri = {
                "log_blowup": b,
                "num_queries": q,
                "pow_bits": pow_,
                "side_pow_bits": side,
                "commit_pow_bits": commit,
                "max_log_arity": a,
                "log_final_poly_len": L,
                "cap_height": cap,
            }
            size = proof_size(DESIGNS[name], width, h, ext, fri, q)
            c = {
                "design": name,
                "profile": target,
                "ext": ext,
                "log_height": h,
                "width": width,
                "fri": fri,
                "proven_bits": round(ans["proven_bits"], 3),
                "regime": ans["regime"],
                "binding_term": ans["binding_term"],
                "report": ans["report"],
                "size": size,
                "projection": projection(size, fri),
            }
            nbytes = size["bytes"]
            for budget, (seconds, case, max_pow) in BUDGETS.items():
                if max(pow_, side, commit) <= max_pow and within(c["projection"], seconds, case):
                    offer(("frontier", name, target, ext, h, budget), c, nbytes)
                    offer(("best", name, target, ext, budget), c, nbytes)
            if 64 <= width <= 128 and b in (2, 3, 4) and (target, ext) in GAS_PROFILES:
                offer(("grid", name, target, ext, h, b, pow_), c, nbytes)
            if not within(c["projection"], TARGET_S, 0):
                continue
            if (target, ext) in GAS_PROFILES:
                c = dict(c, gas=gas(size, ext, DESIGNS[name], width, h, fri))
                offer(("cheapest", name, target, ext), c, c["gas"]["withdrawal_kernels"][1])
                # The most favourable estimate for a proof within the stop's size.
                if nbytes <= STOP_BYTES:
                    lowest = min(c["gas"]["withdrawal_scaled"][0], c["gas"]["withdrawal_kernels"][0])
                    offer(("cheapest_small", name, target, ext), c, lowest)
            if name == "state-floor" and target == "128":
                empty = proof_size(empty_design, 0, h, ext, fri, q)
                offer(("empty", ext, h), dict(c, size=empty), empty["bytes"])

    def pick(key):
        return best.get(key, (None, None))[1]

    out = {
        "about": "Expected flat proof bytes (4 per element, 32 per digest) of uni-stark with hiding FRI at "
        "Plonky3 0d80373 for qp-withdraw-v0 (20 Keccak-f permutations). Query counts are Plonky3's proven "
        "report; prover time and memory are projections; gas is an estimate. See model.py.",
        "keys": {"fri": FRI_KEYS, "projection": PROJECTION_KEYS},
        "designs": DESIGNS,
        "projection_basis": {
            "ns_per_element_chromium_1t": round(NS_1T, 2),
            "bytes_per_element": round(BYTES_PER_ELEMENT, 2),
            "chromium_8t_speedup": SPEEDUP_8T,
            "hashes_per_second": {"chromium_8t": HASHES_8T, "chromium_1t": HASHES_1T},
            "wasm32_bytes": WASM32_BYTES,
        },
        "best": [],
        "cheapest_gas": [],
        "cheapest_gas_within_140kb": [],
        "frontier": [],
        "grid": [],
        "empty_trace": [],
    }
    for name, target, ext in sorted({k[1:4] for k in best if k[0] == "best"}):
        row = {"design": name, "profile": target, "ext": ext}
        for budget in BUDGETS:
            row[budget] = full(pick(("best", name, target, ext, budget)))
        out["best"].append(row)
    for key in sorted(k for k in best if k[0] == "cheapest"):
        out["cheapest_gas"].append({"design": key[1], "profile": key[2], "ext": key[3], "within_10s_optimistic": full(pick(key))})
    for key in sorted(k for k in best if k[0] == "cheapest_small"):
        out["cheapest_gas_within_140kb"].append(
            {"design": key[1], "profile": key[2], "ext": key[3], "within_10s_optimistic": full(pick(key))}
        )
    for name, target, ext, h in sorted({k[1:5] for k in best if k[0] == "frontier"}):
        row = {"design": name, "profile": target, "ext": ext, "log_height": h, "width": width_for(DESIGNS[name], h)}
        for budget in ("within_10s_optimistic", "within_10s_conservative"):
            row[budget] = compact(pick(("frontier", name, target, ext, h, budget)))
        out["frontier"].append(row)
    for key in sorted(k for k in best if k[0] == "grid"):
        out["grid"].append({"design": key[1], "profile": key[2], "ext": key[3], **compact(pick(key))})
    for key in sorted(k for k in best if k[0] == "empty"):
        c = pick(key)
        out["empty_trace"].append(
            {
                "profile": "128",
                "ext": key[1],
                "log_height": key[2],
                "fri": [c["fri"][k] for k in FRI_KEYS],
                "bytes": round(c["size"]["bytes"]),
                "parts": {k: round(v) for k, v in c["size"]["parts"].items()},
            }
        )
    return out


def write_json(obj: dict, path: str) -> None:
    """One record per line for lists, so the file diffs and reads by row."""
    with open(path, "w") as f:
        f.write("{\n")
        items = list(obj.items())
        for i, (k, v) in enumerate(items):
            f.write(f" {json.dumps(k)}: ")
            if isinstance(v, list):
                f.write("[\n" + ",\n".join("  " + json.dumps(x, ensure_ascii=False) for x in v) + "\n ]")
            else:
                f.write(json.dumps(v, ensure_ascii=False))
            f.write(",\n" if i < len(items) - 1 else "\n")
        f.write("}\n")


# ---------------------------------------------------------------- measurement and check


def measured_configs(model: dict) -> list[dict]:
    """What `measure` proves: the calibration point (experiment 04's wide AIR at its
    own settings) and, per design, the smallest configuration within the 10 s target
    whose width is in 64-128, at profile 128 (KoalaBear⁸) and profile 100 (quintic).
    A design with lookup columns is proved with them folded into the main trace (the
    same rows and openings, one tree fewer); `check` models the same shape."""
    out = [
        {
            "label": "calibration: experiment 04's wide AIR (2,637 columns, 2^9 rows, rate 1/4)",
            "shape": {"log_height": 9, "width": 2637, "preprocessed_width": 3, "degree": 3, "constraints": 2700},
            "ext": 8,
            "fri": [2, 113, 16, 16, 0, 3, 0, 0],
        }
    ]
    for name, design in DESIGNS.items():
        for target, ext in GAS_PROFILES:
            rows = [
                r["within_10s_optimistic"]
                for r in model["frontier"]
                if (r["design"], r["profile"], r["ext"]) == (name, target, ext)
                and 64 <= r["width"] <= 128
                and r["within_10s_optimistic"]
            ]
            if not rows:
                continue
            c = min(rows, key=lambda r: r["bytes"])
            out.append(
                {
                    "label": f"{name}, profile {target}, 2^{c['log_height']} rows × {c['width']} columns",
                    "shape": {
                        "log_height": c["log_height"],
                        "width": c["width"] + design["aux"] * ext,
                        "preprocessed_width": design["preprocessed"],
                        "degree": design["degree"],
                        "constraints": c["width"],
                    },
                    "ext": ext,
                    "fri": c["fri"],
                }
            )
    return out


def measure(proofs: int) -> None:
    with open(MODEL_JSON) as f:
        model = json.load(f)
    with open(MEASURED_JSONL, "w") as out:
        for m in measured_configs(model):
            s, fri = m["shape"], dict(zip(FRI_KEYS, m["fri"]))
            args = [PROVER, "prove", "--ext", str(m["ext"]), "--proofs", str(proofs)]
            args += ["--log-height", str(s["log_height"]), "--width", str(s["width"]), "--preprocessed", str(s["preprocessed_width"])]
            args += ["--degree", str(s["degree"]), "--constraints", str(s["constraints"])]
            args += ["--log-blowup", str(fri["log_blowup"]), "--queries", str(fri["num_queries"]), "--pow", str(fri["pow_bits"])]
            args += ["--side-pow", str(fri["side_pow_bits"]), "--commit-pow", str(fri["commit_pow_bits"])]
            args += ["--arity", str(fri["max_log_arity"])]
            args += ["--final-log", str(fri["log_final_poly_len"]), "--cap", str(fri["cap_height"])]
            sys.stderr.write(f"proving: {m['label']}\n")
            res = json.loads(subprocess.run(args, capture_output=True, text=True, check=True).stdout)
            per_proof = [
                {
                    "verified": p["verified"],
                    "postcard_bytes": p["postcard_bytes"],
                    "flat_bytes": p["whole"]["element_bytes"] + 8 * p["whole"]["words"],
                    "digests": p["whole"]["words"] // 4,
                }
                for p in res["proofs"]
            ]
            record = {
                "label": m["label"],
                "shape": s,
                "ext": m["ext"],
                "fri": m["fri"],
                "proven_bits_from_air": res["proven_bits_from_air"],
                "quotient_chunks": res["quotient_chunks"],
                "proofs": per_proof,
                "first_proof": res["proofs"][0],
            }
            out.write(json.dumps(record) + "\n")
    with open(EVALS_JSONL, "w") as out:
        for h, w, pre, d, k in ((9, 2637, 3, 3, 2700), (14, 64, 0, 2, 64), (13, 128, 0, 3, 128)):
            args = [PROVER, "evals", "--log-height", str(h), "--width", str(w), "--preprocessed", str(pre)]
            args += ["--degree", str(d), "--constraints", str(k), "--profile", "128", "--log-blowup", "2", "--proofs", "3"]
            sys.stderr.write(f"multi-stark: 2^{h} rows × {w} columns\n")
            out.write(subprocess.run(args, capture_output=True, text=True, check=True).stdout.strip() + "\n")


def load_jsonl(path: str) -> list[dict]:
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def check() -> int:
    """Model against measurement: every proof verified, and the modelled flat size is
    within 1% of the measured mean. (The prover's tests check that the security report
    from the shape alone equals the one Plonky3 derives from the AIR.) For multi-stark,
    the column evaluations are exactly 32 bytes per opened value."""
    bad = 0
    for m in load_jsonl(MEASURED_JSONL):
        s, fri = m["shape"], dict(zip(FRI_KEYS, m["fri"]))
        design = {"degree": s["degree"], "aux": 0, "preprocessed": s["preprocessed_width"]}
        model = proof_size(design, s["width"], s["log_height"], m["ext"], fri, fri["num_queries"])
        flat = [p["flat_bytes"] for p in m["proofs"]]
        mean = sum(flat) / len(flat)
        err = (model["bytes"] - mean) / mean
        ok = all(p["verified"] for p in m["proofs"]) and abs(err) < 0.01
        bad += not ok
        print(f"{'ok ' if ok else 'BAD'} {m['label']}, {field(m['ext'])}: {len(flat)} proofs, flat {min(flat):,}-{max(flat):,} B "
              f"(mean {mean:,.0f}), model {model['bytes']:,.0f} ({100 * err:+.2f}%), postcard {min(p['postcard_bytes'] for p in m['proofs']):,}-"
              f"{max(p['postcard_bytes'] for p in m['proofs']):,} B, proven {m['proven_bits_from_air']} bits")
    for e in load_jsonl(EVALS_JSONL):
        s = e["shape"]
        evals = [p["column_evaluations"]["element_bytes"] for p in e["proofs"]]
        whole = [p["postcard_bytes"] for p in e["proofs"]]
        free = s["width"] - min(s["constraints"], s["width"] // 2)
        expected = (s["width"] + free) * 32
        ok = all(p["verified"] for p in e["proofs"]) and set(evals) == {expected}
        bad += not ok
        print(f"{'ok ' if ok else 'BAD'} multi-stark {s['width']} columns, 2^{s['log_height']} rows: column evaluations "
              f"{evals[0]:,} B = ({s['width']} + {free} next-row) × 32, whole proof {min(whole):,}-{max(whole):,} B, "
              f"proven {e['proven_bits']:.2f} bits")
    return 1 if bad else 0


# ---------------------------------------------------------------- tables


def kb(x) -> str:
    return "—" if x is None else f"{x / 1000:.1f} KB"


def mgas(x) -> str:
    return f"{x / 1e6:.2f}M"


def fri_text(c: dict) -> str:
    f = dict(zip(FRI_KEYS, c["fri"]))
    cap = f", cap height {f['cap_height']}" if f["cap_height"] else ""
    side = f" (side {f['side_pow_bits']}, folds {f['commit_pow_bits']})" if f["side_pow_bits"] or f["commit_pow_bits"] else ""
    return (
        f"rate 1/{2 ** f['log_blowup']}, {f['num_queries']} queries, {f['pow_bits']}-bit grinding{side}, "
        f"arity {2 ** f['max_log_arity']}, final polynomial {2 ** f['log_final_poly_len']}{cap}"
    )


def time_text(c: dict) -> str:
    p = dict(zip(PROJECTION_KEYS, c["projection"]))
    return (
        f"{p['chromium_8t_s_optimistic']:.1f}–{p['chromium_8t_s_conservative']:.1f} s | {p['chromium_1t_s']:.1f} s | "
        f"{p['memory_mib'] / 1024:.2f} GiB"
    )


def field(ext: int) -> str:
    return {4: "KoalaBear⁴", 5: "KoalaBear⁵", 8: "KoalaBear⁸"}[ext]


def tables() -> None:
    with open(MODEL_JSON) as f:
        model = json.load(f)
    print("### Smallest proof within the 10 s target (optimistic projection)\n")
    print("| Design | Profile | Field | Rows × columns | Proof | Configuration | 8 threads | 1 thread | Memory |")
    print("|---|---|---|---|---:|---|---:|---:|---:|")
    for row in model["best"]:
        c = row["within_10s_optimistic"]
        if c is None:
            continue
        print(
            f"| {row['design']} | {row['profile']} | {field(row['ext'])} | 2^{c['log_height']} × {c['width']} | "
            f"{kb(c['bytes'])} | {fri_text(c)} | {time_text(c)} |"
        )
    print("\n### Smallest proof by budget\n")
    print("| Design | Profile | Field | " + " | ".join(BUDGETS) + " |")
    print("|---|---|---|" + "---:|" * len(BUDGETS))
    for row in model["best"]:
        if (row["profile"], row["ext"]) not in GAS_PROFILES:
            continue
        cells = []
        for budget in BUDGETS:
            c = row[budget]
            cells.append("—" if c is None else f"{kb(c['bytes'])} (2^{c['log_height']}, 1/{2 ** c['fri'][0]}, {c['fri'][2]} bits)")
        print(f"| {row['design']} | {row['profile']} | {field(row['ext'])} | " + " | ".join(cells) + " |")
    for ext in (8, 5):
        print(f"\n### Where the bytes go (smallest within 10 s, profile 128, {field(ext)})\n")
        rows = [r["within_10s_optimistic"] for r in model["best"] if (r["profile"], r["ext"]) == ("128", ext)]
        names = [r["design"] for r in model["best"] if (r["profile"], r["ext"]) == ("128", ext)]
        print("| Part | " + " | ".join(names) + " |")
        print("|---|" + "---:|" * len(names))
        parts = list(dict.fromkeys(k for c in rows for k in c["parts"]))
        for part in parts:
            print(f"| {part} | " + " | ".join(kb(c["parts"].get(part, 0)) for c in rows) + " |")
        print("| **total** | " + " | ".join(f"**{kb(c['bytes'])}**" for c in rows) + " |")
        print("| security terms (bits) | " + " | ".join(
            ", ".join(f"{k} {v}" for k, v in c["security_terms"].items()) for c in rows) + " |")
    for ext in (8, 5):
        print(f"\n### By height (profile 128, {field(ext)}, within 10 s, optimistic)\n")
        print("| Rows | " + " | ".join(DESIGNS) + " | No trace columns |")
        print("|---|" + "---:|" * (len(DESIGNS) + 1))
        for h in LOG_HEIGHTS:
            cells = []
            for name in DESIGNS:
                r = next(
                    (r for r in model["frontier"] if (r["design"], r["profile"], r["ext"], r["log_height"]) == (name, "128", ext, h)),
                    None,
                )
                c = r and r["within_10s_optimistic"]
                cells.append("—" if not c else f"{kb(c['bytes'])} ({c['width']} col., 1/{2 ** c['fri'][0]})")
            e = next((e for e in model["empty_trace"] if (e["ext"], e["log_height"]) == (ext, h)), None)
            cells.append("—" if not e else f"{kb(e['bytes'])} (1/{2 ** e['fri'][0]})")
            print(f"| 2^{h} | " + " | ".join(cells) + " |")
    print("\n### Rate and grinding (64-128 columns): proof (queries), smallest over arity, final polynomial and cap\n")
    for target, ext in GAS_PROFILES:
        print(f"Profile {target}, {field(ext)}:\n")
        print("| Design | Rows × columns | Rate | " + " | ".join(f"{p} bits" for p in POW_BITS) + " | 8 threads at 24 bits | Memory |")
        print("|---|---|---|" + "---:|" * len(POW_BITS) + "---:|---:|")
        cells = {}
        for c in model["grid"]:
            if (c["profile"], c["ext"]) == (target, ext):
                f = dict(zip(FRI_KEYS, c["fri"]))
                cells[(c["design"], c["log_height"], c["width"], f["log_blowup"], f["pow_bits"])] = c
        for name, h, w, b in sorted({k[:4] for k in cells}, key=lambda k: (list(DESIGNS).index(k[0]), k[1], k[3])):
            row = [cells.get((name, h, w, b, p)) for p in POW_BITS]
            text = ["—" if c is None else f"{kb(c['bytes'])} ({c['fri'][1]})" for c in row]
            ref = cells.get((name, h, w, b, 24))
            p = dict(zip(PROJECTION_KEYS, ref["projection"])) if ref else None
            tail = "— | —" if not p else (
                f"{p['chromium_8t_s_optimistic']:.1f}–{p['chromium_8t_s_conservative']:.1f} s | {p['memory_mib'] / 1024:.2f} GiB"
            )
            print(f"| {name} | 2^{h} × {w} | 1/{2 ** b} | " + " | ".join(text) + f" | {tail} |")
        print()
    print("\n### Gas (estimates, within 10 s)\n")
    print("| Design | Profile | Chosen for | Proof | Floor | Verifier: scaled | Verifier: kernels | Withdrawal: scaled | Withdrawal: kernels | Configuration |")
    print("|---|---|---|---:|---:|---:|---:|---:|---:|---|")
    choices = (
        ("size", model["best"]),
        ("gas", model["cheapest_gas"]),
        ("gas, at most 140 KB", model["cheapest_gas_within_140kb"]),
    )
    for which, rows in choices:
        for row in rows:
            c = row["within_10s_optimistic"]
            if c is None or (row["profile"], row["ext"]) not in GAS_PROFILES:
                continue
            g = c["gas"]
            print(
                f"| {row['design']} | {row['profile']} | {which} | {kb(c['bytes'])} | {mgas(g['calldata_floor'])} | "
                f"{mgas(g['verifier_scaled'][0])}–{mgas(g['verifier_scaled'][1])} | {mgas(g['verifier_kernels'])} | "
                f"{mgas(g['withdrawal_scaled'][0])}–{mgas(g['withdrawal_scaled'][1])} | "
                f"{mgas(g['withdrawal_kernels'][0])}–{mgas(g['withdrawal_kernels'][1])} | {fri_text(c)} |"
            )


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=["sweep", "measure", "check", "tables"])
    p.add_argument("--proofs", type=int, default=20)
    args = p.parse_args(argv)
    os.makedirs(RESULTS, exist_ok=True)
    if args.command == "sweep":
        write_json(sweep(), MODEL_JSON)
        return 0
    if args.command == "measure":
        measure(args.proofs)
        return 0
    if args.command == "check":
        return check()
    tables()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
