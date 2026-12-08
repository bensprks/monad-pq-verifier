#!/usr/bin/env python3
"""End-to-end blind-wrap cost model: Layer 1 (browser, ZK) -> relayer layers (non-ZK) -> Monad.

All figures here are ESTIMATES/PROJECTIONS assembled from measured anchors:
- WHIR opening gas/bytes: `whir_model` (fit to experiment 03's 96 measured configurations; outside
  lir <= 5, pow <= 28, k <= 22 it is a projection);
- FRI opening gas/bytes: `fri_model` (verifier-gas model, PR #24; plain layout and LDE > 2^24 are projections);
- constraint evaluation: op counts x measured KoalaBear5 op gas (exp13 `EF5OpGas`, exp14 kernels);
- sumcheck rounds: exp14 measured kernel 1,473 + 1,246 d gas per round (Keccak transcript, d coefficients);
- verifier work and circuit size: `v1_model`.

The on-chain verifier of the final layer costs:
  PCS opening + zerocheck sumcheck (WHIR) or nothing extra (FRI's DEEP-ALI is in the opening)
  + constraint evaluation at the out-of-domain/sumcheck point
  + calldata for the claimed column evaluations (2 points per column, 20 bytes each).
"""

from __future__ import annotations

import json
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fri_model  # noqa: E402
import whir_model  # noqa: E402
from v1_model import REGISTER_FILE, circuit_cells, layer1, verifier_work  # noqa: E402

# Measured KoalaBear5 kernel gas (exp14 kernels.json, src @ 00809fb, after the op-level optimizations of
# PR #24 these are the per-op costs a generated evaluator pays at best): EF5 mul 725, base-by-EF5 266, add 116.
# exp13's EF5OpGas bracket (operands in a memory array) is mul 776-1,018, const-mul 178-420, add 151-393.
OP_GAS = {"low": {"mul": 725, "mul_const": 266, "add": 116}, "high": {"mul": 1018, "mul_const": 420, "add": 393}}

AIRS = {
    # exp13 register-file Keccak-f AIR: measured op counts (results/onchain_estimate.json).
    "keccak-register-file": {"mul": 3544, "mul_const": 2139, "add": 7661, "width": 441, "degree": 4, "chunks": 8},
    # Plonky3 poseidon2-air, KoalaBear width 16, x^3 S-box, 8 full + 20 partial rounds: ESTIMATED op count
    # (see README: 148 S-boxes (2 mul each), 9 linear layers, 164 alpha-folds).
    "poseidon2-kb16": {"mul": 2 * 148 + 164, "mul_const": 20 * 16 + 8 * 16, "add": 8 * 16 * 6 + 20 * 34 + 164,
                       "width": 164, "degree": 3, "chunks": 2},
    # EF5 arithmetic chip with a LogUp bus: ESTIMATED (mul/add/base-mul selectors, 5 interactions).
    "ef5-chip": {"mul": 60, "mul_const": 30, "add": 110, "width": 24, "degree": 3, "chunks": 2},
}


def constraint_gas(airs, bound="low"):
    g = OP_GAS[bound]
    return sum(AIRS[a]["mul"] * g["mul"] + AIRS[a]["mul_const"] * g["mul_const"] + AIRS[a]["add"] * g["add"] for a in airs)


def sumcheck_gas(rounds, degree):
    return rounds * (1473 + 1246 * degree)


def calldata_charged(exec_gas, nbytes, tokens_per_byte=3.98):
    tokens = tokens_per_byte * nbytes
    return max(21000 + 4 * tokens + exec_gas, 21000 + 10 * tokens)


def final_layer_whir(cells, airs, profile, lir, pow_bits, bound="low"):
    """Final on-chain proof as a multilinear zerocheck over the trace + one batched WHIR opening."""
    k = math.ceil(math.log2(cells))
    w = whir_model.predict(k, lir, pow_bits, profile)
    width = sum(AIRS[a]["width"] for a in airs)
    deg = max(AIRS[a]["degree"] for a in airs)
    claims_bytes = 2 * width * 20
    sc = sumcheck_gas(k - math.ceil(math.log2(width)), deg + 1)
    cg = constraint_gas(airs, bound)
    exec_gas = w["exec_gas"] + sc + cg + 621.8 * 2 * width  # claim absorption, as the FRI model's deep_claims
    nbytes = w["calldata_bytes"] + claims_bytes + (k - math.ceil(math.log2(width))) * (deg + 1) * 20
    return {"pcs": "whir", "k": k, "lir": lir, "pow": pow_bits, "queries": w["queries"],
            "whir_charged": w["charged_gas"], "sumcheck_gas": sc, "constraint_gas": cg,
            "exec_gas": exec_gas, "calldata_bytes": nbytes, "charged_gas": calldata_charged(exec_gas, nbytes)}


def final_layer_fri(tables, profile, log_blowup, pow_bits, bound="low", copies=1):
    """Final on-chain proof as a plain (non-ZK) uni-/batch-STARK over FRI. tables: [(air, log_rows)].
    `copies` > 1 lays the AIR side by side (2-adicity: LDE height <= 2^24), multiplying columns and
    on-chain constraint evaluation."""
    q = fri_model.fri_queries(profile + LAYER_MARGIN, log_blowup, pow_bits)
    log_rows = max(lr for _, lr in tables)
    widths = [copies * AIRS[a]["width"] for a, _ in tables]
    chunks = copies * sum(AIRS[a]["chunks"] for a, _ in tables)
    cfg = fri_model.stark_cfg(sum(widths), log_rows, chunks, log_blowup, q)
    p = fri_model.predict(cfg, hiding=False)
    cg = copies * constraint_gas([a for a, _ in tables], bound)
    exec_gas = p["exec_gas"] + cg
    return {"pcs": "fri", "log_rows": log_rows, "log_blowup": log_blowup, "queries": q, "pow": pow_bits,
            "copies": copies, "pcs_charged": p["charged_gas"], "constraint_gas": cg, "exec_gas": exec_gas,
            "calldata_bytes": p["calldata_bytes"], "charged_gas": calldata_charged(exec_gas, p["calldata_bytes"])}


def relayer_layer_work(cells_child, hash_name, profile, log_blowup, pow_bits, airs_child):
    """Verifier work of a relayer-made non-ZK FRI proof of a `cells_child`-cell circuit. KoalaBear's
    2-adicity caps the LDE height at 2^24, so a tall circuit is folded into more columns (the AIR
    repeated side by side) until rows x blowup fits."""
    width = sum(AIRS[a]["width"] for a in airs_child)
    log_rows = math.ceil(math.log2(cells_child / width))
    copies = 1
    while log_rows + log_blowup > whir_model.TWO_ADICITY:
        width *= 2
        log_rows -= 1
        copies *= 2
    q = fri_model.fri_queries(profile + LAYER_MARGIN, log_blowup, pow_bits)
    ops = copies * sum(AIRS[a]["mul"] + AIRS[a]["mul_const"] + AIRS[a]["add"] for a in airs_child)
    s = {"width": width, "log_rows": log_rows, "quotient_chunks": sum(AIRS[a]["chunks"] for a in airs_child),
         "constraint_ops": ops, "log_blowup": log_blowup, "queries": q, "hiding": False, "hash": hash_name,
         "log_final": 3, "max_log_arity": 3, "grinding_sites": 3}
    return verifier_work(s), log_rows


# Union bound over at most four layers (L1, L2, compression, final): each layer at profile + 2 bits.
LAYER_MARGIN = 2
MAX_LDE_LOG2_ELEMS = 35  # relayer memory/time cap for one committed codeword (2^35 base elements = 128 GiB), streaming
# PROJECTION: a GPU relayer with a streaming (recompute-on-open) prover; 2^40 elements = 4 TiB never resident.
MAX_LDE_LOG2_ELEMS_GPU = 40


def best_final(cells, airs, profile, bound="low", max_lde=MAX_LDE_LOG2_ELEMS, max_lir=10):
    """Cheapest final layer within the relayer's codeword cap, over WHIR (lir 3-max_lir, pow 20-30)
    and plain FRI (blowup 2-10, pow 20-30)."""
    best = None
    k = math.ceil(math.log2(cells))
    for lir in range(2, max_lir + 1):
        if k + lir > max_lde:
            continue
        for pw in (20, 24, 28, 30):
            if not whir_model.feasible(k, lir, pw, profile):
                continue
            r = final_layer_whir(cells, airs, profile, lir, pw, bound)
            if best is None or r["charged_gas"] < best["charged_gas"]:
                best = r
    width = sum(AIRS[a]["width"] for a in airs)
    log_rows = math.ceil(math.log2(cells / width))
    for lb in range(1, 11):
        if math.log2(cells) + lb > max_lde:
            continue
        rows, copies = log_rows, 1
        while rows + lb > whir_model.TWO_ADICITY:
            rows, copies = rows - 1, copies * 2
        for pw in (20, 24, 28, 30):
            r = final_layer_fri([(a, rows) for a in airs], profile, lb, pw, bound, copies=copies)
            if best is None or r["charged_gas"] < best["charged_gas"]:
                best = r
    return best


def design_keccak_only(l1_blowup, l1_grind, profile, bound="low", child_blowup=4, child_pow=30):
    """L1 (browser, Keccak, HidingFriPcs) -> leaf L2 (Keccak AIR, Keccak trees, non-ZK) -> [nodes] -> Monad.
    The on-chain proof is the root: for B = 1 the leaf itself or a node over one child, for B >= 2 a node
    over two children. Each node re-proves its children's verifiers (Keccak Merkle paths + EF5)."""
    lam = profile + LAYER_MARGIN
    w1 = verifier_work(layer1(l1_blowup, l1_grind, lam))
    leaf_cells = circuit_cells(w1)["total"]
    airs = ["keccak-register-file", "ef5-chip"]
    leaf_final = best_final(leaf_cells, airs, profile, bound)
    # A node verifying two children, each a non-ZK FRI proof of the leaf circuit at the child parameters.
    best = None
    for cb in range(1, 7):
        wc_, _ = relayer_layer_work(leaf_cells, "keccak", profile, cb, child_pow, airs)
        nc = 2 * circuit_cells(wc_)["total"]
        f = best_final(nc, airs, profile, bound)
        if f and (best is None or f["charged_gas"] < best[0]["charged_gas"]):
            best = (f, wc_, nc, cb)
    node_final, wc, node_cells, child_blowup = best
    return {"design": "keccak-only", "profile": profile, "l1": {"blowup": l1_blowup, "grind": l1_grind,
            "queries": w1["queries"], "keccak_f": w1["perms_total"], "ef5_ops": w1["ef5_ops_total"],
            "log2_cells": math.log2(leaf_cells)},
            "child": {"blowup": child_blowup, "pow": child_pow, "keccak_f": wc["perms_total"], "queries": wc["queries"]},
            "leaf_final": leaf_final, "node_log2_cells": math.log2(node_cells), "node_final": node_final}


def design_poseidon2_penultimate(l1_blowup, l1_grind, profile, bound="low", l2_blowup=4, l2_pow=30):
    """L1 (browser, Keccak) -> L2 (Keccak AIR; Poseidon2 trees and transcript; non-ZK)
    -> L3 (Poseidon2 + EF5 AIR; Keccak trees and transcript) -> Monad.
    B >= 2: L2 proofs aggregate in a Poseidon2 tree; the on-chain L3 wraps the root (two children)."""
    lam = profile + LAYER_MARGIN
    w1 = verifier_work(layer1(l1_blowup, l1_grind, lam))
    l2_cells = circuit_cells(w1)["total"]
    airs = ["poseidon2-kb16", "ef5-chip"]
    best1 = None
    for lb2 in range(1, 9):
        w2, _ = relayer_layer_work(l2_cells, "poseidon2", profile, lb2, l2_pow, ["keccak-register-file", "ef5-chip"])
        c1 = circuit_cells(w2)["total"]
        f = best_final(c1, airs, profile, bound)
        if f and (best1 is None or f["charged_gas"] < best1[0]["charged_gas"]):
            best1 = (f, w2, c1, lb2)
    f1, w2, l3_cells_1, l2_blowup = best1
    # Root over two children: each child a Poseidon2-tree proof of a node circuit (2 x small verifier).
    best2 = None
    for lbn in range(2, 11):
        wn, _ = relayer_layer_work(2 * l3_cells_1, "poseidon2", profile, lbn, l2_pow, airs)
        rc = 2 * circuit_cells(wn)["total"]
        f = best_final(rc, airs, profile, bound)
        if f and (best2 is None or f["charged_gas"] < best2[0]["charged_gas"]):
            best2 = (f, rc, lbn)
    f2, root_cells, node_blowup = best2
    # B = 1 with one compression layer: re-prove the L3 circuit (one L2 verifier) at a high rate with
    # Poseidon2 trees, so the on-chain layer verifies a small proof instead of the L2 proof.
    best3 = None
    for lbc in range(2, 11):
        wc, _ = relayer_layer_work(l3_cells_1, "poseidon2", profile, lbc, l2_pow, airs)
        cc = circuit_cells(wc)["total"]
        f = best_final(cc, airs, profile, bound)
        if f and (best3 is None or f["charged_gas"] < best3[0]["charged_gas"]):
            best3 = (f, cc, lbc)
    f3, comp_cells, comp_blowup = best3
    return {"design": "poseidon2-penultimate", "profile": profile,
            "l1": {"blowup": l1_blowup, "grind": l1_grind, "queries": w1["queries"], "keccak_f": w1["perms_total"]},
            "node_blowup": node_blowup,
            "l2": {"log2_cells": math.log2(l2_cells), "blowup": l2_blowup, "pow": l2_pow, "queries": w2["queries"],
                   "poseidon2_perms": w2["perms_total"], "ef5_ops": w2["ef5_ops_total"]},
            "final_b1": f1, "log2_cells_b1": math.log2(l3_cells_1), "final_root": f2, "log2_cells_root": math.log2(root_cells),
            "final_b1_compressed": f3, "log2_cells_b1_compressed": math.log2(comp_cells), "compress_blowup": comp_blowup}


def design_keccak_compress(l1_blowup, l1_grind, profile, bound="low", max_lde=MAX_LDE_LOG2_ELEMS, layers=4,
                           free_constraints=False):
    """Keccak-only with compression layers: each relayer layer re-proves the previous layer's verifier at the
    highest rate the codeword cap allows (pow 30), until the circuit stops shrinking; then the cheapest final
    layer. `free_constraints` drops on-chain constraint evaluation (a lower bound for any Keccak AIR)."""
    lam = profile + LAYER_MARGIN
    airs = ["keccak-register-file", "ef5-chip"]
    cells = circuit_cells(verifier_work(layer1(l1_blowup, l1_grind, lam)))["total"]
    trail = [math.log2(cells)]
    for _ in range(layers):
        lb = max(1, min(10, int(max_lde - math.ceil(math.log2(cells)))))
        w, _ = relayer_layer_work(cells, "keccak", profile, lb, 30, airs)
        nxt = circuit_cells(w)["total"]
        trail.append(math.log2(nxt))
        if nxt >= cells:
            break
        cells = nxt
    f = best_final(cells, airs, profile, bound, max_lde=max_lde, max_lir=12)
    if free_constraints:
        exec_gas = f["exec_gas"] - f["constraint_gas"]
        f = dict(f, constraint_gas=0.0, exec_gas=exec_gas, charged_gas=calldata_charged(exec_gas, f["calldata_bytes"]))
    return {"design": "keccak-compress", "max_lde": max_lde, "log2_cells_trail": trail, "final": f}


def direct_today(profile, bound="low"):
    """Reference: the direct ZK path, exp13 register-file picks (PCS measured before PR #24, scaled by
    #24's measured -50% execution; constraints projected)."""
    return None


def per_user(total, b):
    return total / b


def table():
    rows = []
    for profile in (100, 128):
        for b1, g1 in ((1, 20), (2, 20), (3, 20), (4, 20), (3, 30)):
            for bound in ("low", "high"):
                k = design_keccak_only(b1, g1, profile, bound)
                p = design_poseidon2_penultimate(b1, g1, profile, bound)
                rows.append({"profile": profile, "l1_blowup": b1, "l1_grind": g1, "bound": bound, "keccak_only": k,
                             "poseidon2": p})
    return rows


def fmt(r):
    return f"{r['pcs']} {r['charged_gas']/1e6:.2f}M {r['calldata_bytes']/1e3:.1f}KB (constraints {r['constraint_gas']/1e6:.2f}M)"


if __name__ == "__main__":
    rows = table()
    for r in rows:
        k, p = r["keccak_only"], r["poseidon2"]
        print(f"p{r['profile']} L1 b{r['l1_blowup']} g{r['l1_grind']} [{r['bound']}] "
              f"L1 Q={k['l1']['queries']} keccak-f={k['l1']['keccak_f']:.0f} leaf 2^{k['l1']['log2_cells']:.1f}")
        print(f"   keccak-only  leaf: {fmt(k['leaf_final'])} | node 2^{k['node_log2_cells']:.1f}: {fmt(k['node_final'])}")
        print(f"   poseidon2    B=1 2^{p['log2_cells_b1']:.1f}: {fmt(p['final_b1'])} | root 2^{p['log2_cells_root']:.1f}: {fmt(p['final_root'])}"
              f"  (L2 P2 perms {p['l2']['poseidon2_perms']:.0f})")
        print(f"   poseidon2    B=1 compressed 2^{p['log2_cells_b1_compressed']:.1f} (b{p['compress_blowup']}): {fmt(p['final_b1_compressed'])}")
    comp = []
    for profile in (100, 128):
        for max_lde in (MAX_LDE_LOG2_ELEMS, MAX_LDE_LOG2_ELEMS_GPU):
            for free in (False, True):
                for bound in (("low", "high") if not free else ("low",)):
                    c = design_keccak_compress(3, 20, profile, bound, max_lde=max_lde, free_constraints=free)
                    comp.append(dict(c, profile=profile, bound=bound, free_constraints=free))
                    print(f"compress p{profile} lde<=2^{max_lde} {'free-constraints' if free else bound}: "
                          f"cells {' -> '.join(f'2^{x:.1f}' for x in c['log2_cells_trail'])}; final {fmt(c['final'])}")
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results", "model_designs.json")
    json.dump({"designs": rows, "keccak_compress": comp}, open(out, "w"), indent=1, default=float)
