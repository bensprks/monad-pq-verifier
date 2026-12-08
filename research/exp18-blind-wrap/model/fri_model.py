#!/usr/bin/env python3
"""FRI opening cost on Monad for hiding (HidingFriPcs) and plain (non-ZK) layouts, from the
per-component execution-gas model fitted on `HidingFriVerifier` after PR #24
(`data/anchors/verifier_gas_model.json`, branch `research/verifier-gas-data`: RMS 0.5-0.9%,
max 2% on held-out shapes; scope: arities 2/4/8, LDE height <= 24, 8-64 queries).

The plain layout removes what `HidingFriPcs` adds: the 5 random codewords per matrix, the
5-element (20-byte) salt per Merkle leaf, and the doubled committed domain. It reuses the same
per-unit costs (hash, row element, fold, DEEP point), so outside the hiding verifier it is a
PROJECTION. LDE heights above 24 are extrapolations of structural terms (Merkle depth).
"""

from __future__ import annotations

import json
import math
import os

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL = json.load(open(os.path.join(HERE, "..", "data", "anchors", "verifier_gas_model.json")))
RANDOM_CODEWORDS = 5
SALT_BYTES = 20


def expected_hashes(q, depth):
    total = 0.0
    for lvl in range(1, depth + 1):
        m = 2 ** (depth - lvl)
        total += m * (1 - (1 - 1 / m) ** q)
    return total


def expected_siblings(q, depth):
    total = 0.0
    for lvl in range(depth):
        m = 2 ** (depth - lvl)
        total += m * ((1 - 1 / m) ** q - (1 - 2 / m) ** q)
    return total


def fri_queries(lam: float, log_blowup: int, grind: int, m: int = 30) -> int:
    """Johnson-regime query count, p3-security's query term: alpha = (1 + 1/(2m)) sqrt(rho).
    Ignores the commit-phase/DEEP/ALI terms (they do not bind at |F| = 2^155 for these shapes,
    checked on chosen picks with p3-security itself)."""
    bpq = log_blowup / 2 - math.log2(1 + 0.5 / m)
    return math.ceil((lam - grind) / bpq)


def arities(log_h_trace: int, log_final: int, max_log_arity: int = 3):
    rem = log_h_trace - log_final
    out = []
    while rem > 0:
        a = min(max_log_arity, rem)
        out.append(a)
        rem -= a
    return out


def features(cfg, hiding: bool):
    nq = cfg["num_queries"]
    widths, pts, ar = cfg["public_widths"], cfg["num_points"], cfg["log_arities"]
    extra = RANDOM_CODEWORDS if hiding else 0
    salt = SALT_BYTES if hiding else 0
    h = cfg["log_trace_height"] + (1 if hiding else 0) + cfg["log_blowup"]
    groups = cfg.get("matrices_per_commitment", [1] * len(widths))
    ntrees = len(groups)
    full = [w + extra for w in widths]
    f = {"one": 1.0, "nq": nq, "points": sum(pts), "rounds": len(ar)}
    f["folds_a2"] = nq * sum(1 for k in ar if k == 1)
    f["folds_a4"] = nq * sum(1 for k in ar if k == 2)
    f["folds_a8"] = nq * sum(1 for k in ar if k == 3)
    f["fold_mats"] = sum(2 ** k - 1 for k in ar)
    hashes = ntrees * expected_hashes(nq, h)
    cur = h
    for k in ar:
        cur -= k
        hashes += expected_hashes(nq, cur)
    f["merkle_hashes"] = hashes
    f["tree_leaves"] = nq * (ntrees + len(ar))
    f["input_leaves"] = nq * ntrees
    f["fri_leaves"] = nq * len(ar)
    f["row_elems"] = nq * sum(full)
    f["row_bytes"] = nq * (sum(4 * w for w in full) + salt * len(widths))
    f["fri_entry_bytes"] = nq * sum((2 ** k - 1) * 20 + salt for k in ar)
    nb = len(widths)
    f["q_batches"] = nq * nb
    f["q_batches_rounds"] = nb + len(ar)
    f["q_points"] = nq * sum(pts)
    f["q_rounds"] = nq * len(ar)
    f["claims"] = sum(p * w for p, w in zip(pts, full))
    f["max_width"] = max(full)
    f["final_len"] = 2 ** cfg["log_final_poly_len"]
    f["final_terms"] = nq * f["final_len"]
    return f, h, ntrees


def proof_bytes(cfg, hiding: bool):
    nq = cfg["num_queries"]
    extra = RANDOM_CODEWORDS if hiding else 0
    salt = SALT_BYTES if hiding else 0
    f, h, ntrees = features(cfg, hiding)
    ar = cfg["log_arities"]
    pts, widths = cfg["num_points"], cfg["public_widths"]
    # OOD claims (public + random-codeword evaluations) are part of the calldata for an opening.
    claims = sum(p * 20 * (w + extra) for p, w in zip(pts, widths))
    n = claims + 4 + 36 * len(ar) + 20 * 2 ** cfg["log_final_poly_len"] + 4
    n += nq * (sum((w + extra) * 4 for w in widths) + salt * len(widths))
    n += ntrees * (2 + 32 * expected_siblings(nq, h))
    cur = h
    for k in ar:
        cur -= k
        n += nq * ((2 ** k - 1) * 20 + salt) + 2 + 32 * expected_siblings(nq, cur)
    return n


def predict(cfg, hiding: bool = False):
    f, _, _ = features(cfg, hiding)
    out = {}
    for name, comp in MODEL["components"].items():
        out[name] = sum(c * f[k] for k, c in zip(comp["features"], comp["coef"]))
    ex = sum(out.values())
    by = proof_bytes(cfg, hiding)
    tokens = MODEL["tokens_per_calldata_byte"] * by
    charged = max(21000 + 4 * tokens + ex, 21000 + 10 * tokens)
    return {"exec_gas": ex, "calldata_bytes": by, "charged_gas": charged, "components": out}


def stark_cfg(width, log_rows, quotient_chunks, log_blowup, queries, log_final=3, max_log_arity=3,
              extra_matrices=(), points_main=2):
    """A uni-STARK opening: main trace (2 points), quotient chunks (EF5 = 5 base columns, 1 point),
    plus optional extra matrices [(width, points)] in their own trees (aux, preprocessed)."""
    widths = [width] + [w for w, _ in extra_matrices] + [5 * quotient_chunks]
    points = [points_main] + [p for _, p in extra_matrices] + [1]
    return {"num_queries": queries, "public_widths": widths, "num_points": points,
            "log_arities": arities(log_rows, log_final, max_log_arity), "log_trace_height": log_rows,
            "log_blowup": log_blowup, "log_final_poly_len": log_final}


if __name__ == "__main__":
    # Sanity: the README 100-bit opening (hiding), measured 4.00M charged / 85,092 B calldata.
    cfg = {"num_queries": 26, "public_widths": [96, 20], "num_points": [2, 1], "log_arities": [3, 3, 3, 3],
           "log_trace_height": 13, "log_blowup": 6, "log_final_poly_len": 2}
    print("readme-100 hiding:", {k: round(v) for k, v in predict(cfg, True).items() if k != "components"})
    for lb in (3, 4, 6, 8, 10):
        q = fri_queries(101, lb, 30)
        c = stark_cfg(441, 21, 8, lb, q)
        p = predict(c, hiding=False)
        print(f"plain 441x2^21 b{lb} q{q}: {p['calldata_bytes']/1e3:.1f} KB, {p['charged_gas']/1e6:.2f}M")
