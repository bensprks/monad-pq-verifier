#!/usr/bin/env python3
"""Cost model for experiment 20: proof size, Monad gas and browser prover time of a uni-STARK.

Pieces and their provenance:

- query counts: `qsolve` (p3-security at the pinned Plonky3 rev, Johnson regime; exact, it
  reproduces all 540 experiment-13 records);
- PCS execution gas and proof bytes: `fit_model.py` (verifier-gas branch; fitted on profiled
  `HidingFriVerifier` openings, held-out RMS 0.9%), applied to the STARK's committed layout;
- STARK-side execution gas: fixed part fitted on the measured `UniStarkVerifier` rows
  (stark_gas.csv), constraint evaluation from operation counts priced at measured KoalaBear5
  op gas (main eeb1ef5, isolated loops);
- browser prover time: per-cell and per-row coefficients fitted on experiment 15's Chromium
  4-thread streaming phase timings, constraint evaluation from experiment 13's wasm32 timings,
  grinding at 18.0 MH/s (experiment 15, Chromium 4 threads).

Everything this script prints is an estimate unless a row says it is measured.
"""

import json
import math
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fit_model  # noqa: E402

QSOLVE = os.environ.get("QSOLVE") or os.path.join(HERE, "..", "qsolve", "target", "release", "exp20-qsolve")
PCS_MODEL = json.load(open(os.path.join(HERE, "model.json")))

# Measured KoalaBear5 execution gas per operation (isolated loops, via_ir, main eeb1ef5).
OP_GAS = {"mul": 675.0, "mul_const": 190.0, "add": 62.0}
# Fold `acc = acc * alpha + c` per constraint, plus quotient recomposition and Z_H(zeta) checks.
FOLD_GAS = OP_GAS["mul"] + OP_GAS["add"]
# STARK-side fixed execution gas, fitted on stark_gas.csv (fib/mix at 8 and 26 queries):
# 50k + 2.6k per query, plus the constraint evaluation below.
STARK_FIXED = 50_000.0
STARK_PER_QUERY = 2_600.0
# Periodic column evaluated by Horner over its monomial coefficients: one ext mul + add each.
PERIODIC_GAS_PER_COEFF = OP_GAS["mul"] + OP_GAS["add"]
LEAN_ZS_GAS = 50_000.0  # LeanZK's Z_S(zeta) check (experiment 12 estimate)

# Browser prover (Chromium, 4 threads, streaming), fitted on experiment 15.
NS_PER_LDE_CELL = 13.0  # quotient commit (and narrow traces), per base-field cell of the LDE


def ns_per_trace_cell(width):
    """Trace commit cost per LDE cell falls with width (per-row hashing and DFT overheads amortise):
    13 ns at <= 50 columns (experiment 15, Chromium 4 threads), ~7 ns at 450 (experiment 13's
    measured wasm32 time of the 441-column AIR scaled by experiment 15's stock-to-streaming,
    1-to-4-thread ratio). Log-linear in between; an estimate, +-30%."""
    if width <= 50:
        return 13.0
    return max(7.0, 13.0 - 6.0 * math.log2(width / 50) / math.log2(9))
NS_PER_LDE_ROW_OPEN = 270.0  # FRI commit phase + openings with 1-bit grinding, per LDE row
NS_PER_OP_POINT = 0.80  # constraint evaluation (exp13 wasm32 1 thread 2.9 ns, / 3.6 for 4 threads)
GRIND_HPS = 18.0e6
PROVER_FIXED_S = 0.2
BYTES_PER_LDE_ROW = 64.0  # streaming prover peak: two digest layers per LDE row, plus trace


def next_pow2(x):
    return 1 << max(0, math.ceil(math.log2(x))) if x > 1 else 1


def quotient_chunks(layout, degree):
    """Hiding (Plonky3 uni-stark with ZK): 2^(log2_ceil(d) + 1). LeanZK: next_pow2(d) masked chunks
    (experiment 13's layout; the security report charges degree d + 1 for Z_S)."""
    if layout == "hiding":
        return 2 * next_pow2(degree)
    return next_pow2(degree)


def log_arities(logN, layout, log_blowup, max_log_arity, log_final_poly_len):
    log_deg = logN + (1 if layout == "hiding" else 0)
    bits = log_deg - log_final_poly_len
    out = []
    while bits > 0:
        k = min(max_log_arity, bits)
        out.append(k)
        bits -= k
    return out


def pcs_cfg(s, fri, nq):
    """Committed layout of the STARK: trees of matrices [(width, points)]. Hiding: random tree
    [(5,1)], trace tree [(W,pts)], (aux tree), quotient tree of k matrices [(5,1)] * k, each
    matrix with +5 random codewords and one salt per leaf. LeanZK: no random tree or codewords,
    quotient tree [(5,1)] * (k + 1) (masked chunks and R), trace height not doubled."""
    layout = s["layout"]
    W, aux, pts = s["width"], s.get("aux", 0), 2 if s.get("next", True) else 1
    k = quotient_chunks(layout, s["degree"])
    if layout == "hiding":
        trees = [[(5, 1)], [(W, pts)]] + ([[(aux, pts)]] if aux else []) + [[(5, 1)] * k]
    else:
        trees = [[(W, pts)]] + ([[(aux, pts)]] if aux else []) + [[(5, 1)] * (k + 1)]
    return {
        "layout": layout,
        "num_queries": nq,
        "trees": trees,
        "log_arities": log_arities(s["log_height"], layout, fri["log_blowup"], fri["max_log_arity"],
                                   fri["log_final_poly_len"]),
        "log_trace_height": s["log_height"],
        "log_blowup": fri["log_blowup"],
        "log_final_poly_len": fri["log_final_poly_len"],
    }


def rc(cfg):
    return 5 if cfg["layout"] == "hiding" else 0


def lde_log(cfg):
    return cfg["log_trace_height"] + (1 if cfg["layout"] == "hiding" else 0) + cfg["log_blowup"]


def features(cfg):
    """fit_model.features generalised to several matrices per tree (one leaf and salt per tree)."""
    nq = cfg["num_queries"]
    trees = cfg["trees"]
    arities = cfg["log_arities"]
    h = lde_log(cfg)
    r = rc(cfg)
    mats = [(w + r, p) for t in trees for (w, p) in t]
    leaf_bytes = [sum(4 * (w + r) for w, _ in t) + 20 for t in trees]
    f = {"one": 1.0, "nq": nq, "rounds": len(arities)}
    # distinct opening points: zeta for all, g*zeta for matrices opened at two points
    f["points"] = 1 + (1 if any(p == 2 for _, p in mats) else 0)
    f["folds_a2"] = nq * sum(1 for k in arities if k == 1)
    f["folds_a4"] = nq * sum(1 for k in arities if k == 2)
    f["folds_a8"] = nq * sum(1 for k in arities if k == 3)
    f["fold_mats"] = sum(2 ** k - 1 for k in arities)
    hashes = len(trees) * fit_model.expected_hashes(nq, h)
    cur = h
    for k in arities:
        cur -= k
        hashes += fit_model.expected_hashes(nq, cur)
    f["merkle_hashes"] = hashes
    f["tree_leaves"] = nq * (len(trees) + len(arities))
    f["input_leaves"] = nq * len(trees)
    f["fri_leaves"] = nq * len(arities)
    f["row_elems"] = nq * sum(w for w, _ in mats)
    f["row_bytes"] = nq * sum(leaf_bytes)
    f["fri_entry_bytes"] = nq * sum((2 ** k - 1) * 20 + 20 for k in arities)
    f["q_batches"] = nq * len(mats)
    f["q_batches_rounds"] = len(mats) + len(arities)
    f["q_points"] = nq * sum(p for _, p in mats)
    f["q_rounds"] = nq * len(arities)
    f["claims"] = sum(p * w for w, p in mats)
    f["max_width"] = max(w for w, _ in mats)
    f["final_len"] = 2 ** cfg["log_final_poly_len"]
    f["final_terms"] = nq * f["final_len"]
    return f


def pcs_exec(cfg):
    f = features(cfg)
    return sum(sum(c * f[k] for k, c in zip(comp["features"], comp["coef"]))
               for comp in PCS_MODEL["components"].values())


def pcs_proof_bytes(cfg):
    """PCS proof bytes in the HidingFriVerifier layout (sibling counts are expectations)."""
    nq = cfg["num_queries"]
    h = lde_log(cfg)
    r = rc(cfg)
    n = 4 + 36 * len(cfg["log_arities"]) + 20 * 2 ** cfg["log_final_poly_len"] + 4
    for t in cfg["trees"]:
        n += nq * (sum(4 * (w + r) for w, _ in t) + 20) + 2 + 32 * fit_model.expected_siblings(nq, h)
    cur = h
    for k in cfg["log_arities"]:
        cur -= k
        n += nq * ((2 ** k - 1) * 20 + 20) + 2 + 32 * fit_model.expected_siblings(nq, cur)
    return n


def constraint_gas(s):
    ops = s["ops"]
    g = sum(OP_GAS[k] * ops.get(k, 0) for k in OP_GAS)
    g += FOLD_GAS * s["constraints"]
    g += PERIODIC_GAS_PER_COEFF * sum(s.get("periodic", []))
    if s["layout"] == "lean":
        g += LEAN_ZS_GAS
    return g


def stark_bytes(s, cfg):
    """STARK proof bytes: 100-byte header (3 roots + OOD PoW witness), opened values, PCS proof."""
    claims = features(cfg)["claims"]
    return 100 + 20 * claims + pcs_proof_bytes(cfg)


def calldata(s, cfg):
    pad = lambda x: 32 * math.ceil(x / 32)  # noqa: E731
    pub = 32 * s.get("public_words", 8)
    return 4 + 64 + pub + 32 + pad(stark_bytes(s, cfg))


def prover(s, fri, cfg, nq):
    layout = s["layout"]
    N = 2 ** s["log_height"]
    lde = 2 ** (s["log_height"] + (1 if layout == "hiding" else 0) + fri["log_blowup"])
    k = quotient_chunks(layout, s["degree"])
    W = s["width"] + s.get("aux", 0)
    qcols = 10 * k if layout == "hiding" else 5 * (k + 1)
    if layout == "hiding":
        W_commit = W + 5 + 5  # random codewords + the 5-wide random matrix
        qdomain = 2 * N * next_pow2(s["degree"])
    else:
        W_commit = W
        qdomain = N * next_pow2(s["degree"])
    t_commit = 1e-9 * lde * (ns_per_trace_cell(W_commit) * W_commit + NS_PER_LDE_CELL * qcols)
    t_quot = NS_PER_OP_POINT * 1e-9 * qdomain * s["ops_total"]
    t_open = NS_PER_LDE_ROW_OPEN * 1e-9 * lde
    rounds = len(cfg["log_arities"])
    hashes = 2 ** fri["query_pow_bits"] + rounds * 2 ** fri["commit_pow_bits"]
    sites = 2 + (1 if s.get("aux") else 0)  # OOD, batch, (lookup)
    hashes += sites * 2 ** fri["side_pow_bits"]
    t_grind = hashes / GRIND_HPS
    mem = BYTES_PER_LDE_ROW * lde + 3 * 4 * N * W
    return {
        "prove_s": PROVER_FIXED_S + t_commit + t_quot + t_open + t_grind,
        "grind_s": t_grind,
        "commit_s": t_commit,
        "quotient_s": t_quot,
        "open_s": t_open,
        "mem_mib": mem / 2**20,
        "lde_log": int(math.log2(lde)),
    }


def solve_queries(jobs):
    """Batch query solve: jobs are qsolve input dicts; returns {id: result}."""
    if not jobs:
        return {}
    inp = "\n".join(json.dumps(j) for j in jobs) + "\n"
    out = subprocess.run([QSOLVE], input=inp, capture_output=True, text=True, check=True).stdout
    res = {}
    for line in out.splitlines():
        if line.strip():
            r = json.loads(line)
            res[r["id"]] = r
    return res


def qsolve_job(jid, s, fri, target):
    return {
        "id": jid,
        "layout": s["layout"],
        "log_height": s["log_height"],
        "main_width": s["width"],
        "main_next": s.get("next", True),
        "constraints": s["constraints"],
        "degree": s["degree"],
        "quotient_chunks": quotient_chunks(s["layout"], s["degree"]),
        "lookup_columns": max(0, s.get("aux", 0) // 5 - 1),
        "interactions": s.get("interactions", 0),
        "message_width": s.get("message_width", 0),
        "log_blowup": fri["log_blowup"],
        "max_log_arity": fri["max_log_arity"],
        "log_final_poly_len": fri["log_final_poly_len"],
        "query_pow_bits": fri["query_pow_bits"],
        "commit_pow_bits": fri["commit_pow_bits"],
        "side_pow_bits": fri["side_pow_bits"],
        "target": target,
    }


def evaluate(s, fri, nq, extra=None):
    cfg = pcs_cfg(s, fri, nq)
    pcs = pcs_exec(cfg)
    stark_side = STARK_FIXED + STARK_PER_QUERY * nq + constraint_gas(s)
    exec_gas = pcs + stark_side
    cd = calldata(s, cfg)
    tokens = PCS_MODEL["tokens_per_calldata_byte"] * cd
    charged = fit_model.charged(exec_gas, tokens)
    p = prover(s, fri, cfg, nq)
    r = {
        "proof_bytes": round(stark_bytes(s, cfg)),
        "calldata_bytes": round(cd),
        "pcs_exec": round(pcs),
        "constraint_exec": round(constraint_gas(s)),
        "exec": round(exec_gas),
        "charged": round(charged),
        "floor_binds": 21000 + 10 * tokens > 21000 + 4 * tokens + exec_gas,
        "num_queries": nq,
        "fri": fri,
        "log_arities": cfg["log_arities"],
    }
    r.update({k: (round(v, 3) if isinstance(v, float) else v) for k, v in p.items()})
    if extra:
        r.update(extra)
    return r


GRIND_PRESETS = {
    "g16": (16, 16, 0),
    "g20": (20, 20, 16),
    "g24": (24, 24, 20),
    "g26": (26, 24, 20),
}


def fri_grid(s):
    hid = 1 if s["layout"] == "hiding" else 0
    for b in range(1, 19):
        if s["log_height"] + hid + b > 24:
            break
        for a in (2, 3):
            for f in range(2, 7):
                if s["log_height"] + hid <= f:
                    continue  # Plonky3 needs at least one FRI fold (LDE height > blowup x final length)
                for g, (qp, sp, cp) in GRIND_PRESETS.items():
                    yield g, {"log_blowup": b, "max_log_arity": a, "log_final_poly_len": f,
                              "query_pow_bits": qp, "side_pow_bits": sp, "commit_pow_bits": cp}


def sweep(s, target):
    jobs, fris = [], {}
    for i, (g, fri) in enumerate(fri_grid(s)):
        jid = f"{s['name']}/{target}/{i}"
        fris[jid] = (g, fri)
        jobs.append(qsolve_job(jid, s, fri, target))
    res = solve_queries(jobs)
    out = []
    for jid, (g, fri) in fris.items():
        q = res[jid]
        if q["num_queries"] is None or q["num_queries"] >= 1000:
            continue
        pts = 2 if s.get("next", True) else 1
        if s["layout"] == "hiding" and 2 ** s["log_height"] < 2 * (5 * pts + q["num_queries"]):
            continue  # HidingFriPcs hiding budget: N >= 2 (5 points + queries)
        r = evaluate(s, fri, q["num_queries"],
                     {"grind": g, "proven_bits": q["proven_bits"], "binding": q["binding"]})
        out.append(r)
    return out


def picks(rows, time_cap=10.0, mem_cap=500.0):
    ok = [r for r in rows if r["mem_mib"] <= mem_cap]
    fit = [r for r in ok if r["prove_s"] <= time_cap]
    best = {}
    if fit:
        best["cheapest_gas"] = min(fit, key=lambda r: (r["charged"], r["proof_bytes"]))
        best["smallest_proof"] = min(fit, key=lambda r: (r["proof_bytes"], r["charged"]))
    if ok:
        best["cheapest_gas_any_time"] = min(ok, key=lambda r: (r["charged"], r["proof_bytes"]))
    return best


if __name__ == "__main__":
    spec = json.load(open(sys.argv[1]))
    for s in spec:
        for target in (100, 128):
            rows = sweep(s, target)
            for k, r in picks(rows).items():
                print(json.dumps({"name": s["name"], "target": target, "pick": k, **r}))
