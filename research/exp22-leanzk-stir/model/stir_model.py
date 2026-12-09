#!/usr/bin/env python3
"""Cost model for experiment 22: a LeanZK uni-STARK over Plonky3's `TwoAdicStirPcs`, against the
same statement over `TwoAdicFriPcs` (experiment 20's model, `exp20/`).

Everything this script prints is an estimate unless a row says it is measured.

- STIR schedule: `stir_schedule.py`, a port of p3-stir's Johnson pricing (pinned rev 0d803737).
- Input-opening and DEEP-reduction gas: experiment 20's fitted `HidingFriVerifier` components
  (the STIR PCS verifier reuses that code path unchanged).
- STIR commit-phase gas: operation counts of the verifier's per-query work priced at measured
  KoalaBear5 op gas, times OVERHEAD for memory and control flow (calibrated against the
  measured verifier in `../measure`, see CALIBRATION below).
- Proof bytes: the calldata layout of `../verifier` (sibling counts are expectations).
- Prover time: experiment 20's Chromium 4-thread fit for the trace and quotient, plus STIR's
  per-round RS encodings at NS_PER_STIR_CELL.
"""

import json
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "exp20"))
import stir_schedule as S  # noqa: E402
import fit_model  # noqa: E402
import model as fri  # noqa: E402

PCS = json.load(open(os.path.join(HERE, "exp20", "model.json")))
C = {name: dict(zip(c["features"], c["coef"])) for name, c in PCS["components"].items()}
TOKENS_PER_BYTE = PCS["tokens_per_calldata_byte"]

# Measured KoalaBear5 execution gas per op (experiment 20, isolated loops, via-IR).
MUL, MULB, ADD, SUB, INV = 675.0, 190.0, 62.0, 53.0, 7363.0
# Kernel-count to measured-execution factor for the STIR-specific code (memory, loops, calls).
OVERHEAD = 1.5
CALIBRATION = "uncalibrated (bottom-up op counts x 1.5)"

# FRI fold gas per query-round, measured (HidingFriVerifier, experiment 20 fit). Arity 16
# extrapolated (x2.1 per doubling, as 2 -> 4 -> 8).
FOLD = {1: C["fri_fold"]["folds_a2"], 2: C["fri_fold"]["folds_a4"], 3: C["fri_fold"]["folds_a8"]}
FOLD[4] = FOLD[3] * 2.1
FOLD[5] = FOLD[4] * 2.1


def ln_unique(t, m):
    """Expected distinct positions among t uniform draws from m."""
    return m * (1.0 - (1.0 - 1.0 / m) ** t)


def stark_layout(s):
    """LeanZK committed layout (experiment 20): trace [(W, pts)], (aux), quotient [(5,1)] * (k+1)."""
    W, aux, pts = s["width"], s.get("aux", 0), 2 if s.get("next", True) else 1
    k = fri.quotient_chunks("lean", s["degree"])
    trees = [[(W, pts)]] + ([[(aux, pts)]] if aux else []) + [[(5, 1)] * (k + 1)]
    n_terms = sum(w * p for t in trees for (w, p) in t)
    return trees, n_terms


# ---------------------------------------------------------------- STIR verifier work

def virtual_fiber_gas(k_log, n_prev):
    """One query of a round >= 1: materialise the virtual oracle on a fiber of k points
    (Ans and vanishing reduced mod X^k - c, coset DFT, fused batch inverse, degree correction)."""
    k = 2 ** k_log
    reduce = 2 * max(n_prev + 1 - k, 0) * (MULB + ADD)
    dft = 2 * ((k // 2) * k_log * (MULB + ADD + SUB) + k * MULB)
    steps = k * MULB + k * (MUL + SUB)
    binv = INV + 3 * (k - 1) * MUL
    quot = k * (SUB + MUL)
    degcor = k * (MULB + SUB + MUL) + k * 30
    return OVERHEAD * (reduce + dft + steps + binv + quot + degcor)


def ans_check_gas(n_nodes, t_unique):
    """Ans evaluated at every query node (base field) and OOD node (extension), compared."""
    return OVERHEAD * (t_unique * n_nodes * (MULB + ADD) + (n_nodes - t_unique) * n_nodes * (MUL + ADD))


def round_fixed_gas(n_nodes):
    """Per-round transcript work, vanishing polynomial, r_comb^(gap+1), OOD rejection sampling."""
    return OVERHEAD * (n_nodes * n_nodes * 12 + n_nodes * (MUL + ADD) + 40 * MUL) + 15_000


def merkle_gas(t_unique, depth, leaf_bytes):
    return (C["merkle"]["merkle_hashes"] * fit_model.expected_hashes(t_unique, depth)
            + C["merkle"]["tree_leaves"] * t_unique
            + t_unique * (C["leaf_hash"]["fri_leaves"] + C["leaf_hash"]["row_bytes"] * leaf_bytes)
            + C["canonical"]["fri_entry_bytes"] * t_unique * leaf_bytes)


def stir_costs(s, sched):
    """Gas and bytes of the STIR commit phase (initial oracle B onwards), plus input openings."""
    trees, n_terms = stark_layout(s)
    log_lde = sched["log_degree"] + sched["log_blowup"]
    t0 = sched["first_round_draws"]
    stages = sched["rounds"] + [sched["final"]]
    gas = {"stir_merkle": 0.0, "stir_fold": 0.0, "stir_virtual": 0.0, "stir_ans": 0.0,
           "stir_round_fixed": 0.0, "final_poly": 0.0}
    byts = {"stir_values": 0.0, "stir_siblings": 0.0, "stir_misc": 0.0, "final_poly": 0.0}
    byts["stir_misc"] += 32 + 4  # initial commitment (B), batch PoW witness
    prev_nodes = None
    for i, st in enumerate(stages):
        k_log = st["log_arity"]
        k = 2 ** k_log
        depth = st["log_domain"] - k_log
        t = st["t"]
        tu = ln_unique(t, 2 ** depth)
        leaf = 20 * k
        gas["stir_merkle"] += merkle_gas(tu, depth, leaf)
        gas["stir_fold"] += t * FOLD.get(k_log, FOLD[3] * 2.1 ** (k_log - 3))
        if prev_nodes is not None:
            gas["stir_virtual"] += tu * virtual_fiber_gas(k_log, prev_nodes)
        byts["stir_values"] += tu * leaf
        byts["stir_siblings"] += 2 + 32 * fit_model.expected_siblings(tu, depth)
        is_final = i == len(stages) - 1
        if not is_final:
            n_nodes = st["s"] + tu
            byts["stir_misc"] += 32 + 4 + 20 * st["s"] + 4 + 20 * n_nodes
            gas["stir_ans"] += ans_check_gas(n_nodes, tu)
            gas["stir_round_fixed"] += round_fixed_gas(n_nodes)
            prev_nodes = n_nodes
        else:
            fl = 2 ** sched["log_final_degree"]
            byts["final_poly"] += 20 * fl + 4 + 4
            gas["final_poly"] += t * fl * (MULB + ADD) * OVERHEAD + 15_000
    # Input openings: t0 draws, one row per input tree at one lane each, salted leaves.
    tu0 = ln_unique(t0, 2 ** (log_lde - stages[0]["log_arity"]))
    mats = [(w, p) for tr in trees for (w, p) in tr]
    for tr in trees:
        byts.setdefault("input_rows", 0.0)
        byts.setdefault("input_siblings", 0.0)
        byts["input_rows"] += t0 * (sum(4 * w for w, _ in tr) + 20)
        byts["input_siblings"] += 2 + 32 * fit_model.expected_siblings(t0, log_lde)
    f = {
        "nq": t0, "merkle_hashes": len(trees) * fit_model.expected_hashes(t0, log_lde),
        "tree_leaves": t0 * len(trees), "input_leaves": t0 * len(trees),
        "row_elems": t0 * sum(w for w, _ in mats),
        "row_bytes": t0 * sum(sum(4 * w for w, _ in tr) + 20 for tr in trees),
        "q_batches": t0 * len(mats), "q_points": t0 * sum(p for _, p in mats),
        "q_batches_rounds": len(mats) + len(stages),
        "claims": n_terms, "points": 1 + (1 if any(p == 2 for _, p in mats) else 0),
        "max_width": max(w for w, _ in mats), "one": 1.0, "rounds": len(stages),
    }
    inp = {
        "input_merkle": C["merkle"]["merkle_hashes"] * f["merkle_hashes"] + C["merkle"]["tree_leaves"] * f["tree_leaves"],
        "input_leaf_hash": C["leaf_hash"]["row_bytes"] * f["row_bytes"] + C["leaf_hash"]["input_leaves"] * f["input_leaves"],
        "input_canonical": C["canonical"]["row_bytes"] * f["row_bytes"] + C["canonical"]["q_batches_rounds"] * f["q_batches_rounds"],
        "row_dot": C["row_dot"]["row_elems"] * f["row_elems"] + C["row_dot"]["q_batches"] * f["q_batches"],
        "deep": (C["deep_combine"]["q_points"] * f["q_points"] + C["deep_combine"]["q_batches"] * f["q_batches"]
                 + C["deep_claims"]["claims"] * f["claims"] + C["deep_claims"]["points"] * f["points"]
                 + C["deep_point_setup"]["points"] * f["points"]
                 + C["deep_denominators"]["nq"] * f["nq"] + C["deep_denominators"]["q_points"] * f["q_points"]
                 + C["alpha_powers"]["max_width"] * f["max_width"] + C["alpha_powers"]["one"]),
        "fixed": (C["fixed"]["one"] + C["fixed"]["nq"] * f["nq"] + C["fixed"]["claims"] * f["claims"]
                  + C["fixed"]["rounds"] * f["rounds"] + C["fixed"]["points"] * f["points"]),
    }
    gas.update(inp)
    return gas, byts, n_terms


# ---------------------------------------------------------------- STARK-level soundness

def stark_bits(s, sched, ood_pow, modulus_bits=154):
    """ALI and DEEP terms of the uni-STARK at the list size of STIR's initial radius
    (1 - sqrt(rho) - eta_0, list <= 1/(2 eta_0 sqrt(rho))), as p3-security's stark.rs prices them
    for FRI (LeanZK charges one extra trace degree for Z_S)."""
    from math import log2
    _, n_terms = stark_layout(s)
    lb = sched["log_blowup"]
    L_bits = S.list_size_bits(lb, log2(sched["eta0"]))
    n = 2 ** s["log_height"]
    D = s["degree"] + 1
    chunks = fri.quotient_chunks("lean", s["degree"])
    combo = 2 if s.get("next", True) else 1
    factor = max(D * (n + combo - 1) + (n - 1), (chunks + 1) * n + combo - 1)
    ali = modulus_bits - L_bits - log2(s["constraints"])
    deep = modulus_bits - L_bits - log2(factor) + ood_pow
    return {"ali": ali, "deep": deep, "list_bits": L_bits}


def pcs_bits(sched):
    """Per-term bits of the STIR schedule after PoW, as p3-stir credits them."""
    terms = {}
    terms["batch"] = sched["batch_bits"] + sched["batch_pow"]
    for i, r in enumerate(sched["rounds"]):
        terms[f"r{i}.fold"] = r["fold_bits"] + r["folding_pow_bits"]
        terms[f"r{i}.query"] = min(r["query_bits"], r["qcomb_bits"]) + r["pow_bits"]
        terms[f"r{i}.ood"] = r["ood_bits"]
        terms[f"r{i}.ans"] = r["ans_bits"]
        if "degcor_bits" in r:
            terms[f"r{i}.degcor"] = r["degcor_bits"] + r["pow_bits"]
    f = sched["final"]
    terms["final.fold"] = f["fold_bits"] + f["folding_pow_bits"]
    terms["final.query"] = f["query_bits"] + f["pow_bits"]
    return terms


def total_bits(terms):
    return -math.log2(sum(2.0 ** -b for b in terms.values()))


# ---------------------------------------------------------------- prover (estimate)

NS_PER_STIR_CELL = 26.0  # per extension element of each STIR round's RS encoding + hashing
GRIND_HPS = 18.0e6


def prover(s, sched, side_pow):
    log_lde = sched["log_degree"] + sched["log_blowup"]
    fri_cfg = {"log_blowup": sched["log_blowup"], "max_log_arity": 3, "log_final_poly_len": 3,
               "query_pow_bits": 0, "commit_pow_bits": 0, "side_pow_bits": 0}
    base = fri.prover(dict(s, layout="lean"), fri_cfg, {"log_arities": [3]}, 1)
    stir_t = 0.0
    for st in sched["rounds"]:
        stir_t += NS_PER_STIR_CELL * 1e-9 * 2 ** (st["log_domain"] - 1)
    pows = [sched["batch_pow"]] + [r["pow_bits"] for r in sched["rounds"]] + \
           [r["folding_pow_bits"] for r in sched["rounds"]] + \
           [sched["final"]["pow_bits"], sched["final"]["folding_pow_bits"], side_pow]
    grind = sum(2 ** b for b in pows if b > 0) / GRIND_HPS
    t = base["prove_s"] - base["grind_s"] + stir_t + grind
    return {"prove_s": t, "grind_s": grind, "stir_rounds_s": stir_t, "mem_mib": base["mem_mib"],
            "lde_log": log_lde}


# ---------------------------------------------------------------- evaluation

def evaluate(s, lam, max_pow, log_blowup, lk, lk0, final_cap=None, batch_pow=None, side_pow=None, ood=1):
    trees, n_terms = stark_layout(s)
    ld = s["log_height"]
    bp = max_pow if batch_pow is None else batch_pow
    sp = max_pow if side_pow is None else side_pow
    sched = S.schedule(ld, [(ld, n_terms)], lam, max_pow, log_blowup, lk, lk0, final_cap, bp, s=ood)
    gas, byts, _ = stir_costs(s, sched)
    pcs_exec = sum(gas.values())
    t0 = sched["first_round_draws"]
    stark_side = fri.STARK_FIXED + fri.STARK_PER_QUERY * t0 + fri.constraint_gas(dict(s, layout="lean"))
    proof = 100 + 20 * n_terms + sum(byts.values())
    pad = lambda x: 32 * math.ceil(x / 32)  # noqa: E731
    cd = 4 + 64 + 32 * s.get("public_words", 8) + 32 + pad(proof)
    tokens = TOKENS_PER_BYTE * cd
    exec_gas = pcs_exec + stark_side
    charged = fit_model.charged(exec_gas, tokens)
    sb = stark_bits(s, sched, sp)
    pt = pcs_bits(sched)
    pt["ali"], pt["deep"] = sb["ali"], sb["deep"]
    if total_bits(pt) < lam:
        raise ValueError(f"total {total_bits(pt):.2f} < {lam}")
    pv = prover(s, sched, sp)
    return {
        "pcs": "stir" if ood == 1 else f"stir-ood{ood}", "lam": lam, "max_pow": max_pow, "log_blowup": log_blowup, "lk": lk, "lk0": lk0,
        "final_cap": final_cap, "batch_pow": bp, "side_pow": sp,
        "t": [r["t"] for r in sched["rounds"]] + [sched["final"]["t"]],
        "pow": [r["pow_bits"] for r in sched["rounds"]] + [sched["final"]["pow_bits"]],
        "fpow": [r["folding_pow_bits"] for r in sched["rounds"]] + [sched["final"]["folding_pow_bits"]],
        "log_final_degree": sched["log_final_degree"],
        "proof_bytes": round(proof), "calldata_bytes": cd, "exec": round(exec_gas),
        "pcs_exec": round(pcs_exec), "charged": round(charged),
        "gas_parts": {k: round(v) for k, v in gas.items()},
        "byte_parts": {k: round(v) for k, v in byts.items()},
        "bits_total": total_bits(pt), "bits_min": min(pt.values()),
        "binding": min(pt, key=pt.get), "list_bits": sb["list_bits"],
        "ali_bits": sb["ali"], "deep_bits": sb["deep"],
        **{k: round(v, 3) for k, v in pv.items()},
    }


def stir_grid(s, lam, ood=1):
    for lb in range(1, 19):
        if s["log_height"] + lb > 24:
            break
        for lk0 in (2, 3, 4):
            for lk in (2, 3, 4):
                if lk0 > s["log_height"]:
                    continue
                for mp in (16, 20, 22, 24):
                    for cap in (None, 2, 4, 6):
                        yield dict(lam=lam, max_pow=mp, log_blowup=lb, lk=lk, lk0=lk0, final_cap=cap, ood=ood)


def sweep(s, lam, ood=1):
    out = []
    for g in stir_grid(s, lam, ood):
        try:
            out.append(evaluate(s, **g))
        except (ValueError, AssertionError):
            continue
    return out


if __name__ == "__main__":
    spec = json.load(open(sys.argv[1]))
    for s in spec:
        for lam in (100, 128):
            for ood in (1, 2):
                rows = sweep(s, lam, ood)
                for k, r in fri.picks(rows).items():
                    print(json.dumps({"name": s["name"], "target": lam, "pick": k, **r}))
