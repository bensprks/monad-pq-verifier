#!/usr/bin/env python3
"""Fit a per-component execution-gas model of HidingFriVerifier from profiled openings.

    python3 -I fit_model.py --profile profile_grid.jsonl [--profile ...] --measured grid/results.jsonl
                            [--measured ...] [--validate profile_final.jsonl] --out model.json

Inputs are the outputs of `profile.py` (per-section gas from a checkpointed build, one record per
opening) and `gasbench.py` (uninstrumented execution and charged gas). Each component (a group of
profile sections) is fitted by least squares on its own features of the verifier configuration;
configurations marked `holdout` in `grid.json` (records whose name contains `rand`) are excluded
from fitting and used to report the model error on unseen shapes; `--validate` profiles (for example
the README and experiment-12 openings) are reported the same way. `predict(config)` below is the
model of execution gas; `proof_bytes(config)` and `calldata_bytes(config)` give the expected proof and
calldata size, and `predict_charged(model, config)` the charged gas under Monad's billing (EIP-7623
floor). Charged gas for a single proof also varies with its query set (about 1-2.5% across proofs).
"""

import argparse
import json
import math

COMPONENTS = {
    # name: (profile sections, features)
    "fri_fold": (["fri_fold_arith"], ["folds_a2", "folds_a4", "folds_a8"]),
    "merkle": (["input_merkle_walk", "fri_merkle_walk", "input_merkle_merge", "fri_merkle_merge"],
               ["merkle_hashes", "tree_leaves"]),
    "row_dot": (["deep_row_dot"], ["row_elems", "q_batches"]),
    "canonical": (["input_canonical", "fri_canonical"], ["row_bytes", "fri_entry_bytes", "q_batches_rounds"]),
    "leaf_hash": (["input_leaf_hash", "fri_leaf_hash"], ["row_bytes", "input_leaves", "fri_leaves"]),
    "deep_combine": (["deep_combine"], ["q_points", "q_batches"]),
    "deep_claims": (["deep_claims_horner"], ["claims", "points"]),
    "deep_point_setup": (["deep_point_coeffs"], ["points"]),
    "deep_denominators": (["deep_xq_dvals", "deep_batch_inv"], ["nq", "q_points"]),
    "alpha_powers": (["deep_alpha_powers"], ["max_width", "one"]),
    "fri_misc": (["fri_next_factor", "fri_setup", "fri_fold_mats"], ["q_rounds", "nq", "fold_mats"]),
    "final_poly": (["final_horner", "final_setup", "final_x", "final_poly_check"], ["final_terms", "final_len", "nq"]),
    "fixed": (["setup", "absorb_claims_random", "batch_pow_alpha", "commit_phase", "query_pow_indices",
               "sort_queries", "misc"], ["one", "nq", "claims", "rounds", "points"]),
}


def expected_hashes(q, depth):
    """Expected Merkle multiproof hashes for `q` uniform leaves of a 2^depth tree (= distinct inner nodes)."""
    total = 0.0
    for lvl in range(1, depth + 1):
        m = 2 ** (depth - lvl)
        total += m * (1 - (1 - 1 / m) ** q)
    return total


def expected_siblings(q, depth):
    """Expected pruned-multiproof sibling digests for `q` uniform leaves of a 2^depth tree: at a level
    with m nodes, E[distinct] - 2 E[complete pairs] = m((1 - 1/m)^q - (1 - 2/m)^q)."""
    total = 0.0
    for lvl in range(depth):
        m = 2 ** (depth - lvl)
        total += m * ((1 - 1 / m) ** q - (1 - 2 / m) ** q)
    return total


def proof_bytes(cfg):
    """Expected `proof` length (the layout `HidingFriVerifier` parses; sibling counts are expectations)."""
    nq = cfg["num_queries"]
    h = cfg["log_trace_height"] + 1 + cfg["log_blowup"]
    n = 100 * sum(cfg["num_points"]) + 4 + 36 * len(cfg["log_arities"]) + 20 * 2 ** cfg["log_final_poly_len"] + 4
    for w in cfg["public_widths"]:
        n += nq * ((w + 5) * 4 + 20) + 2 + 32 * expected_siblings(nq, h)
    cur = h
    for k in cfg["log_arities"]:
        cur -= k
        n += nq * ((2 ** k - 1) * 20 + 20) + 2 + 32 * expected_siblings(nq, cur)
    return n


def calldata_bytes(cfg):
    """ABI-encoded `verifyOpening(bytes32, bytes32[], bytes, bytes)` calldata length."""
    claims = sum(p * 20 * (1 + w) for p, w in zip(cfg["num_points"], cfg["public_widths"]))
    pad = lambda x: 32 * math.ceil(x / 32)  # noqa: E731
    return 4 + 32 * 4 + 32 * (1 + len(cfg["public_widths"])) + 32 + pad(claims) + 32 + pad(proof_bytes(cfg))


def features(cfg):
    nq = cfg["num_queries"]
    widths = cfg["public_widths"]
    pts = cfg["num_points"]
    arities = cfg["log_arities"]
    h = cfg["log_trace_height"] + 1 + cfg["log_blowup"]
    nb = len(widths)
    full = [w + 5 for w in widths]
    f = {"one": 1.0, "nq": nq, "points": sum(pts), "rounds": len(arities)}
    f["folds_a2"] = nq * sum(1 for k in arities if k == 1)
    f["folds_a4"] = nq * sum(1 for k in arities if k == 2)
    f["folds_a8"] = nq * sum(1 for k in arities if k == 3)
    f["fold_mats"] = sum(2 ** k - 1 for k in arities)
    hashes = nb * expected_hashes(nq, h)
    cur = h
    for k in arities:
        cur -= k
        hashes += expected_hashes(nq, cur)
    f["merkle_hashes"] = hashes
    f["tree_leaves"] = nq * (nb + len(arities))
    f["input_leaves"] = nq * nb
    f["fri_leaves"] = nq * len(arities)
    f["row_elems"] = nq * sum(full)
    f["row_bytes"] = nq * sum(4 * w + 20 for w in full)
    f["fri_entry_bytes"] = nq * sum((2 ** k - 1) * 20 + 20 for k in arities)
    f["q_batches"] = nq * nb
    f["q_batches_rounds"] = nb + len(arities)
    f["q_points"] = nq * sum(pts)
    f["q_rounds"] = nq * len(arities)
    f["claims"] = sum(p * w for p, w in zip(pts, full))
    f["max_width"] = max(full)
    f["final_len"] = 2 ** cfg["log_final_poly_len"]
    f["final_terms"] = nq * f["final_len"]
    return f


def lstsq(rows, ys):
    """Ordinary least squares via normal equations (small, well-conditioned feature sets)."""
    n = len(rows[0])
    a = [[sum(r[i] * r[j] for r in rows) for j in range(n)] for i in range(n)]
    b = [sum(r[i] * y for r, y in zip(rows, ys)) for i in range(n)]
    for i in range(n):  # ridge-free Gauss-Jordan with partial pivoting
        p = max(range(i, n), key=lambda k: abs(a[k][i]))
        a[i], a[p], b[i], b[p] = a[p], a[i], b[p], b[i]
        if abs(a[i][i]) < 1e-12:
            continue
        for k in range(n):
            if k != i:
                t = a[k][i] / a[i][i]
                a[k] = [x - t * y for x, y in zip(a[k], a[i])]
                b[k] -= t * b[i]
    return [b[i] / a[i][i] if abs(a[i][i]) >= 1e-12 else 0.0 for i in range(n)]


def nnls(rows, ys):
    """Least squares with non-negative coefficients (drop the most negative feature and refit), so
    the model extrapolates sensibly beyond the grid when features are nearly collinear."""
    active = list(range(len(rows[0])))
    while True:
        sub = lstsq([[r[i] for i in active] for r in rows], ys)
        worst = min(range(len(active)), key=lambda k: sub[k])
        if sub[worst] >= 0 or len(active) == 1:
            coef = [0.0] * len(rows[0])
            for k, i in enumerate(active):
                coef[i] = max(sub[k], 0.0)
            return coef
        active.pop(worst)


def predict(model, cfg):
    f = features(cfg)
    out = {}
    for name, comp in model["components"].items():
        out[name] = sum(c * f[k] for k, c in zip(comp["features"], comp["coef"]))
    out["total"] = sum(out.values())
    return out


def charged(exec_gas, tokens):
    """Monad bills the gas limit; with an exact limit this is max(standard, EIP-7623 floor)."""
    return max(21000 + 4 * tokens + exec_gas, 21000 + 10 * tokens)


def predict_charged(model, cfg):
    """Projected charged gas: modelled execution gas plus expected calldata tokens."""
    tokens = model["tokens_per_calldata_byte"] * calldata_bytes(cfg)
    return charged(predict(model, cfg)["total"], tokens)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", action="append", required=True)
    ap.add_argument("--measured", action="append", default=[])
    ap.add_argument("--validate", action="append", default=[],
                    help="extra profile.py outputs reported against the model but not fitted")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    recs = [json.loads(l) for p in a.profile for l in open(p) if l.strip()]
    measured = {}
    for p in a.measured:
        for l in open(p):
            if l.strip():
                r = json.loads(l)
                measured[r["name"]] = r["monad"]
    train = [r for r in recs if "rand" not in r["name"]]
    hold = [r for r in recs if "rand" in r["name"]]
    val = [json.loads(l) for p in a.validate for l in open(p) if l.strip()]

    model = {"components": {}, "features_doc": "see features() in fit_model.py", "train": len(train),
             "holdout": len(hold)}
    for name, (sections, feats) in COMPONENTS.items():
        rows = [[features(r["config"])[k] for k in feats] for r in train]
        ys = [sum(r["buckets"].get(s, 0) for s in sections) for r in train]
        coef = nnls(rows, ys)
        model["components"][name] = {"sections": sections, "features": feats, "coef": coef}

    def report(label, rs):
        errs = []
        for r in rs:
            pred = predict(model, r["config"])["total"]
            meas = measured.get(r["name"], {}).get("execution_gas_max") or r["total"]
            errs.append((pred - meas) / meas)
            print(f"  {label:8s} {r['name']:48s} measured {meas:>11,.0f}  model {pred:>11,.0f}  "
                  f"err {100 * (pred - meas) / meas:+6.2f}%")
        if errs:
            mx = max(abs(e) for e in errs)
            rms = math.sqrt(sum(e * e for e in errs) / len(errs))
            print(f"  {label}: n={len(errs)} max |err| {100 * mx:.2f}%  rms {100 * rms:.2f}%")
            return {"n": len(errs), "max_abs_rel_err": mx, "rms_rel_err": rms}
        return None

    # Calldata tokens per byte (zero bytes cost 1 token, nonzero 4), from standard-billed openings:
    # tokens = (charged - 21000 - execution) / 4.
    num = den = 0.0
    for r in train:
        m = measured.get(r["name"])
        if m and m.get("execution_gas_max") is not None:
            t = (m["charged_gas_max"] - 21000 - m["execution_gas_max"]) / 4
            num += t * m["bytes_max"]
            den += m["bytes_max"] ** 2
    model["tokens_per_calldata_byte"] = num / den

    model["fit_train"] = report("train", train)
    model["fit_holdout"] = report("holdout", hold)
    model["fit_validate"] = report("validate", val)

    def report_charged(label, rs):
        errs, perr = [], []
        for r in rs:
            m = measured.get(r["name"])
            if not m:
                continue
            perr.append((proof_bytes(r["config"]) - r["proof_bytes"]) / r["proof_bytes"])
            errs.append((predict_charged(model, r["config"]) - m["charged_gas_max"]) / m["charged_gas_max"])
        if errs:
            out = {"n": len(errs), "charged_max_abs_rel_err": max(map(abs, errs)),
                   "charged_rms_rel_err": math.sqrt(sum(e * e for e in errs) / len(errs)),
                   "proof_bytes_max_abs_rel_err": max(map(abs, perr))}
            print(f"  charged {label}: n={out['n']} max |err| {100 * out['charged_max_abs_rel_err']:.2f}%  "
                  f"rms {100 * out['charged_rms_rel_err']:.2f}%  proof bytes max |err| "
                  f"{100 * out['proof_bytes_max_abs_rel_err']:.2f}%")
            return out
        return None

    model["charged_train"] = report_charged("train", train)
    model["charged_holdout"] = report_charged("holdout", hold)
    model["charged_validate"] = report_charged("validate", val)
    json.dump(model, open(a.out, "w"), indent=1)
    for name, comp in model["components"].items():
        print(f"{name:18s} " + "  ".join(f"{k}={c:,.1f}" for k, c in zip(comp["features"], comp["coef"])))


if __name__ == "__main__":
    main()
