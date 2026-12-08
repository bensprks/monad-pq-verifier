#!/usr/bin/env python3
"""Experiment 19 cost model: FRI over Reed-Solomon (Johnson) vs FRI over folded Reed-Solomon (FRS).

    python3 -I capmodel.py [--out ../results/capmodel.json] [--md ../results/capmodel.md]

Radii (per-query soundness is -log2(1 - delta)):
  johnson   RS, proven: delta = 1 - (1 + 1/(2m)) sqrt(rho), as in p3-security (DKT26 Thm 5.12).
  frs_gg    FRS with s-element symbols, proven: GG25 Thm 4.8 (l = 1), formalized in ArkLib as
            `subspace_design_mcaError_le`: delta = max_t 1 - tau(2t) - 3/(2t) with
            tau(r) = s rho / (s - r + 1), MCA error (t n_sym + 4 t^3)/|F| (negligible at |F| = p^5).
            Needs FRS on a two-adic subgroup to be a tau-subspace design (CAPACITY_PROXIMITY.md
            Lemma 1: ord(gamma) >= k suffices).
  frs_cz    FRS list-decoding radius max_L L/(L+1) (1 - s rho/(s - L + 1)) [CZ25]: the ceiling of
            the subspace-design route, NOT a proven MCA radius. Reference only.
  rs_capacity_conjecture
            1 - rho - 0.01 for plain RS: the conjectured regime AGENTS.md forbids. Reference only,
            to size the prize a proof of RS capacity on two-adic subgroups would unlock.

Gas: the per-component execution-gas model fitted to HidingFriVerifier after #24
(research/verifier-gas-data @ 61e494b, copied to data/verifier_gas_model.json; held-out error
max 2% execution, 4.3% charged). With s = 1 this reproduces that model exactly. For s > 1 every
per-query feature that touches a domain point is multiplied by s and tree depths drop by log2(s).
That is an ESTIMATE (no FRS verifier was built); it charges s full arity folds per query-round,
an upper bound on the arithmetic of folding s points.
"""

import argparse
import json
import math
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
MODEL = json.loads((HERE.parent / "data" / "verifier_gas_model.json").read_text())


# ---------------------------------------------------------------- radii

def johnson_delta(log_blowup, m=64):
    return 1 - (1 + 0.5 / m) * 2 ** (-log_blowup / 2)


def dkt26_first_order_delta(log_blowup, eta=0.01):
    """DKT26 first-order radius 1 - a1(rho) - eta (ArkLib `automaticFirstOrder_hybrid_mcaError_le`).
    Its MCA error at n = 2^24, |F| = p^5, eta = 0.01 is only 2^-59..2^-75 per fold, so using it needs
    >= 25 extra PoW bits on every fold round (and larger DEEP/ALI list terms); see CAPACITY_PROXIMITY.md."""
    rho = 2.0 ** -log_blowup
    a1 = (3 * rho + 2 * math.sqrt(rho * (5 - rho) * (2 - rho))) / (8 - rho)
    return 1 - a1 - eta


def tau(r, s, rho):
    return s * rho / (s - r + 1) if 1 <= r <= s else 1.0


def frs_gg_delta(s, rho):
    """GG25 Thm 4.8 (l = 1) in ArkLib's form: radius 1 - tau(2t) - 3/(2t), best integer t."""
    best, arg = 0.0, None
    for t in range(1, s // 2 + 1):
        d = 1 - tau(2 * t, s, rho) - 3 / (2 * t)
        if d > best:
            best, arg = d, t
    return best, arg


def frs_cz_delta(s, rho):
    best = 0.0
    for L in range(1, s + 1):
        best = max(best, L / (L + 1) * (1 - s * rho / (s - L + 1)))
    return best


def bits(delta):
    return -math.log2(1 - delta) if delta > 0 else 0.0


# ---------------------------------------------------------------- gas model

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


def arities(log_len, log_final, max_arity):
    n, out = log_len - log_final, []
    while n > 0:
        k = min(max_arity, n)
        out.append(k)
        n -= k
    return out


def shape_cfg(shape, nq, log_blowup, max_arity, log_final, s):
    """HidingFriVerifier-style config; `s` = FRS folding parameter (1 = plain RS)."""
    extra_h, extra_w = (1, 5) if shape["hiding"] else (0, 0)
    h = shape["log_h"] + extra_h + log_blowup
    ls = int(math.log2(s))
    log_final = max(log_final, ls)  # the last FRI tree keeps at least one symbol
    return {
        "nq": nq, "s": s, "ls": ls, "h": h, "widths": [w + extra_w for w in shape["widths"]],
        "points": shape["points"], "arities": arities(h - log_blowup, log_final, max_arity),
        "log_final": log_final, "log_blowup": log_blowup,
    }


def features(c):
    nq, s, ls = c["nq"], c["s"], c["ls"]
    full, pts, ar = c["widths"], c["points"], c["arities"]
    nb = len(full)
    f = {"one": 1.0, "nq": nq, "points": sum(pts), "rounds": len(ar)}
    f["folds_a2"] = nq * s * sum(1 for k in ar if k == 1)
    f["folds_a4"] = nq * s * sum(1 for k in ar if k == 2)
    f["folds_a8"] = nq * s * sum(1 for k in ar if k == 3)
    f["fold_mats"] = sum(2 ** k - 1 for k in ar)
    hashes = nb * expected_hashes(nq, c["h"] - ls)
    cur = c["h"]
    for k in ar:
        cur -= k
        hashes += expected_hashes(nq, max(cur - ls, 0))
    f["merkle_hashes"] = hashes
    f["tree_leaves"] = nq * (nb + len(ar))
    f["input_leaves"] = nq * nb
    f["fri_leaves"] = nq * len(ar)
    f["row_elems"] = nq * s * sum(full)
    f["row_bytes"] = nq * s * sum(4 * w + 20 for w in full)
    f["fri_entry_bytes"] = nq * s * sum(2 ** k * 20 for k in ar)
    f["q_batches"] = nq * nb
    f["q_batches_rounds"] = nb + len(ar)
    f["q_points"] = nq * s * sum(pts)
    f["q_rounds"] = nq * s * len(ar)
    f["claims"] = sum(p * w for p, w in zip(pts, full))
    f["max_width"] = max(full)
    f["final_len"] = 2 ** c["log_final"]
    f["final_terms"] = nq * s * f["final_len"]
    f["nq_points"] = nq * s  # deep_denominators' per-query term is per domain point
    return f


def exec_gas(c):
    f = features(c)
    total = 0.0
    for name, comp in MODEL["components"].items():
        for k, coef in zip(comp["features"], comp["coef"]):
            key = "nq_points" if (name == "deep_denominators" and k == "nq") else k
            total += coef * f[key]
    return total


def proof_bytes(c):
    nq, s, ls = c["nq"], c["s"], c["ls"]
    n = 100 * sum(c["points"]) + 4 + 36 * len(c["arities"]) + 20 * 2 ** c["log_final"] + 4
    for w in c["widths"]:
        n += nq * s * (w * 4 + 20) + 2 + 32 * expected_siblings(nq, c["h"] - ls)
    cur = c["h"]
    for k in c["arities"]:
        cur -= k
        n += nq * s * 2 ** k * 20 + 2 + 32 * expected_siblings(nq, max(cur - ls, 0))
    return n


def calldata_bytes(c):
    claims = sum(p * 20 * (1 + w) for p, w in zip(c["points"], c["widths"]))
    pad = lambda x: 32 * math.ceil(x / 32)  # noqa: E731
    return 4 + 32 * 4 + 32 * (1 + len(c["widths"])) + 32 + pad(claims) + 32 + pad(proof_bytes(c))


def charged_gas(c):
    tokens = MODEL["tokens_per_calldata_byte"] * calldata_bytes(c)
    ex = exec_gas(c)
    return max(21000 + 4 * tokens + ex, 21000 + 10 * tokens), ex


# ---------------------------------------------------------------- search

SHAPES = {
    # Experiment 13 register-file Keccak AIR under HidingFriPcs (441 main columns at zeta and g*zeta, 8 quotient chunks)
    "register-file": {"widths": [441, 40], "points": [2, 1], "log_h": 13, "hiding": True},
    # Experiment 12 state-floor, cheapest_avg_15s shape as replayed on HidingFriVerifier in #24
    "state-floor": {"widths": [5, 47, 35], "points": [1, 2, 1], "log_h": 14, "hiding": True},
    # one stacked column of 2^22 cells: the multilinear-stacking reference (non-hiding)
    "stacked-2^22": {"widths": [1], "points": [1], "log_h": 22, "hiding": False},
}

RADII = {
    "johnson": lambda b, s: johnson_delta(b) if s == 1 else 0.0,
    "dkt26_first_order": lambda b, s: dkt26_first_order_delta(b) if s == 1 else 0.0,
    "frs_gg": lambda b, s: frs_gg_delta(s, 2.0 ** -b)[0] if s > 1 else 0.0,
    "frs_cz": lambda b, s: frs_cz_delta(s, 2.0 ** -b) if s > 1 else 0.0,
    "rs_capacity_conjecture": lambda b, s: 1 - 2.0 ** -b - 0.01 if s == 1 else 0.0,
    # unique decoding (1 - rho)/2: the binding regime of VEIL's PCS layer as formalized
    "unique_decoding": lambda b, s: (1 - 2.0 ** -b) / 2 if s == 1 else 0.0,
    # hypothetical FRS at capacity for every s (no such theorem; GG needs s >> 1/eps^2): break-even probe
    "frs_capacity_hypothetical": lambda b, s: 1 - 2.0 ** -b - 0.01 if s > 1 else 0.0,
}


def best(shape, lam, g, radius, s, blowups=range(1, 9), max_lde=27):
    """Cheapest charged gas over blowup, arity and final-poly size (no prover constraints)."""
    out = None
    for b in blowups:
        d = RADII[radius](b, s)
        if d <= 0:
            continue
        if shape["log_h"] + (1 if shape["hiding"] else 0) + b > max_lde:
            continue
        nq = math.ceil((lam - g) / bits(d))
        for a in (1, 2, 3):
            for lf in range(0, 9):
                c = shape_cfg(shape, nq, b, a, lf, s)
                ch, ex = charged_gas(c)
                row = {"radius": radius, "s": s, "log_blowup": b, "max_log_arity": a, "log_final": c["log_final"],
                       "queries": nq, "delta": round(d, 4), "bits_per_query": round(bits(d), 3),
                       "calldata_bytes": round(calldata_bytes(c)), "exec_gas": round(ex), "charged_gas": round(ch)}
                if out is None or ch < out["charged_gas"]:
                    out = row
    return out


def radius_table():
    rows = []
    for b in range(1, 9):
        rho = 2.0 ** -b
        r = {"log_blowup": b, "johnson": round(johnson_delta(b), 4), "dkt26": round(dkt26_first_order_delta(b), 4),
             "capacity": round(1 - rho, 4)}
        for s in (4, 16, 64, 256, 1024, 4096):
            d, t = frs_gg_delta(s, rho)
            r[f"gg_s{s}"] = round(d, 4)
            r[f"gg_s{s}_t"] = t
            r[f"cz_s{s}"] = round(frs_cz_delta(s, rho), 4)
        rows.append(r)
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(HERE.parent / "results" / "capmodel.json"))
    ap.add_argument("--md", default=str(HERE.parent / "results" / "capmodel.md"))
    args = ap.parse_args()

    radii = radius_table()
    results = []
    for name, shape in SHAPES.items():
        for lam in (100, 128):
            for g in (0, 20, 26):
                for radius, svals in (("johnson", [1]), ("dkt26_first_order", [1]), ("rs_capacity_conjecture", [1]),
                                      ("unique_decoding", [1]),
                                      ("frs_gg", [16, 64, 256, 1024]), ("frs_cz", [16, 64, 256]),
                                      ("frs_capacity_hypothetical", [2, 4, 8, 16])):
                    for s in svals:
                        for cap, blowups in (("any", range(1, 9)), ("b<=6", range(1, 7))):
                            r = best(shape, lam, g, radius, s, blowups)
                            if r:
                                r.update({"shape": name, "lambda": lam, "query_pow_bits": g, "blowup_cap": cap})
                                results.append(r)
    pathlib.Path(args.out).write_text(json.dumps({"radii": radii, "best": results}, indent=1) + "\n")

    md = ["# Experiment 19 cost model output", "",
          "Radius delta at rate 2^-b (per-query bits = -log2(1 - delta)). gg = proven (GG25 Thm 4.8, l = 1);",
          "cz = list-decoding ceiling of the subspace-design route (not an MCA bound); capacity = 1 - rho.", "",
          "| b | Johnson | DKT26 1st order | gg s16 | gg s64 | gg s256 | gg s1024 | gg s4096 | cz s64 | cz s256 | capacity |",
          "|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for r in radii:
        md.append(f"| {r['log_blowup']} | {r['johnson']} | {r['dkt26']} | {r['gg_s16']} | {r['gg_s64']} | {r['gg_s256']} | "
                  f"{r['gg_s1024']} | {r['gg_s4096']} | {r['cz_s64']} | {r['cz_s256']} | {r['capacity']} |")
    md += ["", "Cheapest charged gas per radius and s (model; FRS rows are estimates, capacity rows a conjecture).", "",
           "| shape | lambda | query PoW | blowup cap | radius | s | b | arity | Q | bits/q | calldata | charged |",
           "|---|---:|---:|---|---|---:|---:|---:|---:|---:|---:|---:|"]
    for r in results:
        md.append(f"| {r['shape']} | {r['lambda']} | {r['query_pow_bits']} | {r['blowup_cap']} | {r['radius']} | {r['s']} | {r['log_blowup']} | "
                  f"{2 ** r['max_log_arity']} | {r['queries']} | {r['bits_per_query']} | {r['calldata_bytes'] / 1000:.1f} KB | "
                  f"{r['charged_gas'] / 1e6:.2f}M |")
    pathlib.Path(args.md).write_text("\n".join(md) + "\n")
    print("\n".join(md))


if __name__ == "__main__":
    main()
