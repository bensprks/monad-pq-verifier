#!/usr/bin/env python3
"""WHIR opening cost on Monad, fitted to experiment 03's measured sweep and extrapolated to
relayer parameters (lower rates, more grinding, larger witnesses).

Anchors: `data/anchors/exp03_whir_sweep.json` (129 configurations x 20 proofs, measured on
`anvil --network monad`, 32-byte Keccak-256, Johnson-bound parameters from Plonky3's WhirConfig).
Only folding factor 4, binary trees, 32-byte digests are fitted (the configuration family
experiment 03 found cheapest).

Query schedule (`whir_queries`) reproduces Plonky3's JohnsonBound schedule: round i runs at
rate 2^-(lir + 3 i) (WHIR folds 4 variables and halves the domain), each query is worth
-log2((1 + 1/(2m)) sqrt(rho)) bits with m = 10, and each round must reach the per-term level
(profile + 2 for 100 bits, + 3 for 128, which is what experiment 03's union-bound search picked).

Everything this module predicts outside the fitted grid (lir > 5, pow > 28, k > 22) is a
PROJECTION: the features are structural (queries, Merkle depth, opened row width, sumcheck rounds),
so the fit extrapolates them linearly.
"""

from __future__ import annotations

import json
import math
import os
from functools import lru_cache

HERE = os.path.dirname(os.path.abspath(__file__))
ANCHORS = os.path.join(HERE, "..", "data", "anchors")
FF = 4
M_JOHNSON = 10
# KoalaBear's multiplicative group has a 2-adic subgroup of order 2^24: Plonky3's WHIR needs the
# folded domain (k + lir - FF) to fit in it, i.e. k + lir <= 28 for folding factor 4.
TWO_ADICITY = 24


def expected_hashes(q: float, depth: int) -> float:
    total = 0.0
    for lvl in range(1, depth + 1):
        m = 2 ** (depth - lvl)
        total += m * (1 - (1 - 1 / m) ** q)
    return total


def expected_siblings(q: float, depth: int) -> float:
    total = 0.0
    for lvl in range(depth):
        m = 2 ** (depth - lvl)
        total += m * ((1 - 1 / m) ** q - (1 - 2 / m) ** q)
    return total


def num_rounds(k: int) -> int:
    """Query sets in Plonky3's WHIR schedule with folding factor 4 (3 for k <= 18, 4 for 20-22):
    fold until at most 6 variables remain."""
    return max(1, math.ceil((k - 6) / FF))


def bits_per_query(log_inv_rate: float) -> float:
    return log_inv_rate / 2 - math.log2(1 + 0.5 / M_JOHNSON)


def level(profile: int) -> int:
    return profile + (2 if profile <= 100 else 3)


def whir_queries(k: int, lir: int, pow_bits: int, profile: int) -> list[int]:
    lam = level(profile)
    out = []
    for i in range(num_rounds(k)):
        out.append(math.ceil((lam - pow_bits) / bits_per_query(lir + 3 * i)))
    return out


@lru_cache(maxsize=None)
def plonky3_schedules() -> dict:
    """Plonky3's own WhirConfig (JohnsonBound, union bound raised to the profile) for every
    (k 14-26, lir 2-12 with k + lir <= 28, pow 20/24/28/30, profile 100/128), dumped by
    experiment 03's `whir-open config` on the box: feasibility and per-round query counts."""
    path = os.path.join(HERE, "..", "data", "whir_feasibility.json")
    if not os.path.exists(path):
        return {}
    return {(r["k"], r["lir"], r["pow"], r["profile"]): r for r in json.load(open(path))}


def feasible(k: int, lir: int, pow_bits: int, profile: int) -> bool:
    """Plonky3's verdict where the grid has it (k 14-26); beyond the 2-adicity bound, infeasible."""
    if k + lir - FF > TWO_ADICITY:
        return False
    sched = plonky3_schedules()
    if (k, lir, pow_bits, profile) in sched:
        return bool(sched[(k, lir, pow_bits, profile)]["feasible"])
    return k <= 26


def schedule(k: int, lir: int, pow_bits: int, profile: int) -> list[int]:
    r = plonky3_schedules().get((k, lir, pow_bits, profile))
    if r and r["feasible"]:
        return r["queries"]
    return whir_queries(k, lir, pow_bits, profile)


def features(k: int, lir: int, queries: list[int]) -> dict:
    f = {"one": 1.0, "k": float(k)}
    f["q"] = float(sum(queries))
    f["eq"] = float(sum(t * (k - i * FF) for i, t in enumerate(queries)))
    f["rows_base"] = float(queries[0] * 2 ** FF)
    f["rows_ext"] = float(sum(t * 2 ** FF for t in queries[1:]))
    f["merkle"] = sum(expected_hashes(t, k + lir - i - FF) for i, t in enumerate(queries))
    f["sort"] = float(sum(t * math.log2(max(t, 2)) for t in queries))
    return f


def byte_features(k: int, lir: int, queries: list[int]) -> dict:
    f = {"one": 1.0, "k": float(k), "rounds": float(len(queries))}
    f["rowbytes"] = float(queries[0] * 2 ** FF * 4 + sum(t * 2 ** FF * 20 for t in queries[1:]))
    f["siblings"] = 32 * sum(expected_siblings(t, k + lir - i - FF) for i, t in enumerate(queries))
    return f


def lstsq(rows, ys):
    n = len(rows[0])
    a = [[sum(r[i] * r[j] for r in rows) for j in range(n)] for i in range(n)]
    b = [sum(r[i] * y for r, y in zip(rows, ys)) for i in range(n)]
    for i in range(n):
        p = max(range(i, n), key=lambda kk: abs(a[kk][i]))
        a[i], a[p], b[i], b[p] = a[p], a[i], b[p], b[i]
        for kk in range(n):
            if kk != i and abs(a[i][i]) > 1e-12:
                t = a[kk][i] / a[i][i]
                a[kk] = [x - t * y for x, y in zip(a[kk], a[i])]
                b[kk] -= t * b[i]
    return [b[i] / a[i][i] if abs(a[i][i]) > 1e-12 else 0.0 for i in range(n)]


def nnls(rows, ys):
    active = list(range(len(rows[0])))
    while True:
        sub = lstsq([[r[i] for i in active] for r in rows], ys)
        worst = min(range(len(active)), key=lambda kk: sub[kk])
        if sub[worst] >= 0 or len(active) == 1:
            coef = [0.0] * len(rows[0])
            for kk, i in enumerate(active):
                coef[i] = max(sub[kk], 0.0)
            return coef
        active.pop(worst)


EXEC_FEATURES = ["one", "k", "q", "eq", "rows_base", "rows_ext", "merkle", "sort"]
BYTE_FEATURES = ["one", "k", "rounds", "rowbytes", "siblings"]


def anchor_records():
    recs = json.load(open(os.path.join(ANCHORS, "exp03_whir_sweep.json")))
    return [r for r in recs if r["ff"] == FF and r["arity"] == 2 and r["digest"] == 32]


@lru_cache(maxsize=None)
def fit():
    recs = anchor_records()
    xs = [[features(r["k"], r["lir"], r["queries"])[f] for f in EXEC_FEATURES] for r in recs]
    ys = [r["execution_gas_median"] for r in recs]
    ce = nnls(xs, ys)
    xb = [[byte_features(r["k"], r["lir"], r["queries"])[f] for f in BYTE_FEATURES] for r in recs]
    yb = [r["calldata_bytes_max"] for r in recs]
    cb = lstsq(xb, yb)
    # Ratio of charged gas to (21000 + 4 tokens + exec) is 1 here (floor never binds); tokens/byte.
    tok = sum((r["charged_gas_max"] - 21000 - r["execution_gas_median"]) / 4 / r["calldata_bytes_max"] for r in recs) / len(recs)
    return {"exec": dict(zip(EXEC_FEATURES, ce)), "bytes": dict(zip(BYTE_FEATURES, cb)), "tokens_per_byte": tok}


def predict(k: int, lir: int, pow_bits: int, profile: int, queries: list[int] | None = None) -> dict:
    m = fit()
    q = queries or schedule(k, lir, pow_bits, profile)
    fe = features(k, lir, q)
    fb = byte_features(k, lir, q)
    ex = sum(m["exec"][f] * fe[f] for f in EXEC_FEATURES)
    by = sum(m["bytes"][f] * fb[f] for f in BYTE_FEATURES)
    tokens = m["tokens_per_byte"] * by
    charged = max(21000 + 4 * tokens + ex, 21000 + 10 * tokens)
    return {"k": k, "lir": lir, "pow": pow_bits, "profile": profile, "queries": q,
            "exec_gas": ex, "calldata_bytes": by, "charged_gas": charged,
            "codeword_log2_elems": k + lir, "feasible": feasible(k, lir, pow_bits, profile)}


def validate():
    recs = anchor_records()
    errs_g, errs_b, qerr = [], [], 0
    for r in recs:
        p = predict(r["k"], r["lir"], r["pow"], r["profile"], queries=r["queries"])
        errs_g.append((p["charged_gas"] - r["charged_gas_max"]) / r["charged_gas_max"])
        errs_b.append((p["calldata_bytes"] - r["calldata_bytes_max"]) / r["calldata_bytes_max"])
        mq = whir_queries(r["k"], r["lir"], r["pow"], r["profile"])
        if len(mq) == len(r["queries"]):
            qerr = max(qerr, max(abs(a - b) for a, b in zip(mq, r["queries"])))
        else:
            qerr = max(qerr, 99)
    rms = lambda e: math.sqrt(sum(x * x for x in e) / len(e))  # noqa: E731
    return {"n": len(recs), "charged_rms": rms(errs_g), "charged_max": max(map(abs, errs_g)),
            "bytes_rms": rms(errs_b), "bytes_max": max(map(abs, errs_b)), "query_schedule_max_abs_err": qerr}


if __name__ == "__main__":
    print(json.dumps(fit(), indent=1))
    print(json.dumps(validate(), indent=1))
    for k in (22, 24, 26, 28, 30):
        for lir in (3, 5, 7, 8, 10):
            for pw in (20, 28, 30):
                p = predict(k, lir, pw, 100)
                print(f"k{k} lir{lir} pow{pw}: q={p['queries']} {p['calldata_bytes']/1000:.1f} KB {p['charged_gas']/1e6:.2f}M (codeword 2^{k+lir})")
