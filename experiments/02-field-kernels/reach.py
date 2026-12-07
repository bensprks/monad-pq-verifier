#!/usr/bin/env python3
"""Which candidate fields reach 100 and 128 proven bits without a larger extension.

  python3 reach.py [--out results/reach.json]

The field-size-dependent term of a WHIR (or FRI) soundness error is the
proximity-gap error of one fold: a random challenge z drawn from the field F
must avoid an exceptional set E of size |E|, so the error is |E| / |F|. No
number of queries reduces it; only a larger field or grinding does. This
script evaluates |E| under three proven Johnson-regime bounds (exact
statements and citations in docs/claims.md, "Field choice (experiment 02)"):

  bcgm26  (m + 1/2)^7 n^2 / (3 rho^(3/2))
          mutual correlated agreement (MCA) for every polynomial generator,
          radius 1 - (1 + 1/(2m)) sqrt(rho), m >= 3. BCGM26 Thm 9.2 / Lemma 9.3
          (CCC 2026; ePrint 2025/2051). Same count as BCIKS20 Thm 5.1 (CA only)
          and Hab25 Thm 2 (MCA, lines). rho = dimension / n.
  bchks25 (2 (m+1/2)^5 + 3 (m+1/2) gamma rho) / (3 rho^(3/2)) n + (m+1/2)/sqrt(rho)
          MCA ("list correlated agreement") for lines, BCHKS25 Thm 1.5 / 4.6
          (ePrint 2025/2055). rho = (dimension - 1) / n, gamma the radius,
          m = max(ceil(sqrt(rho) / (2 eta)), 3) with eta = 1 - sqrt(rho) - gamma.
  dkt26   (8/3) n (m + 1/2)^3 / rho_minus
          MCA for lines in every characteristic, DKT26 Thm 5.12 eq. (68)
          (ePrint 2026/2056, preprint). rho_minus = D / n with D the degree
          bound (dimension - 1), m = max(ceil(sqrt(rho_minus) / (2 eta0)), 3).
          This is the bound Plonky3's JohnsonBound regime implements.

For each bound the radius is taken at the given m, so every row of the
output compares the bounds at the same proximity parameter
1 - (1 + 1/(2m)) sqrt(rho). Lines only (WHIR folds two words at a time);
batching l + 1 words along a degree-l curve multiplies |E| by l.

Bits = log2 |F| - log2 |E|. A field "reaches" lambda bits at (n, rho, m) if
bits >= lambda with no grinding. Grinding of z bits multiplies a round's
error by 2^-z (ethSTARK v1.2 Thm 6), so a shortfall of lambda - bits is
the grinding a fold round would need.
"""

from __future__ import annotations

import argparse
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import jsonrows  # noqa: E402
from fields import FIELDS  # noqa: E402

LOG_N = list(range(16, 25))          # evaluation domain 2^16 .. 2^24
LOG_INV_RATE = [1, 2, 3, 4]          # rho = 1/2 .. 1/16
MS = [3, 10]                          # m = 3 (smallest allowed), 10 (Plonky3 default: eta = sqrt(rho)/20)
TARGETS = [100, 128]
BOUNDS = ["bcgm26", "bchks25", "dkt26"]


def log2_count(bound: str, log_n: int, log_inv_rate: int, m: int) -> float:
    """log2 |E| for one fold of an RS code of length n = 2^log_n and
    dimension k = n / 2^log_inv_rate, at proximity 1 - (1 + 1/(2m)) sqrt(rho)."""
    n = 2**log_n
    k = n >> log_inv_rate                  # dimension (number of coefficients)
    t = m + 0.5
    if bound == "bcgm26":
        rho = k / n
        return 7 * math.log2(t) + 2 * log_n - math.log2(3) - 1.5 * math.log2(rho)
    if bound == "bchks25":
        rho = (k - 1) / n                  # their "slightly reduced rate": degree k-1 has dimension k
        eta = math.sqrt(rho) / (2 * m)
        gamma = 1 - math.sqrt(rho) - eta
        a = (2 * t**5 + 3 * t * gamma * rho) / (3 * rho**1.5) * n + t / math.sqrt(rho)
        return math.log2(a)
    if bound == "dkt26":
        rho_minus = (k - 1) / n            # D = k - 1
        return math.log2(8 * n * t**3 / (3 * rho_minus))
    raise ValueError(bound)


def dkt26_plonky3(log_degree: int, log_inv_rate: int, m: int) -> float:
    """The quantity Plonky3's tests pin (security/src/proximity.rs): log2 of
    8 n (m + 1/2)^3 / (3 rho_minus), rho_minus = (k - 1)/n, k = 2^log_degree."""
    return log2_count("dkt26", log_degree + log_inv_rate, log_inv_rate, m)


def compute():
    """log2 |E| for every bound, m, rate and n (it does not depend on the field),
    and log2 |F| for every field; bits = log2 |F| - log2 |E|."""
    counts = {b: {str(m): {str(lir): [round(log2_count(b, ln, lir, m), 4) for ln in LOG_N]
                           for lir in LOG_INV_RATE} for m in MS} for b in BOUNDS}
    # log2 |F|: d log2 p for extensions, log2 p for prime fields, 128 for GF(2^128).
    fields = {f.name: {"label": f.label, "log2_field_size": round(float(f.bits), 4)} for f in FIELDS}
    return {"about": "log2_count[bound][m][log_inv_rate] lists log2 |E| for log_n in log_n; "
                     "bits = log2_field_size - log2_count, lines, no grinding",
            "bounds": BOUNDS, "log_n": LOG_N, "log_inv_rate": LOG_INV_RATE, "m": MS, "targets": TARGETS,
            "log2_count": counts, "fields": fields}


def summary(res, m=3):
    """Per field and bound: the largest n that reaches each target with no grinding,
    in the worst case over rates 1/2..1/16, at m = 3."""
    table = {}
    for name, fr in res["fields"].items():
        log_q = fr["log2_field_size"]
        row = {"log2_field_size": log_q}
        for bound in BOUNDS:
            by_rate = res["log2_count"][bound][str(m)].values()
            worst = [log_q - max(c[i] for c in by_rate) for i in range(len(LOG_N))]
            best = [log_q - min(c[i] for c in by_rate) for i in range(len(LOG_N))]
            for lam in TARGETS:
                reach = [ln for ln, b in zip(LOG_N, worst) if b >= lam]
                row[f"{bound}_max_log_n_{lam}"] = max(reach) if reach else None
            row[f"{bound}_bits_n24_m3"] = round(worst[LOG_N.index(24)], 1)
            row[f"{bound}_bits_n24_m3_best_rate"] = round(best[LOG_N.index(24)], 1)
        table[name] = row
    return table


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(HERE, "results", "reach.json"))
    args = ap.parse_args()
    res = compute()
    res["summary"] = summary(res)
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    jsonrows.write(args.out, res)
    hdr = f"{'field':8} {'log2|F|':>8} | " + " | ".join(f"{b:>7} n24 bits  max n 100/128" for b in BOUNDS)
    print(hdr)
    for name, row in res["summary"].items():
        parts = []
        for b in BOUNDS:
            lo, hi = row[f"{b}_bits_n24_m3"], row[f"{b}_bits_n24_m3_best_rate"]
            a, c = row[f"{b}_max_log_n_100"], row[f"{b}_max_log_n_128"]
            parts.append(f"{lo:6.1f}-{hi:5.1f}  {('2^' + str(a)) if a else '  -':>5}/{('2^' + str(c)) if c else '  -':>5}")
        print(f"{name:8} {row['log2_field_size']:8.2f} | " + " | ".join(parts))


if __name__ == "__main__":
    main()
