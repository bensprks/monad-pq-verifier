#!/usr/bin/env python3
"""Print a configuration's security statement: its error terms grouped by kind, and the
Fiat-Shamir arithmetic, classical and quantum.

  security.py CONFIG [CONFIG ...]

CONFIG is a configuration name such as k22_lir4_ff4_a2_d32_pow20_p100 (derived with the prover's
`whir-open config`, which needs prover/ built), or a config.json that command wrote.

The Fiat-Shamir figures follow docs/security.md: each bound is read as log2 of the query count t at
which it reaches 1, with its constants taken as 1. A t-query attacker succeeds with probability at
most about t eps + t^2 / 2^d classically (the BCS transform) and t^2 eps + t^3 / 2^d against a
quantum attacker (Chiesa-Manohar-Spooner 2019, Thm 8.6(1)), for d-bit digests. The figures with
the theorems' stated constants are printed beside them: (t + k) eps + 3.5 t^2 / 2^d for k rounds
(Chiesa-Yogev, Thm 25.2.1 with Thm 31.2.1) and 6 (t^2 eps + 4 t^3 / 2^d) (CMS19's proof, sec.
8.5.1). eps is the union bound over every term (conservative: both theorems need only the largest
per-round error).
"""

from __future__ import annotations

import json
import math
import os
import re
import sys

KINDS = [
    ("initial claim batching", "Initial claim batching (Schwartz-Zippel)"),
    ("out-of-domain", "Out-of-domain samples"),
    ("proximity gap", "Folding: proximity gap, Johnson regime (DKT26 Thm 5.12, lines)"),
    ("final sumcheck", "Final sumcheck"),
    ("sumcheck", "Folding: sumcheck"),
    ("query/OOD combination", "Query and out-of-domain combination"),
    ("queries at rate", "Queries (Johnson distance)"),
]


def kind(name: str) -> str:
    for key, label in KINDS:
        if key in name:
            return label
    return name


def bits_sum(bits) -> float:
    return -math.log2(sum(2.0 ** -b for b in bits))


def solve(f, lo=0.0, hi=400.0) -> float:
    """log2 t at which f(log2 t) = 1, for f increasing."""
    for _ in range(200):
        mid = (lo + hi) / 2
        if f(mid) < 0:
            lo = mid
        else:
            hi = mid
    return lo


def classical_bits(eps_bits: float, d: int) -> float:
    """The Fiat-Shamir figure: t eps + t^2 / 2^d reaches 1."""
    return solve(lambda lt: math.log2(2 ** (lt - eps_bits) + 2 ** (2 * lt - d)))


def quantum_bits(eps_bits: float, d: int) -> float:
    """t^2 eps + t^3 / 2^d reaches 1."""
    return solve(lambda lt: math.log2(2 ** (2 * lt - eps_bits) + 2 ** (3 * lt - d)))


def classical_bits_stated(eps_bits: float, d: int, k: int) -> float:
    """(t + k) eps + 3.5 t^2 / 2^d reaches 1 (Chiesa-Yogev's constants, k rounds)."""
    return solve(lambda lt: math.log2((2 ** lt + k) * 2 ** -eps_bits + 3.5 * 2 ** (2 * lt - d)))


def quantum_bits_stated(eps_bits: float, d: int) -> float:
    """6 (t^2 eps + 4 t^3 / 2^d) reaches 1 (the constants in CMS19's proof)."""
    return solve(lambda lt: math.log2(6 * (2 ** (2 * lt - eps_bits) + 4 * 2 ** (3 * lt - d))))


def statement(cfg: dict) -> str:
    sec = cfg["security"]
    terms = sec["terms"]
    d = 8 * cfg["merkle"]["digest_bytes"]
    sched = cfg["schedule"]
    groups: dict[str, list] = {}
    for t in terms:
        groups.setdefault(kind(t["name"]), []).append(t)
    out = [f"**`{cfg['label']}`**: {len(terms)} terms; field ≥ 2^{sec['field_bits_lower_bound']}; "
           f"initial domain 2^{int(math.log2(sched['rounds'][0]['domain_size']))}, "
           f"final domain 2^{int(math.log2(sched['final']['domain_size']))}", "",
           "| Error term | Count | Weakest term (bits) | Grinding per instance (bits) | Group total (bits) |",
           "|---|---:|---:|---:|---:|"]
    for _, label in KINDS:
        g = groups.get(label)
        if not g:
            continue
        pw = sorted({t["pow_bits"] for t in g})
        pws = "—" if pw == [0] else (f"{pw[0]}" if len(pw) == 1 else f"{min(p for p in pw if p)}–{pw[-1]}" + (" (some 0)" if 0 in pw else ""))
        out.append(f"| {label} | {len(g)} | {min(t['bits'] for t in g):.1f} | {pws} | {bits_sum([t['bits'] for t in g]):.1f} |")
    eps = bits_sum([t["bits"] for t in terms])
    out.append(f"| **All terms (union bound)** | {len(terms)} | | | **{eps:.2f}** |")
    out.append("")
    out.append(f"Fiat–Shamir with {d}-bit digests: classical {classical_bits(eps, d):.1f} bits "
               f"(digest term alone {classical_bits(1e9, d):.1f}), quantum {quantum_bits(eps, d):.1f} bits "
               f"(digest term alone {quantum_bits(1e9, d):.1f}). With the theorems' stated constants: "
               f"classical {classical_bits_stated(eps, d, len(terms)):.1f}, quantum {quantum_bits_stated(eps, d):.1f}.")
    return "\n".join(out)


def load(arg: str) -> dict:
    if os.path.exists(arg):
        with open(arg) as f:
            return json.load(f)
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import sweep
    return sweep.config(sweep.parse(arg))


def main(argv):
    if len(argv) < 2:
        raise SystemExit(__doc__)
    for arg in argv[1:]:
        print(statement(load(arg)))
        print()


if __name__ == "__main__":
    main(sys.argv)
