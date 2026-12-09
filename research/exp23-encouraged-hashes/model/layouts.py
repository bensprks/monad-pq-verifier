#!/usr/bin/env python3
"""Rescue-Prime-KoalaBear-16 withdrawal statement: layout sweep (k rounds per row) through
experiment 20's cost model. Shapes are estimates; constraint gas is priced two ways:

- generic: the repository generator's straight-line KoalaBear5 ops at measured op gas
  (dense 16x16 MDS = 256 mulBase + 240 add per matrix-vector product; periodic columns by
  Horner, 737 gas per coefficient), as experiment 20's model does;
- packed: a hand-scheduled evaluator that multiplies the base-field MDS into packed extension
  lanes with lazy reduction (~10k gas per 16x16 product, estimated), periodic columns from shared
  powers of zeta^(N/p).
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import model as m  # noqa: E402

T = 16
PERMS = 36
ROUNDS = 8


def shape(k):
    rows_used = PERMS * ROUNDS // k
    log_h = max(6, (rows_used - 1).bit_length())
    carries = 8 if k == 8 else 16
    width = T * (k + 1) + 1 + carries + 3
    per_round = {"mul": 64, "mul_const": 512, "add": 528}
    extra = {"mul": 70, "mul_const": 0, "add": 150}  # chain, wiring, carries, value, boundary
    ops = {key: k * per_round[key] + extra[key] for key in per_round}
    constraints = k * T + (T if k < 8 else 0) + 8 + carries + 6 + 40
    periodic = [] if k == 8 else [8 // k] * (2 * T * k + 1)
    return {"name": f"rescue16-k{k}", "log_height": log_h, "width": width, "degree": 3,
            "constraints": constraints, "ops": ops, "periodic": periodic,
            "ops_total": sum(ops.values()), "public_words": 34, "rows_used": rows_used}


def packed_gas(s, k):
    matvec = 10_000.0
    per_round = 2 * matvec + 64 * m.OP_GAS["mul"] + 50 * m.OP_GAS["add"]
    periodic = 0 if k == 8 else 8 * m.OP_GAS["mul"] + 15_000
    extra = 70 * m.OP_GAS["mul"] + 150 * m.OP_GAS["add"]
    return k * per_round + periodic + extra + m.FOLD_GAS * s["constraints"]


def main():
    out = []
    for k in (1, 2, 4, 8):
        for pricing in ("generic", "packed"):
            s = shape(k)
            s["layout"] = "hiding"
            if pricing == "packed":
                g = packed_gas(s, k)
                m.constraint_gas = lambda _s, g=g: g
            else:
                m.constraint_gas = CG
            for target in (100, 128):
                rows = m.sweep(s, target)
                for pk, r in m.picks(rows).items():
                    out.append({"name": s["name"], "pricing": pricing, "target": target, "pick": pk,
                                "width": s["width"], "log_height": s["log_height"], **r})
    for r in out:
        print(json.dumps(r))


CG = m.constraint_gas
if __name__ == "__main__":
    main()
