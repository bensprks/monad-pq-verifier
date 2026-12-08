#!/usr/bin/env python3
"""Projected cost of evaluating each AIR's constraints on chain at the out-of-domain point
(the `IStarkVerifier` side, which this repository does not implement yet).

Inputs: the AIR operation counts from `exp13 shape` (results/shape.jsonl: structural common
subexpressions shared, every operation over KoalaBear^5), and the gas per operation measured by
`EF5OpGas.t.sol` against `src/fields/KoalaBear5.sol`. Everything this prints is a projection.

    estimate.py results/shape.jsonl [results/gas.jsonl] > results/onchain_estimate.json
"""

import json
import sys

# EF5OpGas.t.sol (forge, via_ir, optimizer 1e6 runs): gas per operation with operands read
# from and the result written to a memory array. "low" subtracts the loop and one array copy;
# "high" keeps them. A generated evaluator lies in between.
OP_GAS = {
    "mul": {"low": 1018 - 242, "high": 1018},
    "mul_const": {"low": 420 - 242, "high": 420},
    "add": {"low": 393 - 242, "high": 393},
}
# Bytecode per operation. Straight-line code calling shared add/mul routines pushes three
# memory slots, a return label and the routine (5 PUSH2), then JUMP and JUMPDEST. A table
# interpreter stores one opcode byte and three 16-bit slot indices per operation and needs a
# small dispatch loop.
STRAIGHT_LINE_BYTES_PER_OP = 5 * 3 + 2
TABLE_BYTES_PER_OP = 1 + 3 * 2
TABLE_INTERPRETER_BYTES = 2048
CODE_LIMIT = 128 * 1024
HIDING_FRI_VERIFIER_BYTES = 21_900  # fallback when no gas run is given: docs/RESEARCH.md §6


def evaluator_ops(rec):
    main = rec["ops_main"]
    lu = rec.get("ops_logup_estimate") or {"mul": 0, "mul_const": 0, "add": 0, "constraints": 0}
    # LogUp adds one constraint per fraction column plus the accumulator's first-row,
    # transition and last-row constraints (`exp13 shape` reports fraction columns + 1).
    lookup_columns = max(lu["constraints"] - 1, 0)
    constraints = rec["constraints"] + (lookup_columns + 3 if lookup_columns else 0)
    # Folding every constraint into one value with powers of alpha (Horner): 1 mul + 1 add each.
    return {
        "mul": main["mul"] + lu["mul"] + constraints,
        "mul_const": main["mul_const"] + lu["mul_const"],
        "add": main["add"] + lu["add"] + constraints,
        "constraints": constraints,
    }


def main():
    shapes = [json.loads(line) for line in open(sys.argv[1]) if line.strip()]
    pcs_bytes = HIDING_FRI_VERIFIER_BYTES
    if len(sys.argv) > 2:
        for line in open(sys.argv[2]):
            r = json.loads(line)
            if "deployment" in r:
                pcs_bytes = r["deployment"]["runtime_bytes"]
                break
    out = {"op_gas": OP_GAS, "pcs_verifier_runtime_bytes": pcs_bytes, "code_limit": CODE_LIMIT, "designs": []}
    for rec in shapes:
        ops = evaluator_ops(rec)
        n = ops["mul"] + ops["mul_const"] + ops["add"]
        gas = {b: sum(ops[k] * OP_GAS[k][b] for k in OP_GAS) for b in ("low", "high")}
        straight = n * STRAIGHT_LINE_BYTES_PER_OP
        table = n * TABLE_BYTES_PER_OP + TABLE_INTERPRETER_BYTES
        out["designs"].append({
            "design": rec["design"],
            "ops": ops,
            "ops_total": n,
            "projected_gas": gas,
            "projected_bytes": {
                "straight_line": straight,
                "table": table,
                "straight_line_fits_with_pcs": straight + pcs_bytes <= CODE_LIMIT,
                "table_fits_with_pcs": table + pcs_bytes <= CODE_LIMIT,
            },
        })
    json.dump(out, sys.stdout, indent=1)
    print()
    for d in out["designs"]:
        g, b = d["projected_gas"], d["projected_bytes"]
        print(f"{d['design']:14s} {d['ops_total']:>6,} ops  {g['low'] / 1e6:5.2f}-{g['high'] / 1e6:5.2f}M gas  "
              f"straight-line {b['straight_line'] / 1024:6.1f} KiB  table {b['table'] / 1024:6.1f} KiB "
              f"(+{pcs_bytes / 1024:.1f} KiB PCS vs 128 KiB)", file=sys.stderr)


if __name__ == "__main__":
    main()
