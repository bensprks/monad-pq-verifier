#!/usr/bin/env python3
"""Experiment 16 size and Monad gas model for lattice PCS + Keccak PIOP (kill gate #1).

Reads measured kernel gas from results/kernels.json (anvil --network monad) and
combines it with published or artifact parameters. It writes results/estimates.json
and results/estimates.md.

Every figure falls into one of three kinds:
  measured  - a kernels.json value (execution gas per operation on anvil --network monad)
  reported  - taken from a paper table or an official artifact, cited inline
  estimated - derived here; each lower bound states which costs it leaves out

Workload: 20 Keccak-f[1600] permutations in the Experiment 13 register-file AIR,
441 columns x 2^13 rows, 770 constraints of degree 4.

Monad charge per transaction (gas_limit billing):
    21,000 + max(4 * tokens + execution, 10 * tokens)    (EIP-7623)
Kill gate #1 is evaluated as given in the brief:
    21,000 + 10 * tokens + execution > 5,000,000, or proof > 75 KB including ZK.
1 KB = 1024 bytes, as in docs/RESEARCH.md ("100 KB nonzero = 4.12M gas floor").
"""

from __future__ import annotations

import json
import math
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
RESULTS = HERE.parent / "results"

KB = 1024
GATE_GAS = 5_000_000
GATE_BYTES = 75 * KB
MARGINS = (1.0, 1.5, 2.0)
TOKENS_PER_BYTE = (255 * 4 + 1) / 256  # uniformly random proof bytes


def monad_gas(nbytes: float, execution: float) -> dict:
    tokens = nbytes * TOKENS_PER_BYTE
    standard = 4 * tokens + execution
    floor = 10 * tokens
    return {
        "bytes": round(nbytes),
        "execution": round(execution),
        "floor_total": round(21_000 + floor),
        "gate_floor_plus_exec": round(21_000 + floor + execution),
        "charge_max": round(21_000 + max(standard, floor)),
        "floor_binds": floor >= standard,
    }


def load_kernels() -> dict:
    data = json.loads((RESULTS / "kernels.json").read_text())
    m = data["measured"]
    sc = m["sumcheck_round"]
    return {
        "fp128_op": m["zq_mulmod_p128_unrolled"]["per_op"],
        "ext4_mul": m["ext4_q32_mul"]["per_op"],
        "ext4_add": m["ext4_q32_add"]["per_op"],
        "ext4_mul_base": m["ext4_q32_mul_base"]["per_op"],
        "scan_fp32": m["setup_scan"]["fp32_d128"]["per_coeff"],
        "scan_fp128": m["setup_scan"]["fp128_d128"]["per_coeff"],
        "sc_fp128": {int(k.split("_d")[1]): v["per_op"] for k, v in sc.items() if k.startswith("fp128")},
        "sc_ext4": {int(k.split("_d")[1]): v["per_op"] for k, v in sc.items() if k.startswith("ext4q32")},
    }


# Opcode floors (estimated): Prague/Monad opcode prices, no loop or stack overhead, lazy reduction
# everywhere, no rejection test. Not achievable as written; they only bound the cost from below.
KECCAK64 = 30 + 6 * 2 + 3  # KECCAK256 over seed||counter (64 bytes) + MSTORE of the counter
FLOOR = {
    # per setup coefficient: one 32-byte Keccak output shared by 256/k lanes, SHR+AND per lane,
    # then MLOAD weight + MUL (fp32 SWAR) or MULMOD (fp128) + ADD
    "scan_fp32": KECCAK64 / 8 + 6 + (3 + 5 + 3),
    "scan_fp128": KECCAK64 / 2 + 6 + (3 + 8 + 3),
    # PIOP constraint arithmetic at the out-of-domain point
    "fp128": {"mul": 11, "mul_const": 11, "add": 6},
    "ext4": {"mul": 100, "mul_const": 8, "add": 6},
}

# Keccak PIOP (AIR zerocheck over the Experiment 13 register-file layout; op counts reported
# by Experiment 13's results on research/exp13-keccak-air).
COLS, LOG_ROWS = 441, 13
OPS = {"mul": 3544, "mul_const": 2139, "add": 7661}
ELT = 16  # fp128 element or F_{q^4} element with q < 2^32
ZEROCHECK_DEG = 5  # degree-4 constraints times eq
BATCH_ROUNDS = math.ceil(math.log2(COLS * (1 << LOG_ROWS)))  # 22: one batched opening claim
# ZK for the PIOP (estimate): one extra coefficient per sumcheck round, a mask commitment and one
# authentication path (ePrint 2026/391 Construction 6.3 as implemented in Plonky3 sumcheck/src/zk).
PIOP_ZK_BYTES = (LOG_ROWS + BATCH_ROUNDS) * ELT + 32 + 20 * 32

TIERS = ("floor", "lb_measured", "estimate")


def piop(field: str, k: dict, tier: str) -> dict:
    evals = COLS if tier != "estimate" else 2 * COLS
    elements = evals + LOG_ROWS * ZEROCHECK_DEG + BATCH_ROUNDS * 2 + 2
    if field == "fp128":
        sc = LOG_ROWS * k["sc_fp128"][5] + BATCH_ROUNDS * k["sc_fp128"][2]
        meas = {"mul": k["fp128_op"], "mul_const": k["fp128_op"], "add": k["fp128_op"]}
    else:
        sc = LOG_ROWS * k["sc_ext4"][5] + BATCH_ROUNDS * k["sc_ext4"][2]
        meas = {"mul": k["ext4_mul"], "mul_const": k["ext4_mul_base"], "add": k["ext4_add"]}
    ops = FLOOR[field] if tier == "floor" else meas
    constraint = sum(OPS[o] * ops[o] for o in OPS)
    batch = evals * (ops["mul"] + ops["add"])  # fold the opened values into one claim
    absorb = evals * ELT / 32 * 6 + (LOG_ROWS + BATCH_ROUNDS) * 100
    return {
        "evals": evals,
        "elements": elements,
        "bytes": elements * ELT,
        "constraint": round(constraint),
        "sumchecks": round(sc),
        "exec": round(constraint + batch + sc + absorb),
    }


def schemes(k: dict) -> list[dict]:
    return [
        {
            "name": "Akita fp32 (q = 2^32-99, E = F_q^4)",
            "field": "ext4",
            "zk": "none",
            # paper Table 5 p.117 (N = 2^22, 128-bit SIS target)
            "pcs_bytes_lb": 57.7 * 1000,
            # catalog @8512fec, fp32_dense final=20:1;precommitted=20:1 (two 2^20 polynomials, fewer
            # elements than our 3.6M; sized for 169-bit quantum core-SVP)
            "pcs_bytes_est": 69_557,
            # root-fold scan: natural length > padded capacity / 2; fp32_dense final=20:1 (one 2^20 poly)
            "scan_lb": 131_072 // 2,
            # padded root-fold capacity of the two-polynomial row; later folds not counted
            "scan_est": 262_144,
            "scan_floor": FLOOR["scan_fp32"],
            "scan_meas": k["scan_fp32"],
            "other_est": 6 * 20 * k["sc_ext4"][3],  # ~6 folds x ~20 rounds of degree-3 sumcheck over E
        },
        {
            "name": "Akita fp128 (q = 2^128 - 2^32 + 22537)",
            "field": "fp128",
            "zk": "none",
            "pcs_bytes_lb": 61.7 * 1000,  # paper Table 16 p.178, N = 2^20
            "pcs_bytes_est": 75_632,  # catalog @8512fec fp128_dense_recursive final=22:1
            "scan_lb": 524_288 // 2,  # first_direct_setup_capacity / 2 of that row
            "scan_est": 524_288,
            "scan_floor": FLOOR["scan_fp128"],
            "scan_meas": k["scan_fp128"],
            "other_est": 7 * 22 * k["sc_fp128"][3],
        },
        {
            "name": "Hachi (q = 2^32-99, E = F_q^4), Greyhound/LaBRADOR tail",
            "field": "ext4",
            "zk": "none",
            # p.28 estimate at N = 2^30 (LaBRADOR tail ~43 KB); nothing reported below 2^26
            "pcs_bytes_lb": 55.1 * 1000,
            "pcs_bytes_est": 55.1 * 1000,
            "scan_lb": 196_608,  # A, B, D coefficients to expand at N = 2^16 (paper's parameter rules)
            "scan_est": 786_432,  # at N = 2^20; LaBRADOR verifier not counted
            "scan_floor": FLOOR["scan_fp32"],
            "scan_meas": k["scan_fp32"],
            "other_est": 0,
        },
        {
            "name": "Greyhound (q ~ 2^32, d = 64), LaBRADOR",
            "field": "ext4",
            "zk": "sketched only",
            "pcs_bytes_lb": 46 * KB,  # smallest reported N = 2^26, without ZK
            "pcs_bytes_est": 46 * KB + 768,  # + 3 R_q elements of Greyhound-side ZK (pp. 27-28)
            "scan_lb": 1_040_000,  # A, B, D at N = 2^16
            "scan_est": 4_060_000,  # at N = 2^20; LaBRADOR verifier not counted
            "scan_floor": FLOOR["scan_fp32"],
            "scan_meas": k["scan_fp32"],
            "other_est": 0,
        },
        {
            "name": "Jindo (~256-bit q), with hiding",
            "field": "fp128",
            "zk": "computational",
            "pcs_bytes_lb": 315 * KB,  # Table 1, N = 2^14 (smallest)
            "pcs_bytes_est": 1207 * KB,  # Table 1, N = 2^20 (ours is larger)
            "scan_lb": 0,
            "scan_est": 0,
            "scan_floor": 0,
            "scan_meas": 0,
            "other_est": 0,
        },
        {
            "name": "Serval (88-128-bit q)",
            "field": "fp128",
            "zk": "none",
            "pcs_bytes_lb": 259.16 * KB,  # Table 4 'Opt.', L = 2^10 (estimate)
            "pcs_bytes_est": 1.97 * KB * KB,  # Table 4 'Opt.', L = 2^22
            "scan_lb": 0,
            "scan_est": 0,
            "scan_floor": 0,
            "scan_meas": 0,
            "other_est": 0,
        },
    ]


def evaluate(k: dict) -> dict:
    piops = {f: {t: piop(f, k, t) for t in TIERS} for f in ("fp128", "ext4")}
    out = []
    for s in schemes(k):
        tiers = {}
        for t in TIERS:
            p = piops[s["field"]][t]
            if t == "estimate":
                nbytes = s["pcs_bytes_est"] + p["bytes"] + PIOP_ZK_BYTES
                scan = s["scan_est"] * s["scan_meas"]
                ex = p["exec"] + scan + s["other_est"]
            else:
                nbytes = s["pcs_bytes_lb"] + p["bytes"]
                scan = s["scan_lb"] * (s["scan_floor"] if t == "floor" else s["scan_meas"])
                ex = p["exec"] + scan
            margins = MARGINS if t == "estimate" else (1.0,)
            tiers[t] = {f"x{m}": monad_gas(nbytes, ex * m) for m in margins}
            tiers[t]["scan_exec"] = round(scan)
            tiers[t]["piop_exec"] = p["exec"]
            g = tiers[t]["x1.0"]
            tiers[t]["kill"] = {
                "bytes_over_75KB": g["bytes"] > GATE_BYTES,
                "gas_over_5M": g["gate_floor_plus_exec"] > GATE_GAS,
            }
        out.append({"scheme": s["name"], "zk": s["zk"], "tiers": tiers})
    return {
        "about": __doc__.strip().splitlines()[0],
        "kernels": k,
        "opcode_floors": FLOOR,
        "piop": piops,
        "piop_zk_bytes_est": PIOP_ZK_BYTES,
        "schemes": out,
    }


def fmt_kb(b: float) -> str:
    return f"{b / KB:.1f}"


def fmt_m(g: float) -> str:
    return f"{g / 1e6:.2f}"


def markdown(r: dict) -> str:
    lines = [
        "| Scheme | ZK | Tier | Proof KB | Execution, M gas | Gate value `21k + 10·tokens + exec`, M gas | Charge `21k + max(4·tokens + exec, 10·tokens)`, M gas | Gate #1 |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | --- |",
    ]
    names = {"floor": "opcode floor", "lb_measured": "lower-bound counts, measured kernels", "estimate": "estimate (×1 / ×1.5 / ×2)"}
    for s in r["schemes"]:
        for t in TIERS:
            tt = s["tiers"][t]
            g = tt["x1.0"]
            kill = [w for w, v in (("bytes", tt["kill"]["bytes_over_75KB"]), ("gas", tt["kill"]["gas_over_5M"])) if v]
            verdict = f"kill ({' + '.join(kill)})" if kill else "under"
            if t == "estimate":
                ex = " / ".join(fmt_m(tt[f"x{m}"]["execution"]) for m in MARGINS)
                gate = " / ".join(fmt_m(tt[f"x{m}"]["gate_floor_plus_exec"]) for m in MARGINS)
                ch = " / ".join(fmt_m(tt[f"x{m}"]["charge_max"]) for m in MARGINS)
            else:
                ex, gate, ch = fmt_m(g["execution"]), fmt_m(g["gate_floor_plus_exec"]), fmt_m(g["charge_max"])
            lines.append(
                f"| {s['scheme'] if t == 'floor' else ''} | {s['zk'] if t == 'floor' else ''} | {names[t]} "
                f"| {fmt_kb(g['bytes'])} | {ex} | {gate} | {ch} | {verdict} |"
            )
    lines += [
        "",
        "| Keccak PIOP field | Tier | Opened values | Field elements | KB | Constraint eval, gas | Sumchecks, gas | Total execution, gas |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for f, label in (("fp128", "128-bit prime"), ("ext4", "F_{q^4}, q = 2^32-99")):
        for t in TIERS:
            p = r["piop"][f][t]
            lines.append(
                f"| {label} | {names[t].split(' (')[0]} | {p['evals']} | {p['elements']} | {fmt_kb(p['bytes'])} "
                f"| {p['constraint']:,} | {p['sumchecks']:,} | {p['exec']:,} |"
            )
    return "\n".join(lines) + "\n"


def main() -> None:
    r = evaluate(load_kernels())
    (RESULTS / "estimates.json").write_text(json.dumps(r, indent=1) + "\n")
    md = markdown(r)
    (RESULTS / "estimates.md").write_text(md)
    print(md)


if __name__ == "__main__":
    main()
