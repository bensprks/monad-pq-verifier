#!/usr/bin/env python3
"""Experiment 06: estimate what a SmallWood+ verifier would cost on Monad.

Every number here is an estimate built from published figures, not a measurement.
README.md explains each assumption; each constant below names its source.

  python3 -I estimate.py                               # print the README tables
  python3 -I estimate.py --out results/estimate.json   # also write the summary
"""

from __future__ import annotations

import argparse
import json
import math

# ePrint 2026/2880, abstract: "18 KB and 63 KB to prove 1 and 100 Keccak
# permutations". KB is read as 1,000 bytes; 1,024 would add 2.4%.
SIZE_ANCHORS = ((1, 18_000), (100, 63_000))

# docs/charter.md, decision 7: about 20 permutations for one membership path in
# a depth-16 4-ary tree; the curated-set variant adds a second path of 16.
WORKLOADS = (("qp-withdraw-v0", 20), ("qp-withdraw-v0, curated-set variant", 36))

# Monad transaction pricing (docs/metrics.md, experiment 01).
TX_BASE = 21_000
FLOOR_GAS = {"zero": 10, "nonzero": 40}      # EIP-7623 floor
STANDARD_GAS = {"zero": 4, "nonzero": 16}
NONZERO_SHARE = 255 / 256                    # proof bytes look uniformly random
KILL_GAS = 6_000_000

# Experiment 02 (pull request #6 at 86ccde8, results/kernels.json): execution gas
# of one multiplication, including the stack work a verifier's loop pays.
BINARY, PRIME = "GF(2^128)", "254- or 191-bit prime"
MUL_GAS = {BINARY: 641.75, PRIME: 20.75}

# Keccak-f[1600] (FIPS 202): 24 rounds on a 1,600-bit state. Chi has one AND per
# state bit per round; theta's column parities are 5 x 64 = 320 bits.
ROUNDS, STATE, PARITY = 24, 1600, 320
# Over a prime field every two-input XOR is also a product (a + b - 2ab): theta has
# 3,200 XORs per round and chi 1,600, besides chi's 1,600 ANDs. A theta output, the
# XOR of 11 bits, then has degree 11, and a quadratic layer at most doubles the
# degree, so theta alone takes 4 layers.
PRIME_PRODUCTS, PRIME_LAYERS = 3200 + 1600 + 1600, 4

# SHA-256 (FIPS 180-4): 64 rounds on a 256-bit state. Per round, Ch and Maj need at
# least 32 ANDs each, and seven 32-bit additions need at least 31 carry ANDs each.
SHA_ROUNDS, SHA_STATE, SHA_ANDS = 64, 256, 32 + 32 + 7 * 31


def eq_muls(width: int, per_entry: int) -> int:
    """Multiplications to bind an EQ table over a layer of `width` wires.

    Building the table for 2^k entries costs 2^k - 1 products when each pair is
    finished with a subtraction (per_entry = 1), or twice that when both halves are
    multiplied, as `bindeq` in the Longfellow draft is written (per_entry = 2)."""
    return per_entry * ((1 << (width - 1).bit_length()) - 1)


def gkr_floor() -> int:
    """Fewest multiplications to evaluate one permutation's wiring in GKR.

    One layer per round, three EQ tables (output, left, right) built with the
    subtraction trick, and one multiplication per chi product. XOR terms, the
    second output claim and every other verifier step are left out."""
    return ROUNDS * (3 * eq_muls(STATE, 1) + STATE)


def gkr_longfellow() -> int:
    """The same, laid out as a generic layered circuit in the Longfellow style.

    Three layers per round: theta's column parities with a copy of the state,
    theta's update (3 terms per bit), then rho, pi, chi and iota (3 terms per bit).
    Four EQ tables per layer (two output claims, left, right) bound as the draft's
    `bindeq` does, and one multiplication per quad term."""
    terms = (PARITY * 5 + STATE) + STATE * 3 + STATE * 3
    return ROUNDS * (3 * 4 * eq_muls(STATE + PARITY, 2) + terms)


def gkr_prime_floor() -> int:
    """gkr_floor() for a Keccak circuit over a prime field: PRIME_LAYERS layers per
    round, three EQ tables each, and one multiplication per product."""
    return ROUNDS * (PRIME_LAYERS * 3 * eq_muls(STATE, 1) + PRIME_PRODUCTS)


def r1cs_floor() -> int:
    """Fewest multiplications to evaluate A, B and C of one permutation's R1CS.

    One constraint per chi AND, an EQ table over the constraints, and one
    multiplication per nonzero entry with one entry per matrix per constraint."""
    constraints = ROUNDS * STATE
    return eq_muls(constraints, 1) + 3 * constraints


def sha256_floor() -> int:
    """GKR wiring floor for one SHA-256 compression, as gkr_floor() for Keccak."""
    return SHA_ROUNDS * (3 * eq_muls(SHA_STATE, 1) + SHA_ANDS)


def proof_bytes(n: int) -> dict[str, float]:
    """Proof size at n permutations, by three curves through the two anchors."""
    (n1, s1), (n2, s2) = SIZE_ANCHORS
    k = math.log(s2 / s1) / math.log(n2 / n1)
    b = (s2 - s1) / (math.sqrt(n2) - math.sqrt(n1))
    return {
        "linear": s1 + (s2 - s1) * (n - n1) / (n2 - n1),
        "a + b·√n": s1 + b * (math.sqrt(n) - math.sqrt(n1)),
        "power law": s1 * (n / n1) ** k,
    }


def calldata_gas(nbytes: float) -> tuple[float, float]:
    """(EIP-7623 floor including the 21,000 base, standard calldata gas)."""
    nz = nbytes * NONZERO_SHARE
    z = nbytes - nz
    floor = TX_BASE + FLOOR_GAS["zero"] * z + FLOOR_GAS["nonzero"] * nz
    standard = STANDARD_GAS["zero"] * z + STANDARD_GAS["nonzero"] * nz
    return floor, standard


def charged_gas(nbytes: float, execution: float) -> float:
    """What Monad charges: the larger of the floor and base + standard + execution."""
    floor, standard = calldata_gas(nbytes)
    return max(floor, TX_BASE + standard + execution)


def estimate() -> dict:
    sizes = {name: {m: round(v) for m, v in proof_bytes(n).items()}
             for name, n in WORKLOADS}
    qp_name, qp_n = WORKLOADS[0]
    qp_bytes = proof_bytes(qp_n)["a + b·√n"]
    floor, standard = calldata_gas(qp_bytes)
    scenarios = (
        ("GKR wiring, floor", BINARY, gkr_floor()),
        ("GKR wiring, Longfellow-style layout", BINARY, gkr_longfellow()),
        ("R1CS matrices, floor", BINARY, r1cs_floor()),
        ("GKR wiring, floor, prime-field circuit", PRIME, gkr_prime_floor()),
    )
    verifier = []
    for scenario, field, muls in scenarios:
        execution = muls * MUL_GAS[field]
        charged = charged_gas(qp_bytes, execution)
        verifier.append({
            "scenario": scenario, "field": field, "multiplications": muls,
            "execution_gas": round(execution), "charged_gas": round(charged),
            "times_kill_gas": round(charged / KILL_GAS, 1),
        })
    budget = KILL_GAS - TX_BASE - standard
    sha = sha256_floor()
    return {
        "status": "estimate",
        "kill_gas": KILL_GAS,
        "proof_bytes": sizes,
        "qp_calldata": {"workload": qp_name, "proof_bytes": round(qp_bytes),
                        "floor_gas": round(floor), "standard_gas": round(standard)},
        "verifier": verifier,
        "max_gas_per_mul_for_floor_to_fit": round(budget / gkr_floor(), 1),
        "passport_sha256_floor": {"multiplications": sha,
                                  "execution_gas": round(sha * MUL_GAS[BINARY]),
                                  "field": BINARY},
        "inputs": {
            "size_anchors": SIZE_ANCHORS, "workloads": WORKLOADS,
            "mul_gas": MUL_GAS, "nonzero_share": NONZERO_SHARE,
            "keccak": {"rounds": ROUNDS, "state_bits": STATE, "parity_bits": PARITY,
                       "prime_products_per_round": PRIME_PRODUCTS,
                       "prime_layers_per_round": PRIME_LAYERS},
            "sha256": {"rounds": SHA_ROUNDS, "state_bits": SHA_STATE,
                       "ands_per_round": SHA_ANDS},
        },
    }


def tables(r: dict) -> str:
    out = ["Proof size, extrapolated from the abstract's 1- and 100-permutation figures:", "",
           "| Workload | Linear | a + b·√n | Power law |", "|---|---:|---:|---:|"]
    for (name, n), row in zip(WORKLOADS, r["proof_bytes"].values()):
        cells = " | ".join(f"{row[m] / 1000:.1f} KB" for m in ("linear", "a + b·√n", "power law"))
        out.append(f"| {name} ({n} permutations) | {cells} |")
    c = r["qp_calldata"]
    out += ["", f"Calldata at {c['proof_bytes'] / 1000:.1f} KB: floor {c['floor_gas']:,} gas, "
            f"standard {c['standard_gas']:,} gas.", "",
            "Verifier multiplications for one Keccak-f permutation's wiring (shared by all 20), "
            "and the transaction they imply:", "",
            "| Scenario | Field | Multiplications | Execution gas | Charged gas | × 6M |",
            "|---|---|---:|---:|---:|---:|"]
    for v in r["verifier"]:
        out.append(f"| {v['scenario']} | {v['field']} | {v['multiplications']:,} | "
                   f"{v['execution_gas']:,} | {v['charged_gas']:,} | {v['times_kill_gas']} |")
    s = r["passport_sha256_floor"]
    out += ["", f"For the binary floor to fit in 6M gas, one multiplication would have to cost "
            f"at most {r['max_gas_per_mul_for_floor_to_fit']} gas.",
            f"Passport: one SHA-256 compression's wiring floor is {s['multiplications']:,} "
            f"{s['field']} multiplications, {s['execution_gas']:,} gas."]
    return "\n".join(out)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", help="write the summary as JSON to this path")
    args = ap.parse_args()
    r = estimate()
    if args.out:
        with open(args.out, "w") as f:
            json.dump(r, f, indent=1, ensure_ascii=False)
            f.write("\n")
    print(tables(r))


if __name__ == "__main__":
    main()
