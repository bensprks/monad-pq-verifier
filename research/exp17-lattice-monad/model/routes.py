#!/usr/bin/env python3
"""Experiment 17 route model: each lattice route against the bar, with the KRF lever applied.

Labels: "measured" numbers come from results/kernels_anvil_local.json (anvil --network monad,
deterministic gas). "estimate" rows combine measured kernels with operation counts; inputs taken
from the literature or from Experiment 16 (research/exp16-lattice-pcs @ bb11284,
results/estimates.json) are cited inline.
"""
from __future__ import annotations

import json
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(HERE, "..", "results")
sys.path.insert(0, HERE)

KB = 1024
TOKENS_PER_BYTE = (255 * 4 + 1) / 256  # uniformly random proof bytes (EIP-7623 tokens)
BAR = {"bytes": (55 * KB, 65 * KB), "gas": (3_500_000, 4_500_000)}


def charge(nbytes: float, execution: float) -> int:
    """Monad gas_limit charge: 21,000 + max(standard calldata + execution, EIP-7623 floor)."""
    tokens = nbytes * TOKENS_PER_BYTE
    return round(21_000 + max(4 * tokens + execution, 10 * tokens))


def krf_costs() -> dict:
    k = json.load(open(os.path.join(RES, "kernels_anvil_local.json")))
    fp = k["fingerprint"]["fp1_per_word_net"]
    load = k["rom_load"]["load_per_byte_slope"] * 32
    return {
        "per_word_incl_rom_load": fp + load,
        "per_coeff_fp32": (fp + load) / 4,  # 64-bit Kronecker slots (q < 2^32, sums < 2^63)
        "per_coeff_fp128": (fp + load) / 1.5,  # ~170-bit slots for 128-bit coefficients
        "rom_per_extra_128KiB": k["rom_load"]["load_per_extra_full_rom"],
        "proth": k["proth_prime"]["exec"],
        "ntt64": k["straight_line"]["ntt"]["64"]["per_ntt"],
        "schoolbook64": k["schoolbook_negacyclic_q32"]["64"]["per_product"],
        "modexp_ring_mul64": k["kronecker_modexp_ring_mul_k64"]["64"],
        "rowcheck_d64": k["fingerprint"]["rowcheck_per_ring_element_d64_k64"],
    }


# Experiment 16 tiers (research/exp16-lattice-pcs @ bb11284, results/estimates.json):
# bytes, PIOP execution, setup-scan coefficient count, other execution.
EXP16 = {
    "Akita fp32": {
        "slot": "fp32",
        "floor": (66_532, 624_005, 65_536, 0),
        "lb_measured": (66_532, 3_137_175, 65_536, 0),
        "estimate": (86_677, 3_378_402, 262_144, 6 * 20 * 4282.93),
    },
    "Akita fp128": {
        "slot": "fp128",
        "floor": (70_532, 159_500, 262_144, 0),
        "lb_measured": (70_532, 308_483, 262_144, 0),
        "estimate": (92_752, 326_233, 524_288, 7 * 22 * 0),  # fp128 sumcheck rounds counted below
    },
    "Hachi fp32 (LaBRADOR tail not counted)": {
        "slot": "fp32",
        "floor": (63_932, 624_005, 196_608, 0),
        "lb_measured": (63_932, 3_137_175, 196_608, 0),
        "estimate": (72_220, 3_378_402, 786_432, 0),
    },
}
KRF_QUOTIENT_BYTES = 4 * 586  # kappa = 4 batched rows; g: 64 lanes x 22 bits, h: 63 x 52 bits (d = 64, q ~ 2^32, m = 8, beta = 2^10)


def regate_exp16(c: dict) -> list[dict]:
    rows = []
    for name, s in EXP16.items():
        per = c["per_coeff_fp32"] if s["slot"] == "fp32" else c["per_coeff_fp128"]
        for tier in ("floor", "lb_measured", "estimate"):
            nbytes, piop, scan, other = s[tier]
            nbytes += KRF_QUOTIENT_BYTES
            ex = piop + scan * per + other + c["proth"]
            rows.append({
                "route": "A", "scheme": name, "tier": tier, "label": "estimate",
                "bytes": nbytes, "kb": round(nbytes / KB, 1), "scan_coeffs": scan,
                "scan_exec_krf": round(scan * per), "execution": round(ex),
                "charge": charge(nbytes, ex), "zk": "none",
            })
    return rows


def labrador_jl(witness_log2: int) -> dict:
    """LaBRADOR's verifier rebuilds the 256 x n JL projection (fresh per proof, so no ROM/KRF);
    lower bound of one gas per projection entry."""
    n = 1 << witness_log2
    entries = 256 * n
    return {"route": "B", "witness_log2": witness_log2, "jl_entries": entries,
            "exec_lower_bound": entries, "over_30M_tx_cap": entries > 30_000_000}


def native_pool() -> list[dict]:
    am = json.load(open(os.path.join(RES, "ajtai_merkle.json")))
    out = []
    for lam in (100, 128):
        node = am[f"q{lam}_w1"]
        for depth in (20, 32):
            bits_ = 2 * node["node_bits"] * depth
            # linear-size lattice ZK (LNP22 / ABDLOP style): ~18.5 proof bits per witness bit on top
            # of a ~13-20 KB base (Experiment 17 literature notes, route E)
            lo = 13 * KB + bits_ * 18 / 8
            hi = 20 * KB + bits_ * 19 / 8
            out.append({"route": "E", "lambda_q": lam, "depth": depth, "node_bits": node["node_bits"],
                        "witness_bits": bits_, "proof_kb_low": round(lo / KB, 1),
                        "proof_kb_high": round(hi / KB, 1), "label": "estimate"})
    return out


def main() -> None:
    c = krf_costs()
    res = {"krf_costs": c, "route_A_regate": regate_exp16(c),
           "route_B_jl": [labrador_jl(x) for x in (20, 21, 22)], "route_E": native_pool(),
           "bar": BAR}
    with open(os.path.join(RES, "routes.json"), "w") as fh:
        json.dump(res, fh, indent=1)
    print(json.dumps(c, indent=1))
    print("| Scheme | Tier | KB | Scan coeffs | Scan exec (KRF) | Execution | Charge |")
    print("|---|---|---:|---:|---:|---:|---:|")
    for r in res["route_A_regate"]:
        print(f"| {r['scheme']} | {r['tier']} | {r['kb']} | {r['scan_coeffs']:,} | {r['scan_exec_krf'] / 1e6:.2f}M |"
              f" {r['execution'] / 1e6:.2f}M | {r['charge'] / 1e6:.2f}M |")
    for r in res["route_B_jl"]:
        print(r)
    for r in res["route_E"]:
        print(r)


if __name__ == "__main__":
    main()
