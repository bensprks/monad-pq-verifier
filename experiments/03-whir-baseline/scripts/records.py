#!/usr/bin/env python3
"""Write experiment 03's result records (results/records/*.result.json).

A standalone opening is not a candidate design, so every record is a calibration. There is one
record for upstream's verifier as reproduced, and one for each witness size and profile: the
cheapest measured 32-byte-digest configuration within the 10 s browser target in Chromium with 8
threads (results/frontier.json, from report.py).
"""

from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
EXP = os.path.dirname(HERE)
RES = os.path.join(EXP, "results")
OUT = os.path.join(RES, "records")
sys.path.insert(0, HERE)

import security  # noqa: E402

FIELD = "KoalaBear, quintic extension X^5 + X^2 - 1 (|EF| ~ 2^155)"
QUANTUM_MODEL = ("QROM, Chiesa-Manohar-Spooner 2019 Thm 8.6(1) (BCS transform of a round-by-round sound IOP): "
                 "log2 t at which t^2 eps + t^3 / 2^d reaches 1, constants taken as 1 (docs/security.md); "
                 "with the constants of its proof, 6 (t^2 eps + 4 t^3 / 2^d), about 1.3 bits lower. See README, Security")
ASSUMPTIONS = [
    "Keccak-256 modelled as a random oracle (Merkle trees and Fiat-Shamir)",
    "Reed-Solomon proximity gaps and list decoding in the Johnson regime as proven in DKT26 (Plonky3 JohnsonBound)",
    "WHIR round-by-round soundness (ACFY24) with the error terms as itemised by Plonky3 p3-whir at 0d80373",
]


def quantum_bits(classical_bits: float, digest_bits: int) -> float:
    """CMS19 Thm 8.6(1) read as docs/security.md reads it: log2 of the query count t at which
    t^2 eps + t^3 / 2^d reaches 1, where eps = 2^-classical_bits is the round-by-round soundness
    error and d the digest length (scripts/security.py; README, Security)."""
    return round(security.quantum_bits(classical_bits, digest_bits), 1)


def write(name: str, rec: dict):
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, name + ".result.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")


def upstream():
    rows = json.load(open(os.path.join(RES, "upstream", "onchain.json")))
    mine = [r for r in rows if r.get("network") == "monad" and r.get("sibling_order") == "depth-first"]
    dep = next(r for r in mine if r["kind"] == "deployment")
    first = next(r for r in mine if r["kind"] == "proof" and r["proof"] == "seed-1")
    write("upstream-sol-whir-p3-k22", {
        "schema": "monad-pq-verifier/result/v1",
        "kind": "calibration",
        "experiment": "03-whir-baseline",
        "candidate": "sol-whir-p3 k22 jb100 ext5 lir4 ff4 (upstream, 20-byte digests)",
        "workload": "whir-open-2^22",
        "status": "measured",
        "zk": "none",
        "security": {
            "profile": None,
            "classical_bits_proven": 100,
            "quantum_bits": quantum_bits(100, 160),
            "quantum_model": QUANTUM_MODEL,
            "conjectures": [],
            "assumptions": ["Keccak-256 truncated to 160 bits modelled as a random oracle",
                            "upstream's Johnson-regime schedule (jb100) as stated, not re-derived here"],
            "field": FIELD,
            "hash": "Keccak-256, digests masked to 20 bytes",
            "digest_bytes": 20,
            "grinding_bits": 27,
        },
        "monad": {
            "proof_bytes": first["calldata_bytes"] - 4 - 32 * 3 - 30,
            "calldata_bytes": first["calldata_bytes"],
            "gas_used": first["gas_used"],
            "charged_gas": dep["charged_gas_max"],
            "execution_gas": first["execution_gas"],
            "gas_spread": dep["gas_spread"],
            "proofs_measured": dep["proofs"],
            "runtime_bytes": dep["runtime_bytes"],
            "deploy_gas": dep["deploy_gas"],
            "mutations": dep["mutations"],
            "noncanonical": "6423/6423",
        },
        "prover": [],
        "notes": ("Upstream's own figure, reproduced to the unit on Ethereum (2,972,399) and measured on Monad. "
                  "Only 3 valid proofs exist upstream (2 dense, 1 structured); the spread includes the structured one, "
                  "dense proofs alone differ by 7,737. 100 bits is the IOP's target as upstream's schedule states it (jb100), "
                  "not re-derived here. Its 160-bit digests cap binding, and so the Fiat-Shamir figure, at 80 bits, "
                  "which fails both profiles' digest requirement. "
                  "Proof-of-work witnesses are not range-checked (x + p fails only by changing the transcript). "
                  "proof_bytes is the blob (54,530 B) without selector, commitment and ABI framing."),
        "sources": ["results/upstream/onchain.json", "results/upstream/noncanonical_dfs.json"],
    })


def ours():
    path = os.path.join(RES, "frontier.json")
    if not os.path.exists(path):
        return
    sweep = {r["name"]: r for r in json.load(open(os.path.join(RES, "sweep.json")))}
    for row in json.load(open(path)):
        r = sweep[row["config"]]
        bits = r["union_bound_bits"]
        prof = str(r["profile"])
        prover = row.get("prover", [])
        write(f"whir-open-k{r['k']}-p{prof}", {
            "schema": "monad-pq-verifier/result/v1",
            "kind": "calibration",
            "experiment": "03-whir-baseline",
            "candidate": f"whir-kb5-{r['name']}",
            "workload": f"whir-open-2^{r['k']}",
            "status": "measured",
            "zk": "none",
            "security": {
                "profile": prof,
                "classical_bits_proven": bits,
                "quantum_bits": quantum_bits(bits, 256),
                "quantum_model": QUANTUM_MODEL,
                "conjectures": [],
                "assumptions": ASSUMPTIONS,
                "field": FIELD,
                "hash": "Keccak-256 (32-byte digests)",
                "digest_bytes": 32,
                "grinding_bits": max(r["grinding_bits"]) if r["grinding_bits"] else 0,
            },
            "monad": {
                "proof_bytes": r["calldata_bytes_max"] - 32,
                "calldata_bytes": r["calldata_bytes_max"],
                "gas_used": r["receipt_gas_max"],
                "charged_gas": r["charged_gas_max"],
                "execution_gas": r["execution_gas_median"],
                "gas_spread": r["receipt_gas_max"] - r["receipt_gas_min"],
                "proofs_measured": r["proofs"],
                "runtime_bytes": r["runtime_bytes"],
                "deploy_gas": r["deployment_gas"],
                "mutations": f"{r['mutations'][0]}/{r['mutations'][1]}",
                "noncanonical": f"{r['noncanonical'][0]}/{r['noncanonical'][1]}",
            },
            "prover": prover,
            "notes": " ".join(x for x in (fiat_shamir_note(bits), row.get("notes", ""), sampled_note(r)) if x),
            "sources": ["results/sweep.json", "results/frontier.json", "results/timing.json"],
        })


def fiat_shamir_note(bits: float) -> str:
    """The compiled argument's figure, which every record shows beside its profile (docs/security.md)."""
    return (f"Fiat-Shamir figure (docs/security.md): {security.classical_bits(bits, 256):.1f} classical bits, "
            "compiled with 256-bit digests.")


def sampled_note(r: dict) -> str:
    """Says so when x + p was tested on a sample rather than every field element (README, Method 3)."""
    tried = r["noncanonical"][1]
    if tried == r["field_elements"]:
        return ""
    return (f"x + p was tested on a seeded sample of {tried} of the proof's {r['field_elements']:,} field elements, "
            "covering every section and round; every element is tested on one configuration per verifier code path.")


if __name__ == "__main__":
    upstream()
    ours()
