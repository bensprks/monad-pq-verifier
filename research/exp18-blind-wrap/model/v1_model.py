#!/usr/bin/env python3
"""What a wrapping layer must recompute: the work of verifying one STARK proof, counted in the
units a recursive circuit pays for.

`verifier_work(stark)` counts, for a Plonky3 uni-STARK proof over KoalaBear^5 with FRI (arity <= 8):

- hash permutations: Merkle leaf hashing (sponge over the opened row), Merkle compressions
  (deduplicated across queries, as Plonky3's verifier recomputes each distinct node once),
  Fiat-Shamir transcript absorption and squeezes, proof-of-work checks;
- extension-field operations: out-of-domain constraint evaluation (op count of the AIR),
  DEEP quotient terms (one base x EF5 multiply-add per opened column per point), FRI folds,
  final-polynomial evaluation.

Hash = Keccak-256 (rate 136 bytes, 4-byte field elements) or Poseidon2-KoalaBear-16 (rate 8 field
elements, 8-element digests, one permutation per 2-to-1 compression).

ESTIMATES: these are exact for the counted structure (expected deduplicated Merkle nodes for
uniform queries) but leave out control flow and byte/limb packing glue; `measure_v1` on the box
counts the same quantities by instrumenting Plonky3's own verifier.
"""

from __future__ import annotations

import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fri_model import arities, expected_hashes, fri_queries  # noqa: E402

KECCAK_RATE = 136
P2_RATE = 8
RANDOM_CODEWORDS = 5
SALT_ELEMS = 5


def keccak_perms(nbytes: int) -> int:
    return nbytes // KECCAK_RATE + 1


def p2_perms(nelems: int) -> int:
    return max(1, math.ceil(nelems / P2_RATE))


def leaf_perms(hash_name: str, elems: int) -> int:
    return keccak_perms(4 * elems) if hash_name == "keccak" else p2_perms(elems)


def verifier_work(s: dict) -> dict:
    """s: {width, log_rows, quotient_chunks, constraint_ops, log_blowup, queries, hiding, hash,
           log_final, max_log_arity, extra_trees: [(width, points)], grinding_sites}"""
    hiding = s["hiding"]
    h = s["log_rows"] + (1 if hiding else 0) + s["log_blowup"]
    q = s["queries"]
    rc = RANDOM_CODEWORDS if hiding else 0
    salt = s.get("salt_elems", SALT_ELEMS) if hiding else 0  # input-tree leaves
    fri_salt = s.get("fri_salt_elems", SALT_ELEMS) if hiding else 0
    trees = [(s["width"], 2)] + list(s.get("extra_trees", [])) + [(5 * s["quotient_chunks"], 1)]
    if hiding:
        trees = [(5, 1)] + trees  # HidingFriPcs randomizer commitment
    hn = s["hash"]
    perms = {"leaf": 0.0, "merkle": 0.0, "transcript": 0.0, "pow": 0.0}
    for w, _ in trees:
        perms["leaf"] += q * leaf_perms(hn, w + rc + salt)
        perms["merkle"] += expected_hashes(q, h)
    ar = arities(s["log_rows"] + (1 if hiding else 0), s.get("log_final", 3), s.get("max_log_arity", 3))
    cur = h
    for a in ar:
        cur -= a
        perms["leaf"] += q * leaf_perms(hn, 5 * 2 ** a + fri_salt)
        perms["merkle"] += expected_hashes(q, cur)
    claims = sum(p * (w + rc) for w, p in trees)  # EF5 values absorbed
    absorbed_elems = 5 * claims + 8 * (len(trees) + len(ar)) + 5 * 2 ** s.get("log_final", 3)
    squeezes = 5 + len(ar) + q  # alpha, zeta, ..., one per fold, one index per query
    if hn == "keccak":
        perms["transcript"] = keccak_perms(4 * absorbed_elems) + squeezes / 8 * 2
    else:
        perms["transcript"] = p2_perms(absorbed_elems) + squeezes / 8
    perms["pow"] = s.get("grinding_sites", 3)
    total = sum(perms.values())
    deep = q * sum(p * (w + rc) for w, p in trees)
    folds = q * sum(32 if a == 3 else (12 if a == 2 else 4) for a in ar)
    final = q * 2 ** s.get("log_final", 3)
    ef5 = {"ood_constraints": s["constraint_ops"], "deep": deep, "fri_folds": folds, "final_poly": final,
           "index_bits": q * h}
    return {"hash": hn, "perms": perms, "perms_total": total, "ef5_ops": ef5,
            "ef5_ops_total": sum(v for k, v in ef5.items() if k != "index_bits"), "lde_log": h,
            "queries": q, "fri_arities": ar}


# Layer-2 cells per unit of verifier work (ESTIMATES, see README).
KECCAK_AIR_CELLS = 441 * 384  # exp13 register-file: 16 rows/round x 24 rounds, 441 columns
POSEIDON2_AIR_CELLS = 164  # Plonky3 poseidon2-air, KoalaBear width 16, x^3, 8 full + 20 partial: 1 row
EF5_CHIP_CELLS = 20  # a row per op: two EF5 inputs, an EF5 output, selector, bus terms
GLUE = 1.15  # byte/limb packing and bus routing around the hash table


def circuit_cells(work: dict) -> dict:
    per = KECCAK_AIR_CELLS if work["hash"] == "keccak" else POSEIDON2_AIR_CELLS
    hash_cells = GLUE * work["perms_total"] * per
    ef5_cells = EF5_CHIP_CELLS * (work["ef5_ops_total"] + work["ef5_ops"]["index_bits"] / 5)
    return {"hash_cells": hash_cells, "ef5_cells": ef5_cells, "total": hash_cells + ef5_cells,
            "log2_total": math.log2(hash_cells + ef5_cells)}


REGISTER_FILE = {"width": 441, "log_rows": 13, "quotient_chunks": 8, "constraint_ops": 13344, "degree": 4}


def layer1(log_blowup: int, grind: int, lam: int = 101, hiding: bool = True, salt_elems: int = SALT_ELEMS) -> dict:
    q = fri_queries(lam, log_blowup, grind)
    s = dict(REGISTER_FILE, log_blowup=log_blowup, queries=q, hiding=hiding, hash="keccak", log_final=3,
             max_log_arity=3, grinding_sites=3, salt_elems=salt_elems)
    return s


if __name__ == "__main__":
    for lam in (101, 129):
        for b in (1, 2, 3, 4, 5, 6):
            for g in (0, 20, 30):
                s = layer1(b, g, lam)
                w = verifier_work(s)
                c = circuit_cells(w)
                print(f"L1 lam{lam} b{b} g{g}: Q={w['queries']:3d} keccak-f={w['perms_total']:7.0f} "
                      f"(leaf {w['perms']['leaf']:.0f}, merkle {w['perms']['merkle']:.0f}, fs {w['perms']['transcript']:.0f}) "
                      f"ef5={w['ef5_ops_total']:7.0f} cells=2^{c['log2_total']:.2f}")
