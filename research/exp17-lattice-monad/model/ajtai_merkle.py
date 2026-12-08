#!/usr/bin/env python3
"""Smallest Ajtai (M-SIS) compression node h(x, y) = A [G^-1(x); G^-1(y)] mod q for a lattice
Merkle tree, and the membership witness it implies.

A node is N = n d ceil(log2 q / w) digits of w bits (w = 1: binary). Compressing two children
(2N digits) to one is collision resistant if M-SIS with l_inf bound 2^w - 1 on 2N columns and
n d rows is hard; we use beta_2 = (2^w - 1) sqrt(2N) (exact for a full-support worst case, so
security is not over-estimated). Targets: quantum core-SVP >= 100 / 128 bits (0.265 b).
A depth-L binary path then has 2 N L digits (child and sibling per level) = 2 N L w bits.
"""
from __future__ import annotations

import json
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import coresvp  # noqa: E402

D_RING = (16, 32, 64, 128, 256)
LOGQ = tuple(range(6, 33))


def node(lam: int, cost: float, w: int = 1) -> dict:
    need = math.ceil(lam / cost)
    best = None
    for d in D_RING:
        for lq in LOGQ:
            q = (1 << lq) - 1
            digits = math.ceil(lq / w)
            for n in range(1, 64):
                N = n * d * digits
                b = coresvp.sis_l2_blocksize(n * d, 2 * N, q, ((1 << w) - 1) * math.sqrt(2 * N))
                if b >= need:
                    cand = {"d": d, "log2q": lq, "rank": n, "w": w, "node_digits": N, "node_bits": N * w,
                            "matrix_coeffs": n * d * (2 * N // d), "matrix_bytes_raw": n * d * (2 * N // d) * lq // 8,
                            "block": b, "classical": round(0.292 * b, 1), "quantum": round(0.265 * b, 1)}
                    if best is None or cand["node_bits"] < best["node_bits"]:
                        best = cand
                    break
    return best


def main() -> None:
    out = {}
    for lam in (100, 128):
        for w in (1, 2, 4):
            r = node(lam, coresvp.QUANTUM, w)
            r["path_bits_L32"] = 2 * r["node_bits"] * 32
            r["path_bits_L16_4ary"] = 4 * r["node_bits"] * 16
            out[f"q{lam}_w{w}"] = r
            print(lam, w, r)
    os.makedirs(os.path.join(os.path.dirname(__file__), "..", "results"), exist_ok=True)
    with open(os.path.join(os.path.dirname(__file__), "..", "results", "ajtai_merkle.json"), "w") as fh:
        json.dump(out, fh, indent=1)


if __name__ == "__main__":
    main()
