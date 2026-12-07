#!/usr/bin/env python3
"""Edge cases of the canonical range check, on local Monad.

  python3 boundary.py [--out results/boundary.json]

measure.py checks that every element re-encoded as x + p is rejected, and
that random canonical inputs are accepted. This adds the edges: in every
coefficient position, p - 1 must be accepted and p and the all-ones
encoding must be rejected. It uses the `load` kernel (extension elements)
and the `leaf16` kernel (base-field elements), with n = 1.
GF(2^128) is skipped: every 16-byte string is canonical.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "harness"))

import evm  # noqa: E402
import gen_kernels as G  # noqa: E402
import measure as M  # noqa: E402
from fields import FIELDS, BinaryField, ExtField  # noqa: E402

LOAD, LEAF = 7, 12


def cases(f):
    """(kernel id, kernel name, byte offset, width, value, must accept)."""
    L = G.Layout(f)
    out = []
    if isinstance(f, ExtField):
        cb, p = f.coeff_bytes, f.p
        slots = [(LOAD, "load", L.RING + i * cb) for i in range(f.d)]
        slots += [(LEAF, "leaf16", L.LF + j * cb) for j in (0, 15)]
    else:
        cb, p = f.elem_bytes, f.p
        slots = [(LOAD, "load", L.RING)] + [(LEAF, "leaf16", L.LF + j * cb) for j in (0, 15)]
    for kid, name, off in slots:
        out += [(kid, name, off, cb, p - 1, True), (kid, name, off, cb, p, False),
                (kid, name, off, cb, 2 ** (8 * cb) - 1, False)]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(HERE, "results", "boundary.json"))
    args = ap.parse_args()
    report, bad = {}, 0
    with evm.local_node("monad") as node:
        for f in FIELDS:
            if isinstance(f, BinaryField):
                continue
            initcode = M.compile_yul(os.path.join(G.OUT, f"{f.name}.yul"))
            addr = node.deploy(initcode)["contract_address"]
            rows = []
            for kid, name, off, width, value, accept in cases(f):
                data = bytearray(M.build(f, kid, name, 1, 7, expect=False)[0])
                data[off:off + width] = value.to_bytes(width, "big")
                ok = node.call_ok(addr, bytes(data))
                rows.append({"kernel": name, "offset": off, "value": hex(value), "accepted": ok, "expected": accept})
                bad += ok != accept
            report[f.name] = {"cases": len(rows), "wrong": sum(r["accepted"] != r["expected"] for r in rows), "rows": rows}
            print(f"  {f.name:8} {len(rows):3} edge cases, {report[f.name]['wrong']} wrong")
    with open(args.out, "w") as fh:
        json.dump(report, fh, indent=1)
        fh.write("\n")
    if bad:
        raise SystemExit(f"{bad} edge cases wrong")


if __name__ == "__main__":
    main()
