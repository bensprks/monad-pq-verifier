#!/usr/bin/env python3
"""Run the prover over the experiment's grid and keep every raw report.

For each field, witness size, initial rate and profile, `hiding-whir` builds the plain schedule,
proves one plain and one hiding opening per mask setting (each checked by Plonky3's verifier),
and prints one JSON line. The lines go to results/raw/sweep.jsonl, which git ignores;
`analyse.py` reduces them to the committed summaries.

    python3 -I scripts/sweep.py --bin PATH [--fields kb5,kb8,gl3] [--k 16,18,20,22]
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# ell_zk 3 and 4 at mask rates 1/2 ... 1/64, and Plonky3's benchmark masks (ell_zk 16) at the
# same rates, so the default (16, rate 1/32) sits inside the grid.
MASKS = [(ell, m) for ell in (3, 4, 16) for m in (1, 2, 3, 4, 5, 6)]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bin", required=True, help="the built hiding-whir binary")
    ap.add_argument("--fields", default="kb5,kb8,gl3")
    ap.add_argument("--k", default="16,18,20,22")
    ap.add_argument("--lir", default="2,3,4,5")
    ap.add_argument("--profiles", default="100,128")
    ap.add_argument("--pow", type=int, default=24)
    ap.add_argument("--out", default=os.path.join(HERE, "results", "raw", "sweep.jsonl"))
    a = ap.parse_args()

    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    masks = ",".join(f"{ell}:{m}" for ell, m in MASKS)
    grid = [
        (field, k, lir, profile)
        for field in a.fields.split(",")
        for k in map(int, a.k.split(","))
        for lir in map(int, a.lir.split(","))
        for profile in map(int, a.profiles.split(","))
    ]
    with open(a.out, "w") as out:
        for i, (field, k, lir, profile) in enumerate(grid):
            cmd = [a.bin, "--field", field, "--k", str(k), "--lir", str(lir), "--ff", "4",
                   "--pow", str(a.pow), "--profile", str(profile), "--masks", masks]
            line = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout.strip()
            row = json.loads(line)
            out.write(line + "\n")
            out.flush()
            ok = sum(1 for h in row.get("hiding", []) if h.get("feasible"))
            print(f"[{i + 1}/{len(grid)}] {field} k{k} lir{lir} p{profile}: "
                  f"{'plain ok' if row.get('feasible') else 'infeasible'}, hiding {ok}/{len(MASKS)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
