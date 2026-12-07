#!/usr/bin/env python3
"""Measure the calldata floor of Plonky3's hiding proofs on local Monad.

There is no EVM verifier for hiding WHIR, so this measures the least a verifier transaction must
pay: the proof sent as calldata to a contract that stops at once (`--runtime-hex 00`). On Monad
that transaction is charged the calldata floor, 21,000 + 10 per zero byte + 40 per non-zero byte.

For each field and profile at the smallest and largest witness size, the configuration with the
smallest hiding calldata in results/plonky3.json is proved 20 times from fresh OS randomness, and
the harness measures every proof. results/onchain.json keeps the range over the 20, and next to it
the upper bound `analyse.py` uses for estimated proofs (every byte priced as non-zero).

    python3 -I scripts/onchain.py --bin PATH [--n 20]
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import analyse  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(os.path.dirname(HERE))


def headline(records: list[dict]) -> list[dict]:
    """Smallest measured hiding calldata per field, profile and size (2^16 and 2^22)."""
    best: dict[tuple, dict] = {}
    for r in records:
        if r["k"] not in (16, 22):
            continue
        key = (r["field"], r["profile"], r["k"])
        if key not in best or r["hiding_calldata"] < best[key]["hiding_calldata"]:
            best[key] = r
    return [best[k] for k in sorted(best)]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bin", required=True, help="the built hiding-whir binary")
    ap.add_argument("--n", type=int, default=20)
    ap.add_argument("--out", default=os.path.join(HERE, "results", "onchain.json"))
    a = ap.parse_args()
    records = analyse.read_summary(os.path.join(HERE, "results", "plonky3.json"))

    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for r in headline(records):
            cmd = [a.bin, "--field", r["field"], "--k", str(r["k"]), "--lir", str(r["lir"]), "--ff", "4",
                   "--pow", str(r["pow_budget"]), "--profile", str(r["profile"]),
                   "--masks", f"{r['ell_zk']}:{r['mask_lir']}", "--n", str(a.n), "--calldata-dir", tmp]
            subprocess.run(cmd, check=True, capture_output=True)
            label = f"{r['field']}_k{r['k']}_lir{r['lir']}_ff4_pow{r['pow_budget']}_p{r['profile']}_l{r['ell_zk']}_m{r['mask_lir']}"
            report = subprocess.run(
                [sys.executable, "-I", os.path.join(REPO, "harness", "measure_onchain.py"), "--runtime-hex", "00",
                 "--calldata-dir", os.path.join(tmp, label), "--network", "monad"],
                check=True, capture_output=True, text=True,
            ).stdout
            res = json.loads(report)["results"][0]
            proofs = res["proofs"]
            assert all(p["verification"]["floor_binds"] for p in proofs)
            rows.append({
                "config": label,
                "field": r["field"], "k": r["k"], "lir": r["lir"], "profile": r["profile"],
                "ell_zk": r["ell_zk"], "mask_lir": r["mask_lir"],
                "plain_calldata": r["plain_calldata"],
                "hardfork": res["node"]["hardfork"],
                "proofs_measured": len(proofs),
                "calldata_bytes_min": min(p["calldata"]["bytes"] for p in proofs),
                "calldata_bytes_max": max(p["calldata"]["bytes"] for p in proofs),
                "zero_bytes_max": max(p["calldata"]["zero_bytes"] for p in proofs),
                "charged_gas_min": res["gas_spread"]["gas_used_min"],
                "charged_gas_max": res["gas_spread"]["charged_gas_max"],
                "gas_spread": res["gas_spread"]["spread"],
                "floor_upper_bound_max": max(analyse.floor_estimate(p["calldata"]["bytes"]) for p in proofs),
            })
            print(f"{label}: done", file=sys.stderr)
    with open(a.out, "w") as f:
        json.dump(rows, f, indent=1)
        f.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
