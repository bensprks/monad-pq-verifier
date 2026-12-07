#!/usr/bin/env python3
"""Condense the harness reports on upstream's verifier into one record per line.

  summarize.py RAW_DIR OUT.json

RAW_DIR holds harness/measure_onchain.py's reports, onchain_dfs.json and onchain_bfs.json (one per
sibling order, each over both networks; run.sh writes them to results/raw/upstream/, which git
ignores). OUT gets the provenance, then per network and sibling order one record for the deployment
and the rejection checks, and one per proof.
"""

from __future__ import annotations

import json
import os
import sys

ORDERS = {"dfs": "depth-first", "bfs": "breadth-first"}
PROOFS = ("seed-1", "seed-2", "structured")  # the calldata files, in the sorted order measured


def summarize(raw: str) -> list[dict]:
    rows = []
    for order, order_name in ORDERS.items():
        with open(os.path.join(raw, f"onchain_{order}.json")) as f:
            report = json.load(f)
        if not rows:
            rows.append({"kind": "provenance", **report["provenance"]})
        for r in report["results"]:
            common = {"network": r["network"], "hardfork": r["node"]["hardfork"], "sibling_order": order_name}
            rows.append({"kind": "deployment", **common,
                         "runtime_bytes": r["deployment"]["runtime_bytes"], "deploy_gas": r["deployment"]["gas_used"],
                         "proofs": r["gas_spread"]["proofs"], "gas_spread": r["gas_spread"]["spread"],
                         "charged_gas_max": r["gas_spread"]["charged_gas_max"],
                         "mutations": f"{r['mutations']['rejected']}/{r['mutations']['tried']}"})
            for label, p in zip(PROOFS, r["proofs"]):
                v = p["verification"]
                rows.append({"kind": "proof", **common, "proof": label, "calldata_bytes": p["calldata"]["bytes"],
                             "floor_gas": p["calldata"]["floor_gas"], "gas_used": v["gas_used"],
                             "charged_gas": v["charged_gas"], "execution_gas": v["execution_gas"]})
    return rows


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    with open(sys.argv[2], "w") as f:
        f.write("[\n" + ",\n".join(json.dumps(r) for r in summarize(sys.argv[1])) + "\n]\n")
