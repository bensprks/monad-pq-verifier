#!/usr/bin/env python3
"""Experiment 12's browser picks as Experiment 15 jobs (configs.json).

Source: `research-archive-exp12:research/lean-zk/results/wasm.json` (the `avg_15s` and
`cheapest_avg_15s` sweeps, 100- and 128-bit profiles, baseline and LeanZK layouts), with the
designs' constraint degree and lookup columns from Experiment 12's `model10.DESIGNS`.

Each pick appears with its real grinding (`pow`) and with the 1-bit grinding Experiment 12
measured (`pow1`).

usage: git show research-archive-exp12:research/lean-zk/results/wasm.json > wasm.json
       python3 -I configs.py wasm.json > ../configs.json
"""

import json
import sys

DESIGNS = {
    "state-floor": {"degree": 2, "aux": 0},
    "keccak-air-reshaped": {"degree": 3, "aux": 2},
    "zisk-narrow": {"degree": 3, "aux": 2},
}


def main() -> None:
    src = json.load(open(sys.argv[1]))
    out = []
    for r in src["results"]:
        budget, variant, design, profile = r["key"]
        lean = variant == "lean"
        f = r["fri"]
        log_deg = r["log_height"] + (0 if lean else 1)
        d = DESIGNS[design]
        for grind in ("pow", "pow1"):
            bits = (lambda b: b) if grind == "pow" else (lambda b: 1)
            out.append({
                "name": f"{budget}/{variant}/{design}/{profile}/{grind}",
                "layout": "lean" if lean else "hiding",
                "shape": {
                    "log_height": r["log_height"],
                    "width": r["width"],
                    "preprocessed_width": 0,
                    "degree": d["degree"],
                    "constraints": r["width"],
                },
                "fri": {
                    "log_blowup": f["log_blowup"],
                    "num_queries": f["num_queries"],
                    "pow_bits": bits(f["pow_bits"]),
                    "side_pow_bits": bits(f["side_pow_bits"]),
                    "commit_pow_bits": bits(f["commit_pow_bits"]),
                    "max_log_arity": f["max_log_arity"],
                    "log_final_poly_len": log_deg - f["fold_bits"],
                    "cap_height": f["cap_height"],
                },
                "aux": d["aux"] if lean else 0,
                "exp12": {
                    "wasm_1t_prove_ms": r["runs"]["1"]["prove_ms"],
                    "wasm_1t_peak_bytes": r["runs"]["1"]["peak_rss_bytes"],
                    "postcard_bytes": r["runs"]["1"]["postcard_bytes"],
                    "projected_grinding_hashes": r["projection"]["grinding_hashes"],
                    "projected_avg_device_s": r["projection"]["avg_device_s"],
                },
            })
    json.dump(out, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
