#!/usr/bin/env python3
"""Write web/presets.json: the benchmark page's suites, from configs.json and, when present,
the native provers' proof digests (results/native-digests.json) so the page can check that
the browser's proofs are byte-identical to the native ones.

usage: python3 -I scripts/presets.py   (from research/exp15-browser-ram)
"""

import json
import os

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def job(cfg: dict, prover: str, verify: bool = False) -> dict:
    j = {k: cfg[k] for k in ("name", "layout", "shape", "fri", "aux")}
    j.update({"prover": prover, "seed": 0, "verify": verify})
    return j


def prove(cfg: dict, prover: str, digests: dict, verify: bool = False) -> dict:
    j = job(cfg, prover, verify)
    item = {"kind": "prove", "label": cfg["name"], "job": j}
    if cfg["name"] in digests:
        item["expected_digest"] = digests[cfg["name"]]
    return item


def main() -> None:
    configs = {c["name"]: c for c in json.load(open(os.path.join(HERE, "configs.json")))}
    dpath = os.path.join(HERE, "results", "native-digests.json")
    digests = json.load(open(dpath)) if os.path.exists(dpath) else {}
    smoke_shapes = {
        "smoke/lean": {"layout": "lean", "aux": 2, "shape": {"log_height": 10, "width": 8, "preprocessed_width": 0, "degree": 3, "constraints": 8}},
        "smoke/hiding": {"layout": "hiding", "aux": 0, "shape": {"log_height": 9, "width": 8, "preprocessed_width": 0, "degree": 3, "constraints": 8}},
    }
    smoke_fri = {"log_blowup": 3, "num_queries": 16, "pow_bits": 8, "side_pow_bits": 8, "commit_pow_bits": 4, "max_log_arity": 2, "log_final_poly_len": 2, "cap_height": 0}
    smoke = []
    for name, s in smoke_shapes.items():
        cfg = {"name": name, "fri": smoke_fri, **s}
        for p in ("stock", "stream"):
            smoke.append(prove(cfg, p, digests, verify=True))
    smoke.append({"kind": "grind", "label": "grind/16", "job": {"bits": 16, "trials": 8}})

    def picks(budget: str, variant: str, grind: str) -> list:
        return [c for n, c in configs.items() if n.startswith(f"{budget}/{variant}/") and n.endswith(f"/{grind}")]

    grind = [
        {"kind": "grind", "label": "grind/20 (1 thread)", "threads": 1, "job": {"bits": 20, "trials": 24}},
        {"kind": "grind", "label": "grind/22", "job": {"bits": 22, "trials": 24}},
    ]
    lean = picks("cheapest_avg_15s", "lean", "pow")
    suites = {
        "core": {
            "label": "Core: grinding rate + Exp12's cheapest LeanZK picks, streaming",
            "note": "Grinding at 1 thread and all threads, then Experiment 12's six cheapest LeanZK picks with their real grinding, streaming prover",
            "items": grind + [prove(c, "stream", digests) for c in lean],
        },
        "stock-vs-stream": {
            "label": "Stock vs streaming (Exp12's settings, 1-bit grinding)",
            "note": "The same six picks with 1-bit grinding as Experiment 12 measured them, stock prover then streaming; the stock prover needs 2.5-3.3 GiB and may crash a phone's tab",
            "items": [prove(c, p, digests) for c in picks("cheapest_avg_15s", "lean", "pow1") for p in ("stream", "stock")],
        },
        "baseline": {
            "label": "Exp12's cheapest uni-stark (HidingFriPcs) picks, streaming",
            "note": "Experiment 12's six cheapest baseline picks with real grinding, streaming prover",
            "items": [prove(c, "stream", digests) for c in picks("cheapest_avg_15s", "baseline", "pow")],
        },
        "all": {
            "label": "All 24 Exp12 picks, streaming",
            "note": "Every Experiment 12 browser pick (both budgets, both layouts, both profiles) with real grinding, streaming prover",
            "items": [prove(c, "stream", digests) for c in configs.values() if c["name"].endswith("/pow")],
        },
        "smoke": {
            "label": "Smoke test (seconds)",
            "note": "Two tiny proofs per prover, verified in the browser, and a short grind: checks the page works",
            "items": smoke,
        },
    }
    json.dump({"suites": suites}, open(os.path.join(HERE, "web", "presets.json"), "w"), indent=1)
    print(f"wrote web/presets.json ({sum(len(s['items']) for s in suites.values())} items, {len(digests)} digests)")


if __name__ == "__main__":
    main()
