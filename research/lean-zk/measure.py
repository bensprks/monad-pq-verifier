#!/usr/bin/env python3
"""Real proofs at the sweep's frontier configurations: sizes against the model, and
native prover time.

    python3 measure.py [--proofs N] [--threads 8,1] [--budget within_10s_optimistic]

For every (design, profile) and for the baseline and lean variants, takes the
configuration the sweep picked, proves the proxy AIR with `lean-fri prove` (Plonky3
uni-stark + HidingFriPcs) or `lean-fri lean-prove` (LeanZK), verifies each proof,
and records its flat size and prover time.

Proof size does not depend on the grinding bits (a witness is one element), and
grinding is projected separately from measured browser hash rates, so the runs
grind 1 bit at every site: the measured time is the prover's other work.

The baseline prover has no lookup tree, so its proofs are compared with the model
for the same layout without one; LeanZK proofs carry the lookup stand-in.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lean_model as lm  # noqa: E402
import model10 as m10  # noqa: E402

OUT = os.path.join(HERE, "results", "measure.json")


def flat(count: dict) -> int:
    return count["element_bytes"] + 8 * count["words"]


def model_size(entry: dict, aux: int | None = None) -> dict:
    design = dict(m10.DESIGNS[entry["design"]])
    if aux is not None:
        design["aux"] = aux
    f = entry["fri"]
    lay = lm.layout(entry["variant"], design, entry["width"], entry["log_height"], entry["ext"], f["num_queries"])
    return lm.size(lay, entry["ext"], f["num_queries"], entry["log_lde"], f["fold_bits"], f["max_log_arity"], f["cap_height"])


def run(entry: dict, threads: int, proofs: int) -> dict:
    f = entry["fri"]
    design = m10.DESIGNS[entry["design"]]
    lean = entry["variant"].startswith("lean")
    log_deg = entry["log_height"] + (0 if lean else 1)
    args = [
        lm.PROVER,
        "lean-prove" if lean else "prove",
        "--log-height", entry["log_height"],
        "--width", entry["width"],
        "--degree", design["degree"],
        "--constraints", entry["width"],
        "--ext", entry["ext"],
        "--log-blowup", f["log_blowup"],
        "--queries", f["num_queries"],
        "--pow", 1, "--side-pow", 1, "--commit-pow", 1,
        "--arity", f["max_log_arity"],
        "--final-log", log_deg - f["fold_bits"],
        "--cap", f["cap_height"],
        "--proofs", proofs,
    ]
    if lean:
        args += ["--aux", design["aux"]]
    env = dict(os.environ, RAYON_NUM_THREADS=str(threads))
    out = subprocess.run([str(a) for a in args], capture_output=True, text=True, env=env, check=True).stdout
    return json.loads(out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--proofs", type=int, default=3)
    ap.add_argument("--threads", default="8,1")
    ap.add_argument("--budget", default="avg_15s,cheapest_avg_15s", help="comma-separated sweep keys")
    ap.add_argument("--profile", default=None, help="only this profile (100 or 128)")
    ap.add_argument("--out", default=OUT)
    a = ap.parse_args()
    threads = [int(t) for t in a.threads.split(",")]
    data = json.load(open(lm.OUT))
    budgets = a.budget.split(",")
    picks = [c for c in data["best"] if c["key"][0] in budgets and c["variant"] in ("baseline", "lean")
             and (a.profile is None or c["profile"] == a.profile)]
    results, done = [], {}
    for c in picks:
        same = (c["variant"], c["design"], c["profile"], c["log_height"], json.dumps(c["fri"], sort_keys=True))
        if same in done:
            results.append(dict(done[same], key=c["key"]))
            continue
        aux = m10.DESIGNS[c["design"]]["aux"]
        rec = {"key": c["key"], "variant": c["variant"], "design": c["design"], "profile": c["profile"], "ext": c["ext"],
               "log_height": c["log_height"], "width": c["width"], "fri": c["fri"],
               "model_bytes": c["size"]["bytes"], "committed_elements": c["size"]["committed_elements"],
               "projection": c["projection"], "gas": c.get("gas"), "runs": {}}
        if c["variant"] == "baseline" and aux:
            rec["model_bytes_without_lookup"] = round(model_size(c, aux=0)["bytes"])
        for t in threads:
            out = run(c, t, a.proofs)
            proofs = out["proofs"]
            assert all(p["verified"] for p in proofs), (c["key"], [p.get("verify_error") for p in proofs])
            r = {
                "flat_bytes": [flat(p["whole"]) for p in proofs],
                "postcard_bytes": [p["postcard_bytes"] for p in proofs],
                "prove_ms": [p["prove_ms"] for p in proofs],
                "peak_rss_bytes": out.get("peak_rss_bytes"),
            }
            if "rejections" in out:
                r["rejections"] = out["rejections"]
                assert all(out["rejections"].values()), out["rejections"]
                r["timings_ms"] = [p["timings_ms"] for p in proofs]
                r["verify_ms"] = [p["verify_ms"] for p in proofs]
                r["layout"] = out["layout"]
            rec["runs"][str(t)] = r
            print(f"{c['design']:20s} {c['profile']} {c['variant']:8s} {t}t "
                  f"bytes {sum(r['flat_bytes'])/len(r['flat_bytes'])/1000:7.1f} KB "
                  f"(model {rec.get('model_bytes_without_lookup', rec['model_bytes'])/1000:.1f}) "
                  f"prove {min(r['prove_ms']):8.0f} ms (avg device model {c['projection']['avg_device_s']:.1f} s)  rss {(r['peak_rss_bytes'] or 0)/2**30:.2f} GiB", flush=True)
        results.append(rec)
        done[same] = rec
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w") as f:
        json.dump({"budget": a.budget, "threads": threads, "proofs": a.proofs, "results": results}, f, indent=1)
    print(f"wrote {a.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
