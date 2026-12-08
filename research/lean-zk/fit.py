#!/usr/bin/env python3
"""Fits the prover cost model to real proofs, and checks it on proofs it was not fitted to.

    python3 fit.py results/calibration_native.json results/calibration_wasm.json \
                   [--check results/measure.json results/wasm.json]

Each input is `measure.py` output (native runs at 8 and 1 threads, or wasm32 runs under
V8 at 1 thread). For every configuration it rebuilds the committed layout with
lean_model.py and fits, by least squares through the origin,

    peak memory      = a · committed elements + b · Merkle-tree rows
    1-thread V8 time = c · committed elements + d · Merkle-tree rows

(tree rows: each tree's LDE height, summed over trees). Runs grind 1 bit, so the time is
the prover's other work; grinding is projected separately from measured hash rates.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lean_model as lm  # noqa: E402
import model10 as m10  # noqa: E402


def lstsq2(rows: list[tuple[float, float, float]]) -> tuple[float, float]:
    """Least squares for y = a·x1 + b·x2."""
    s11 = sum(x1 * x1 for x1, _, _ in rows)
    s12 = sum(x1 * x2 for x1, x2, _ in rows)
    s22 = sum(x2 * x2 for _, x2, _ in rows)
    t1 = sum(x1 * y for x1, _, y in rows)
    t2 = sum(x2 * y for _, x2, y in rows)
    det = s11 * s22 - s12 * s12
    return (t1 * s22 - t2 * s12) / det, (s11 * t2 - s12 * t1) / det


def points(path: str) -> list[dict]:
    """(label, elements, tree rows, peak memory, 1-thread time) per distinct configuration."""
    out, seen = [], set()
    for r in json.load(open(path))["results"]:
        key = (r["design"], r["profile"], r["variant"], r["log_height"], json.dumps(r["fri"], sort_keys=True))
        if key in seen:
            continue
        seen.add(key)
        design = dict(m10.DESIGNS[r["design"]])
        if r["variant"] == "baseline":
            design["aux"] = 0  # the baseline prover commits no lookup tree
        f = r["fri"]
        ext = r.get("ext", 5)
        lay = lm.layout(r["variant"], design, r["width"], r["log_height"], ext, f["num_queries"])
        log_lde = lay["log_degree"] + f["log_blowup"]
        sz = lm.size(lay, ext, f["num_queries"], log_lde, f["fold_bits"], f["max_log_arity"], f["cap_height"])
        runs = r["runs"]
        if not runs:
            continue
        one = runs.get("1")
        out.append({
            "label": f"{r['design']} {r['profile']} {r['variant']} 2^{r['log_height']} 1/{2 ** f['log_blowup']}",
            "elements": sz["committed_elements"],
            "rows": sz["tree_rows"],
            "memory": max(run["peak_rss_bytes"] for run in runs.values()),
            "time": min(one["prove_ms"]) / 1e3 if one else None,
        })
    return out


def report(name: str, pts: list[dict], field: str, a: float, b: float, unit: float, fmt: str) -> None:
    errs = []
    for p in pts:
        if p[field] is None:
            continue
        pred = a * p["elements"] + b * p["rows"]
        errs.append(pred / p[field] - 1)
        print(f"    {p['label']:52s} {p[field] / unit:{fmt}} -> {pred / unit:{fmt}}  ({100 * errs[-1]:+.1f}%)")
    print(f"  {name}: worst error {100 * max(abs(e) for e in errs):.1f}% over {len(errs)} configurations")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("native")
    ap.add_argument("wasm")
    ap.add_argument("--check", nargs=2, metavar=("NATIVE", "WASM"))
    a = ap.parse_args()
    native, wasm = points(a.native), points(a.wasm)
    ma, mb = lstsq2([(p["elements"], p["rows"], p["memory"]) for p in native])
    ta, tb = lstsq2([(p["elements"], p["rows"], p["time"]) for p in wasm if p["time"]])
    print(f"memory = {ma:.2f} B/element + {mb:.1f} B/tree row   (lean_model: {lm.MEM_PER_ELEMENT}, {lm.MEM_PER_TREE_ROW})")
    print(f"V8 1t  = {ta * 1e9:.1f} ns/element + {tb * 1e9:.0f} ns/tree row   "
          f"(lean_model: {lm.NS_PER_ELEMENT * 1e9:.1f}, {lm.NS_PER_TREE_ROW * 1e9:.0f})")
    print("\nfit, native peak memory (GiB):")
    report("memory", native, "memory", ma, mb, 2**30, "5.2f")
    print("\nfit, wasm32 V8 1-thread time (s):")
    report("time", wasm, "time", ta, tb, 1, "5.1f")
    if a.check:
        cn, cw = points(a.check[0]), points(a.check[1])
        print("\ncheck, native peak memory (GiB):")
        report("memory", cn, "memory", ma, mb, 2**30, "5.2f")
        print("\ncheck, wasm32 linear memory (GiB):")
        report("memory", cw, "memory", ma, mb, 2**30, "5.2f")
        print("\ncheck, wasm32 V8 1-thread time (s):")
        report("time", cw, "time", ta, tb, 1, "5.1f")


if __name__ == "__main__":
    main()
