#!/usr/bin/env python3
"""The result tables in docs/LEANZK.md and docs/RESEARCH.md, from the raw results.

    python3 report.py [results/]
"""

from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lean_model as lm  # noqa: E402
import model10 as m10  # noqa: E402

DESIGNS = ["keccak-air-reshaped", "zisk-narrow", "state-floor"]
PROFILES = ["128", "100"]
VARIANTS = ["baseline", "lean", "lean-d25"]
LABEL = {"baseline": "HidingFriPcs", "lean": "LeanZK", "lean-d25": "LeanZK, 25-byte digests"}


def load(results: str, name: str):
    path = os.path.join(results, name)
    return json.load(open(path)) if os.path.exists(path) else None


def pct(new: float, old: float) -> str:
    return f"{100 * (new / old - 1):+.0f}%"


def frontier(sweep: dict, key: str, metric) -> None:
    rows = {tuple(c["key"]): c for c in sweep["best"]}
    print("| Design | Profile | " + " | ".join(LABEL[v] for v in VARIANTS) + " |")
    print("|---|---|" + "---:|" * len(VARIANTS))
    for d in DESIGNS:
        for p in PROFILES:
            base = rows.get((key, "baseline", d, p))
            cells = []
            for v in VARIANTS:
                c = rows.get((key, v, d, p))
                if not c:
                    cells.append("—")
                    continue
                val, text = metric(c)
                cells.append(text if v == "baseline" else f"{text} ({pct(val, metric(base)[0])})")
            print(f"| `{d}` | {p} | " + " | ".join(cells) + " |")


def ablation(sweep: dict, key: str) -> None:
    """Each step of the layout on its own, smallest proof per step."""
    steps = ["baseline", "salt-per-leaf", "one-mask", "lean", "lean-next", "lean-d25"]
    rows = {tuple(c["key"]): c for c in sweep["best"]}
    print("| Design | Profile | " + " | ".join(f"`{v}`" for v in steps) + " |")
    print("|---|---|" + "---:|" * len(steps))
    for d in DESIGNS:
        for p in PROFILES:
            cells = []
            for v in steps:
                c = rows.get((key, v, d, p))
                cells.append(f"{c['size']['bytes'] / 1000:.1f} KB" if c else "—")
            print(f"| `{d}` | {p} | " + " | ".join(cells) + " |")


def measured(native: dict, wasm: dict, key: str) -> None:
    """Measured proofs. HidingFriPcs proxy proofs commit no lookup tree, so they are compared
    with the model without one (and their prover time and memory are slightly low).
    † marks proofs over 10 s on the average device (within the 15 s budget)."""
    nat = {(tuple(r["key"]), r["variant"]): r for r in native["results"]}
    print("| Design | Profile | Layout | Proof (measured / model) | V8, 1 thread | Average device | WASM memory | Native, 8 threads |")
    print("|---|---|---|---:|---:|---:|---:|---:|")
    for r in wasm["results"]:
        if r["key"][0] != key:
            continue
        n = nat[(tuple(r["key"]), r["variant"])]
        flat = n["runs"]["8"]["flat_bytes"]
        model = n.get("model_bytes_without_lookup", n["model_bytes"])
        v8 = min(r["runs"]["1"]["prove_ms"]) / 1e3
        grind = r["projection"]["grinding_hashes"] / m10.HASHES_1T
        avg = (v8 + grind) / lm.AVG_SPEEDUP
        print(f"| `{r['design']}` | {r['profile']} | {LABEL[r['variant']]} | {sum(flat) / len(flat) / 1000:.1f} / {model / 1000:.1f} KB "
              f"| {v8:.1f} s | {avg:.1f} s{' †' if avg > 10 else ''} | {r['runs']['1']['peak_rss_bytes'] / 2**30:.2f} GiB "
              f"| {min(n['runs']['8']['prove_ms']) / 1e3:.1f} s |")


def gas(bench: list, key: str) -> None:
    rows = {(r["key"][0], r["design"], r["profile"], r["variant"]): r for r in bench}
    print("| Design | Profile | Layout | PCS calldata | PCS verification gas | Execution | Mutations rejected |")
    print("|---|---|---|---:|---:|---:|---:|")
    for d in DESIGNS:
        for p in PROFILES:
            base = rows.get((key, d, p, "baseline"))
            for v in VARIANTS:
                r = rows.get((key, d, p, v))
                if not r:
                    continue
                m = r["monad"]
                g = m["gas_used_max"]
                rel = "" if v == "baseline" or not base else f" ({pct(g, base['monad']['gas_used_max'])})"
                print(f"| `{d}` | {p} | {LABEL[v]} | {m['bytes_max'] / 1000:.1f} KB | {g / 1e6:.2f}M{rel} "
                      f"| {m['execution_gas_max'] / 1e6:.2f}M | {m['mutations']['rejected']}/{m['mutations']['tried']} |")


def same_config(bench: list, same: list) -> None:
    """25-byte digests at the FRI parameters of the 32-byte pick."""
    full = {(r["key"][0], r["design"], r["profile"], r["variant"]): r for r in bench}
    print("| Design | Layout | 32-byte digests | 25-byte digests | Calldata | Gas |")
    print("|---|---|---:|---:|---:|---:|")
    for d in DESIGNS:
        for v in ["baseline", "lean"]:
            r = next((x for x in same if x["design"] == d and x["variant"] == f"{v}-d25-same"), None)
            if not r:
                continue
            f = full[(r["key"][0], d, r["profile"], v)]["monad"]
            m = r["monad"]
            print(f"| `{d}` | {LABEL[v]} | {f['bytes_max'] / 1000:.1f} KB, {f['gas_used_max'] / 1e6:.2f}M "
                  f"| {m['bytes_max'] / 1000:.1f} KB, {m['gas_used_max'] / 1e6:.2f}M "
                  f"| {pct(m['bytes_max'], f['bytes_max'])} | {pct(m['gas_used_max'], f['gas_used_max'])} |")


def main() -> None:
    results = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "results")
    sweep = load(results, "lean_model.json")
    print("## Smallest proof within 15 s on an average device (model)\n")
    frontier(sweep, "avg_15s", lambda c: (c["size"]["bytes"], f"{c['size']['bytes'] / 1000:.1f} KB"))
    print("\n## Smallest proof within 15 s on an average device, fold arity at most 8 (model)\n")
    frontier(sweep, "avg_15s_a8", lambda c: (c["size"]["bytes"], f"{c['size']['bytes'] / 1000:.1f} KB"))
    print("\n## Layout steps, smallest proof within 15 s on an average device, fold arity at most 8 (model)\n")
    ablation(sweep, "avg_15s_a8")
    print("\n## Lowest estimated withdrawal gas within 15 s on an average device (model)\n")
    frontier(sweep, "cheapest_avg_15s",
             lambda c: (c["gas"]["withdrawal_kernels"][1], f"{c['gas']['withdrawal_kernels'][1] / 1e6:.2f}M, {c['size']['bytes'] / 1000:.0f} KB"))
    native, wasm = load(results, "measure.json"), load(results, "wasm.json")
    if native and wasm:
        for key in ["avg_15s", "cheapest_avg_15s"]:
            print(f"\n## Measured proofs, {key}\n")
            measured(native, wasm, key)
    bench = load(results, "gas.json")
    if bench:
        for key in ["cheapest_avg_15s", "avg_15s_a8"]:
            print(f"\n## Monad gas, {key}\n")
            gas(bench, key)
        same = load(results, "gas_same_config.json")
        if same:
            print("\n## 25-byte digests at the same FRI parameters, cheapest_avg_15s, 100-bit\n")
            same_config(bench, same)


if __name__ == "__main__":
    main()
