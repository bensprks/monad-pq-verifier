#!/usr/bin/env python3
"""Print the result tables (Markdown) from results/prove.json and results/grind.csv.

    python3 -I scripts/report.py > results/tables.md
"""

import csv
import json
import os
import statistics

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(HERE, "results")
GiB, MiB = 2**30, 2**20
TARGET_S = 10.0


def mem(b):
    if b is None:
        return "–"
    return f"{b / GiB:.2f} GiB" if b >= GiB else f"{b / MiB:.0f} MiB"


def sec(ms):
    return "–" if ms is None else f"{ms / 1e3:.2f} s"


def pick(rows, **kw):
    out = [r for r in rows if all(r.get(k) == v for k, v in kw.items())]
    return out[0] if len(out) == 1 else None


def default_stream(r):
    return r["prover"] == "stock" or (r["log_block"] is None and r["keep_level"] == 6)


def main() -> None:
    rows = json.load(open(os.path.join(RESULTS, "prove.json")))
    gpath = os.path.join(RESULTS, "grind.csv")
    grind = list(csv.DictReader(open(gpath))) if os.path.exists(gpath) else []
    platforms = sorted({r["platform"] for r in rows})
    native = next(p for p in platforms if p.startswith("native"))

    print(f"## Stock vs streaming, real grinding ({native}; median of 3)\n")
    print(f"`†` misses the {TARGET_S:.0f} s target on this machine. Peak memory is peak RSS.\n")
    print("| Pick | Stock time | Stock peak | Streaming time | Streaming peak | Identical proofs | Exp12 projected (avg device) |")
    print("|---|---:|---:|---:|---:|:---:|---:|")
    names = sorted({r["name"] for r in rows if r["platform"] == native and r["real_grinding"] and r["name"].count("/") == 4})
    for name in names:
        a = pick(rows, platform=native, name=name, prover="stock")
        b = pick(rows, platform=native, name=name, prover="stream", log_block=None, keep_level=6)
        if not (a and b):
            continue
        dag = "†" if (b["prove_ms_median"] or 0) > TARGET_S * 1e3 else ""
        proj = b["exp12_projected_avg_device_s"]
        print(f"| `{name}` | {sec(a['prove_ms_median'])} | {mem(a['peak_memory_bytes'])} | {sec(b['prove_ms_median'])}{dag} | "
              f"{mem(b['peak_memory_bytes'])} | {'yes' if a['identical_to_all_runs_of_job'] and b['identical_to_all_runs_of_job'] else 'NO'} | "
              f"{'' if proj is None else f'{proj:.1f} s (projected)'} |")

    print("\n## Stock vs streaming, 1-bit grinding (Experiment 12's measured setting)\n")
    print("| Pick | Platform | Stock time | Stock peak | Streaming time | Streaming peak | Exp12 wasm 1-thread (measured) |")
    print("|---|---|---:|---:|---:|---:|---:|")
    for name in sorted({r["name"] for r in rows if not r["real_grinding"] and r["name"].count("/") == 4}):
        for p in platforms:
            a = pick(rows, platform=p, name=name, prover="stock")
            b = pick(rows, platform=p, name=name, prover="stream", log_block=None, keep_level=6)
            if not (a or b):
                continue
            ref = (a or b)
            print(f"| `{name}` | {p} | {sec(a and a['prove_ms_median'])} | {mem(a and a['peak_memory_bytes'])} | "
                  f"{sec(b and b['prove_ms_median'])} | {mem(b and b['peak_memory_bytes'])} | "
                  f"{sec(ref['exp12_wasm_1t_prove_ms'])}, {mem(ref['exp12_wasm_1t_peak_bytes'])} |")

    print(f"\n## Time–memory trade-off (streaming, 1-bit grinding, {native})\n")
    print("`keep` is the lowest Merkle digest level kept; `block` is log2 of the leaves computed at once (default: the polynomial's length).\n")
    print("| Pick | Setting | Time | Peak RSS | Peak heap |")
    print("|---|---|---:|---:|---:|")
    for name in sorted({r["name"].rsplit("/", 1)[0] for r in rows if r["name"].count("/") == 5}):
        sub = [r for r in rows if r["platform"] == native and r["name"].startswith(name + "/")]
        sub.sort(key=lambda r: (r["log_block"] is not None, r["log_block"] or 0, r["keep_level"]))
        stock = pick(rows, platform=native, name=name, prover="stock")
        if stock:
            print(f"| `{name}` | stock | {sec(stock['prove_ms_median'])} | {mem(stock['peak_memory_bytes'])} | {mem(stock['peak_heap_bytes'])} |")
        for r in sub:
            setting = f"block {r['log_block'] if r['log_block'] is not None else 'default'}, keep {r['keep_level']}"
            print(f"| `{name}` | {setting} | {sec(r['prove_ms_median'])} | {mem(r['peak_memory_bytes'])} | {mem(r['peak_heap_bytes'])} |")

    print("\n## Grinding (measured; effective rate a prover sees)\n")
    print("| Platform | Build | Threads | Rate | Expected 2^24 | Expected 2^26 |")
    print("|---|---|---:|---:|---:|---:|")
    groups = {}
    for g in grind:
        groups.setdefault((g["platform"], g["build"], g["threads"]), []).append(float(g["hashes_per_s"]))
    for (p, b, t), rates in sorted(groups.items()):
        r = statistics.median(rates)
        print(f"| {p} | {b} | {t} | {r / 1e6:.2f} MH/s | {2**24 / r:.2f} s | {2**26 / r:.2f} s |")


if __name__ == "__main__":
    main()
