#!/usr/bin/env python3
"""Print the result tables (Markdown) from results/prove.json and results/grind.csv.

    python3 -I scripts/report.py > results/tables.md

Every number is measured, except the column labelled as Experiment 12's projection.
"""

import csv
import json
import os
import statistics

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(HERE, "results")
GiB, MiB = 2**30, 2**20
TARGET_S = 10.0
BROWSERS = ["Chromium", "Firefox", "WebKit"]


def mem(b):
    if not b:
        return "–"
    return f"{b / GiB:.2f} GiB" if b >= GiB else f"{b / MiB:.0f} MiB"


def sec(ms, mark=False):
    if ms is None:
        return "–"
    return f"{ms / 1e3:.1f} s" + ("†" if mark and ms > TARGET_S * 1e3 else "")


def cell(r, mark=False):
    """`time, memory` of one row, or why there is none."""
    if not r:
        return "–"
    if r["prove_ms_median"] is None:
        return "failed: " + ", ".join(r["failed"]) if r.get("failed") else "–"
    return f"{sec(r['prove_ms_median'], mark)}, {mem(r['peak_memory_bytes'])}"


def short(name):
    return name.split("/", 1)[1] if name.startswith(("avg_15s/", "cheapest_avg_15s/")) else name


class Rows:
    def __init__(self, rows):
        self.rows = rows

    def platform(self, key):
        """The one platform whose name contains `key`."""
        ps = sorted({r["platform"] for r in self.rows if key in r["platform"]})
        return ps[0] if ps else None

    def get(self, platform, name, prover, default_streaming=True):
        for r in self.rows:
            if r["platform"] == platform and r["name"] == name and r["prover"] == prover:
                if prover == "stock" or not default_streaming or (r["log_block"] is None and r["keep_level"] == 6):
                    return r
        return None

    def names(self, platform, pred=lambda n: True):
        return sorted({r["name"] for r in self.rows if r["platform"] == platform and pred(r["name"])})


def table(header, aligns, lines, title=None, intro=None):
    """Print a table, with its heading and intro, unless it has no rows."""
    if not lines:
        return
    if title:
        print(f"## {title}\n")
    if intro:
        print(intro + "\n")
    print("| " + " | ".join(header) + " |")
    print("|" + "|".join(aligns) + "|")
    for line in lines:
        print("| " + " | ".join(line) + " |")
    print()


def main() -> None:
    R = Rows(json.load(open(os.path.join(RESULTS, "prove.json"))))
    gpath = os.path.join(RESULTS, "grind.csv")
    grind = list(csv.DictReader(open(gpath))) if os.path.exists(gpath) else []
    native = R.platform("native x86-64, 4 cores")
    v8 = R.platform("V8")
    heap = R.platform("heap-counting")
    browsers = [(b, R.platform(f"headless {b}")) for b in BROWSERS]
    browsers = [(b, p) for b, p in browsers if p]
    is_pick = lambda n: n.count("/") == 4  # noqa: E731

    print(f"`†`: over the {TARGET_S:.0f} s desktop target. All times are medians of 3 runs (6 where Chromium ran a pick in two suites); memory is the most the "
          "wasm instance's linear memory reached (browsers, V8) or peak RSS (native).\n")

    for title, pred, prover in [
        ("Browsers: Experiment 12's six cheapest LeanZK picks, streaming prover, real grinding",
         lambda n: n.startswith("cheapest_avg_15s/lean/") and n.endswith("/pow"), "stream"),
        ("Browsers: Experiment 12's six cheapest `HidingFriPcs` picks, streaming prover, real grinding",
         lambda n: n.startswith("cheapest_avg_15s/baseline/") and n.endswith("/pow"), "stream"),
    ]:
        if not browsers:
            break
        names = sorted({n for _, p in browsers for n in R.names(p, pred)})
        lines = []
        for n in names:
            cells = [f"`{short(n)}`"]
            for _, p in browsers:
                r = R.get(p, n, prover)
                cells.append(cell(r, True))
            nat = R.get(native, n, prover)
            cells.append(sec(nat and nat["prove_ms_median"], True))
            ref = next((r for r in R.rows if r["name"] == n), {})
            proj = ref.get("exp12_projected_avg_device_s")
            cells.append("–" if proj is None else f"{proj:.1f} s")
            lines.append(cells)
        table(["Pick"] + [b for b, _ in browsers] + ["Native, 4 threads", "Exp12 projection"],
              ["---"] + ["---:"] * (len(browsers) + 2), lines, title,
              "Headless browsers on 4 cores / 8 GB (Linux x86-64), 4 threads. WebKit is a desktop-Linux WebKit "
              "(JavaScriptCore) proxy, not iOS Safari. Experiment 12's column is its projection for an average "
              "device, kept for comparison.")

    if browsers:
        names = sorted({n for _, p in browsers for n in R.names(p, lambda n: n.endswith("/pow1") and is_pick(n))})
        lines = []
        for n in names:
            cells = [f"`{short(n)}`"]
            for _, p in browsers:
                a, b = R.get(p, n, "stock"), R.get(p, n, "stream")
                cells.append("–" if not (a or b) else f"{cell(a)} → {cell(b)}")
            lines.append(cells)
        table(["Pick"] + [f"{b}: stock → streaming" for b, _ in browsers], ["---"] + ["---:"] * len(browsers), lines,
              "Browsers: stock vs streaming prover (1-bit grinding, Experiment 12's measured setting)")

    chromium = dict(browsers).get("Chromium")
    if chromium and len(R.names(chromium, lambda n: n.startswith("avg_15s/"))):
        lines = []
        for n in R.names(chromium, lambda n: n.endswith("/pow") and is_pick(n)):
            r = R.get(chromium, n, "stream")
            ref = r["exp12_projected_avg_device_s"]
            lines.append([f"`{n}`", sec(r["prove_ms_median"], True), mem(r["peak_memory_bytes"]),
                          "–" if ref is None else f"{ref:.1f} s"])
        table(["Pick", "Time", "Peak memory", "Exp12 projection"], ["---", "---:", "---:", "---:"], lines,
              "Chromium: all 24 Experiment 12 browser picks, streaming prover, real grinding")

    lines = []
    for n in R.names(native, lambda n: n.endswith("/pow") and is_pick(n)):
        a, b = R.get(native, n, "stock"), R.get(native, n, "stream")
        if a and b:
            lines.append([f"`{n}`", sec(a["prove_ms_median"]), mem(a["peak_memory_bytes"]), sec(b["prove_ms_median"]),
                          mem(b["peak_memory_bytes"]), "yes" if a["identical_to_all_runs_of_job"] and b["identical_to_all_runs_of_job"] else "NO"])
    table(["Pick", "Stock", "Stock peak", "Streaming", "Streaming peak", "Identical proofs"],
          ["---", "---:", "---:", "---:", "---:", ":---:"], lines,
          f"Native, 4 threads: stock vs streaming, real grinding ({native})")

    if v8:
        lines = []
        for n in R.names(v8, is_pick):
            a, b = R.get(v8, n, "stock"), R.get(v8, n, "stream")
            lines.append([f"`{short(n)}`", f"{sec(a['exp12_wasm_1t_prove_ms'])}, {mem(a['exp12_wasm_1t_peak_bytes'])}",
                          f"{sec(a['prove_ms_median'])}, {mem(a['peak_memory_bytes'])}",
                          f"{sec(b['prove_ms_median'])}, {mem(b['peak_memory_bytes'])}"])
        table(["Pick", "Exp12 stock", "Stock", "Streaming"], ["---", "---:", "---:", "---:"], lines,
              f"One thread in wasm32 (V8): stock vs streaming, 1-bit grinding ({v8})",
              "Experiment 12 measured the same jobs with the stock prover as wasm32-wasip1 under V8 on the same CPU model.")

    lines = []
    for base in sorted({r["name"].rsplit("/", 1)[0] for r in R.rows if r["name"].count("/") == 5}):
        stock = R.get(native, base, "stock")
        if stock:
            lines.append([f"`{short(base)}`", "stock", sec(stock["prove_ms_median"]), mem(stock["peak_memory_bytes"])])
        sub = [r for r in R.rows if r["platform"] == native and r["name"].startswith(base + "/")]
        sub.sort(key=lambda r: (r["log_block"] is not None, r["log_block"] or 0, r["keep_level"]))
        for r in sub:
            setting = f"block {r['log_block'] if r['log_block'] is not None else 'default'}, keep {r['keep_level']}"
            lines.append([f"`{short(base)}`", setting, sec(r["prove_ms_median"]), mem(r["peak_memory_bytes"])])
    table(["Pick", "Setting", "Time", "Peak RSS"], ["---", "---", "---:", "---:"], lines,
          f"Time–memory trade-off (streaming, 1-bit grinding, {native})",
          "`keep`: the lowest Merkle digest level kept (0 keeps leaf digests). `block`: log2 of the leaves computed "
          "at once (default: the polynomial's length).")

    if heap:
        lines = []
        for n in R.names(heap, lambda n: n.startswith("cheapest_avg_15s/lean/") and n.endswith("/pow")):
            for prover in ("stock", "stream"):
                r = R.get(heap, n, prover)
                if r:
                    lines.append([f"`{short(n)}`", prover] + [mem(r[f"peak_heap_after_{k}_bytes"]) for k in
                                                              ("trace_commit", "quotient", "quotient_commit", "open")])
        table(["Pick", "Prover", "Trace commit", "Quotient", "Quotient commit", "Open (FRI)"],
              ["---", "---", "---:", "---:", "---:", "---:"], lines,
              "Where the memory goes: peak heap by the end of each phase (heap-counting build)")

    groups = {}
    for g in grind:
        groups.setdefault((g["platform"], g["build"], int(g["threads"])), []).append(float(g["hashes_per_s"]))
    lines = []
    for (p, b, t), rates in sorted(groups.items()):
        r = statistics.median(rates)
        lines.append([p, b, str(t), f"{r / 1e6:.1f} MH/s", f"{2**24 / r:.2f} s", f"{2**26 / r:.2f} s"])
    table(["Platform", "Build", "Threads", "Rate", "One 24-bit grind (expected)", "One 26-bit grind (expected)"],
          ["---", "---", "---:", "---:", "---:", "---:"], lines,
          "Grinding: effective rate (Σ(witness + 1) / Σ time, Plonky3's smallest-witness search)")


if __name__ == "__main__":
    main()
