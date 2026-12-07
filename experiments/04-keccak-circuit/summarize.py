#!/usr/bin/env python3
"""Condense bench.py's unit reports (results/raw/, not committed) into results/summary.json and
results/tables.md.

summary.json is the committed record of the measurements: one (variant, N) record per line, with each
environment's timing, memory, load average and date.

  python3 -I summarize.py
  python3 -I summarize.py --reports /tmp/smoke --out-dir /tmp/smoke-tables

tables.md has four sections:
  1. what each variant proves and commits, its proof size and its memory,
  2. prover time in every environment,
  3. the browser at N = 20, single-threaded, against the 10 s target and the 5 s stretch goal, with the
     download size,
  4. the machine, the toolchains, and the 1-minute load average across the timed units.
Sections 1 and 3's sizes do not depend on machine load; the times do.
"""

from __future__ import annotations

import argparse
import glob
import json
import math
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
NAME = re.compile(r"^(?P<id>.+)-n(?P<n>\d+)-(?P<env>native-\d+t|wasm-node-1t|wasm-chromium-1t)\.json$")
TARGET_MS = 10_000
STRETCH_MS = 5_000


def load(reports):
    rows, machine = {}, {"hosts": set(), "commits": set(), "rustc": set(), "wasm_bindgen": set(),
                         "node": set(), "chromium": set(), "load": [], "dates": []}
    for path in sorted(glob.glob(os.path.join(reports, "*.json"))):
        m = NAME.match(os.path.basename(path))
        if not m:
            continue
        with open(path) as f:
            data = json.load(f)
        host = data["provenance"]["host"]
        machine["hosts"].add(f"{host.get('cpu')}, {host.get('cpus')} cores, "
                             f"{round((host.get('memory_bytes') or 0) / 2**30)} GiB, {host.get('os')}")
        prov = data["provenance"]
        machine["commits"].add(prov["git_commit"][:7] + (" (uncommitted changes)" if prov["git_dirty"] else ""))
        machine["dates"].append(prov["date"])
        prover = data["prover"]
        build = prover.get("build", {})
        machine["rustc"].add(build.get("rustc"))
        machine["wasm_bindgen"].add(build.get("wasm_bindgen"))
        if "load_avg_1min" in prover:
            machine["load"].append(prover["load_avg_1min"])
        env = {
            "prover_ms": prover["prover_ms"],
            "reps": prover["reps"],
            "warmup": prover["warmup"],
            "date": prov["date"],
            "load_avg_1min": prover.get("load_avg_1min"),
            "proof_bytes_runs": sorted({r["proof_bytes"] for r in prover["runs"] if r.get("proof_bytes")}),
            "all_verified": all(r.get("verified") is True for r in prover["runs"]),
        }
        if m["env"].startswith("native"):
            env["peak_rss_bytes"] = prover["peak_rss_bytes"]
            env["process_wall_ms"] = prover["process_wall_ms"]
        else:
            env["peak_linear_memory_bytes"] = prover["peak_linear_memory_bytes"]
            env["call_wall_ms"] = prover["run_wall_ms"]
            env["download"] = {k: prover["cold_download"][k] for k in ("bytes", "gzip_bytes")}
            machine["node"].add(data["provenance"]["tools"].get("node"))
            agent = prover["runs"][-1].get("user_agent") or ""
            browser = re.search(r"(HeadlessChrome|Chrome)/[\d.]+", agent)
            if browser:
                machine["chromium"].add(browser.group(0))
        row = rows.setdefault((m["id"], int(m["n"])), {"id": m["id"], "n": int(m["n"]), "envs": {}})
        row["report"] = prover["report"]
        row["envs"][m["env"]] = env
    return rows, machine


def ms(v):
    if v is None:
        return "—"
    return f"{v / 1000:.2f} s" if v >= 1000 else f"{v:.0f} ms"


def env_ms(row, env):
    e = row["envs"].get(env)
    return ms(e["prover_ms"]["median"]) if e else "—"


def mib(b):
    return f"{b / 2**20:,.0f} MiB" if b else "—"


def size(b):
    if b is None:
        return "—"
    return f"{b / 1000:,.0f} KB" if b < 10**6 else f"{b / 10**6:.2f} MB"


def statement(rep):
    w = rep.get("workload", {})
    done = [k for k in ("C1", "C2", "C3", "C4", "C5") if w.get(k)]
    return "C1–C5" if len(done) == 5 else (", ".join(done) or "—")


def bits(rep):
    s = rep.get("soundness", {})
    b = s.get("proven_bits")
    if b is None:
        fixed = s.get("proven_bits_if_fixed")
        return f"none ({fixed:.0f} if fixed)" if fixed is not None else "—"
    return f"{b:.1f}" if isinstance(b, float) else str(b)


def committed(rep):
    c = rep.get("committed_elements")
    if not c:
        return "—"
    return f"{c:,} (2^{math.log2(c):.1f}) × {rep.get('field_bits')} bit"


def proof(row):
    sizes = sorted({b for e in row["envs"].values() for b in e["proof_bytes_runs"]})
    if not sizes:
        return size(row["report"].get("proof_bytes"))
    lo, hi = size(sizes[0]), size(sizes[-1])
    return lo if lo == hi else f"{lo}–{hi}"


def facts_table(rows):
    out = ["| Variant | N | Statement | ZK | Proven bits | Committed elements | Proof "
           "| Native peak RSS, 16 threads | WASM memory |",
           "|---|---:|---|---|---:|---:|---:|---:|---:|"]
    for k in sorted(rows):
        r = rows[k]
        rep = r["report"]
        native = r["envs"].get("native-16t", {})
        wasm = r["envs"].get("wasm-node-1t") or r["envs"].get("wasm-chromium-1t") or {}
        out.append(
            f"| `{r['id']}` | {r['n']} | {statement(rep)} | {'yes' if rep.get('zk') else 'no'} | {bits(rep)} "
            f"| {committed(rep)} | {proof(r)} | {mib(native.get('peak_rss_bytes'))} "
            f"| {mib(wasm.get('peak_linear_memory_bytes'))} |")
    return out


def time_table(rows):
    out = ["| Variant | N | Native, 16 threads | Native, 1 thread | WASM in Node | WASM in Chromium |",
           "|---|---:|---:|---:|---:|---:|"]
    for k in sorted(rows):
        r = rows[k]
        out.append(f"| `{r['id']}` | {r['n']} | {env_ms(r, 'native-16t')} | {env_ms(r, 'native-1t')} "
                   f"| {env_ms(r, 'wasm-node-1t')} | {env_ms(r, 'wasm-chromium-1t')} |")
    return out


def browser_table(rows):
    out = ["| Variant | Prover time | Whole call | WASM memory | Download, gzip | 10 s target | 5 s stretch goal |",
           "|---|---:|---:|---:|---:|---|---|"]
    for k in sorted(rows):
        r = rows[k]
        e = r["envs"].get("wasm-chromium-1t") or r["envs"].get("wasm-node-1t")
        if r["n"] != 20 or not e:
            continue
        t = e["prover_ms"]["median"]
        where = "" if "wasm-chromium-1t" in r["envs"] else " (Node)"
        out.append(f"| `{r['id']}` | {ms(t)}{where} | {ms(e['call_wall_ms']['median'])} "
                   f"| {mib(e['peak_linear_memory_bytes'])} | {size(e['download']['gzip_bytes'])} "
                   f"| {'within' if t <= TARGET_MS else 'over'} | {'within' if t <= STRETCH_MS else 'over'} |")
    return out


def one(values):
    values = sorted(v for v in values if v)
    return ", ".join(values) if values else "not recorded"


def machine_lines(machine):
    dates = sorted(machine["dates"])
    out = [f"- Machine: {one(machine['hosts'])}.",
           f"- Commit {one(machine['commits'])}; units finished between {dates[0]} and {dates[-1]}." if dates
           else "- No units.",
           f"- Built with {one(machine['rustc'])} and {one(machine['wasm_bindgen'])}.",
           f"- WASM run in Node {one(machine['node'])} and headless Chromium ({one(machine['chromium'])})."]
    loads = machine["load"]
    if loads:
        peak = max(max(l["start"], l["end"]) for l in loads)
        low = min(min(l["start"], l["end"]) for l in loads)
        out.append(f"- 1-minute load average at the start and end of each of the {len(loads)} timed units: "
                   f"{low:.2f} to {peak:.2f}.")
    return out


def record(row):
    """One (variant, N) row of the tables as data: what it proves and commits, and each environment's figures."""
    rep = row["report"]
    soundness = rep.get("soundness", {})
    envs = {}
    for name, e in sorted(row["envs"].items()):
        out = {k: e[k] for k in ("prover_ms", "reps", "warmup", "all_verified")}
        for key in ("peak_rss_bytes", "process_wall_ms", "peak_linear_memory_bytes", "call_wall_ms", "download",
                    "load_avg_1min", "date"):
            if key in e:
                out[key] = e[key]
        envs[name] = out
    return {
        "id": row["id"], "n": row["n"], "approach": rep.get("approach"), "variant": rep.get("variant"),
        "profile": rep.get("profile"), "workload": rep.get("workload"), "zk": rep.get("zk"),
        "proven_bits": soundness.get("proven_bits"), "proven_bits_if_fixed": soundness.get("proven_bits_if_fixed"),
        "field": rep.get("field"), "field_bits": rep.get("field_bits"),
        "extension_degree": rep.get("extension_degree"), "committed_elements": rep.get("committed_elements"),
        "proof_bytes": sorted({b for e in row["envs"].values() for b in e["proof_bytes_runs"]}),
        "envs": envs,
    }


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--reports", default=os.path.join(HERE, "results", "raw"),
                   help="unit reports from bench.py (default results/raw)")
    p.add_argument("--out-dir", default=os.path.join(HERE, "results"), help="where the tables go (default results)")
    args = p.parse_args(argv)
    rows, machine = load(args.reports)
    out = ["# Experiment 04 tables", "",
           "Generated by `summarize.py` from `bench.py`'s unit reports; the figures are also in `summary.json`. Times are medians; prover time is witness generation "
           "plus proving, each from the prover's own clock. \"Whole call\" is the WASM export end to end, "
           "including setup and the prover's own check of its proof.", ""]
    out += ["## What each variant proves and commits", ""] + facts_table(rows)
    out += ["", "## Prover time", ""] + time_table(rows)
    out += ["", "## In the browser at N = 20, one thread", ""] + browser_table(rows)
    out += ["", "## Machine", ""] + machine_lines(machine)
    text = "\n".join(out) + "\n"
    os.makedirs(args.out_dir, exist_ok=True)
    with open(os.path.join(args.out_dir, "tables.md"), "w") as f:
        f.write(text)
    with open(os.path.join(args.out_dir, "summary.json"), "w") as f:
        records = [json.dumps(record(rows[k]), separators=(",", ":")) for k in sorted(rows)]
        f.write("[\n" + ",\n".join(records) + "\n]\n")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
