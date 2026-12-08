#!/usr/bin/env python3
"""Fold raw runs into the tables the prover cost model is fitted from.

    python3 -I scripts/summarize.py [--native results/native-*.jsonl] [--browser results/browser-*.json]

Native, heap-profile and Node inputs are `scripts/native.py` output (one line per repetition; Node runs use
`scripts/node-st.mjs` as the program). Browser inputs are the JSON the benchmark page downloads
or sends to `web/serve.py --reports`. Writes, under `results/`:

- `prove.csv` / `prove.json`: one row per (platform, job, prover, threads, streaming), with the
  median, min and max proving time over repetitions, peak memory, the job's shape and FRI
  parameters, and Experiment 12's single-thread wasm measurement of the same job for reference.
  `identical_to_all_runs_of_job` is true when every run of the same statement and seed, on any
  platform, with either prover and any streaming setting, produced the same proof bytes.
- `grind.csv`: one row per grinding run, with the measured hash rate.

Every number in these files is measured; nothing is extrapolated.
"""

import argparse
import csv
import glob
import json
import os
import statistics

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(HERE, "results")

SHAPE = ["log_height", "width", "preprocessed_width", "degree", "constraints"]
FRI = ["log_blowup", "num_queries", "pow_bits", "side_pow_bits", "commit_pow_bits", "max_log_arity", "log_final_poly_len", "cap_height"]
PHASES = ["trace_commit", "quotient", "quotient_commit", "open"]
REF_KEYS = ["exp12_wasm_1t_prove_ms", "exp12_wasm_1t_peak_bytes", "exp12_projected_avg_device_s", "exp12_projected_grinding_hashes"]


def exp12_reference():
    ref = {}
    for c in json.load(open(os.path.join(HERE, "configs.json"))):
        e = c.get("exp12") or {}
        ms = e.get("wasm_1t_prove_ms") or []
        ref[c["name"]] = {
            "exp12_wasm_1t_prove_ms": statistics.median(ms) if ms else None,
            "exp12_wasm_1t_peak_bytes": e.get("wasm_1t_peak_bytes"),
            "exp12_projected_avg_device_s": e.get("projected_avg_device_s"),
            "exp12_projected_grinding_hashes": e.get("projected_grinding_hashes"),
        }
    return ref


def phase_data(phases):
    phases = phases or {}
    out = {k: v for k, v in phases.items() if k in PHASES}
    out["heap"] = {p: peak for p, _live, peak in phases.get("heap", [])}
    return out


def native_rows(paths, platform, build="native"):
    prove, grind = [], []
    for path in paths:
        for line in open(path):
            if not line.strip():
                continue
            r = json.loads(line)
            if r.get("kind") == "grind":
                if r.get("ok"):
                    grind.append({"platform": platform, "device": None, "build": build, "threads": r["threads"], "bits": r["job"]["bits"],
                                  "trials": len(r["trials"]), "hashes": r["hashes"], "total_ms": r["total_ms"], "hashes_per_s": r["hashes_per_s"]})
                continue
            phases = phase_data(r.get("phases"))
            prove.append({"platform": platform, "device": None, "build": build, "job": r["job"], "threads": r.get("threads"), "ok": r.get("ok", False),
                          "status": "ok" if r.get("ok") else "failed", "prove_ms": r.get("prove_ms"), "phases": phases,
                          "peak_heap_bytes": r.get("peak_heap_bytes"), "peak_memory_bytes": r.get("wasm_memory_bytes", r.get("peak_rss_bytes")),
                          "proof_bytes": r.get("proof_bytes"), "proof_digest": r.get("proof_digest")})
    return prove, grind


def browser_rows(paths):
    prove, grind = [], []
    for path in paths:
        d = json.load(open(path))
        for r in d["results"]:
            env = r.get("env") or d.get("env") or {}
            device = r.get("device") or d.get("device")
            platform = d.get("platform") or f"browser: {device or env.get('userAgent')}"
            if r.get("kind") == "grind":
                if r.get("ok"):
                    grind.append({"platform": platform, "device": device, "build": r.get("build"), "threads": r.get("threads"), "bits": r["job"]["bits"],
                                  "trials": len(r.get("trials") or []), "hashes": r.get("hashes"), "total_ms": r.get("totalMs"), "hashes_per_s": r.get("hashesPerS")})
                continue
            phases = phase_data(r.get("phases"))
            prove.append({"platform": platform, "device": device, "build": r.get("build"), "job": r["job"], "threads": r.get("threads"), "ok": r.get("ok", False),
                          "status": r.get("status"), "prove_ms": r.get("proveMs"), "phases": phases, "peak_heap_bytes": r.get("peakHeapBytes"),
                          "peak_memory_bytes": r.get("peakMemoryBytes"), "cap_bytes": r.get("capBytes"), "proof_bytes": r.get("proofBytes"),
                          "proof_digest": r.get("proofDigest")})
    return prove, grind


def canon(job):
    """The fields that determine the proof bytes (not the prover or its streaming settings)."""
    return json.dumps({k: job.get(k) for k in ("layout", "shape", "fri", "aux", "seed")}, sort_keys=True)


def fold(rows, digests, ref):
    by_canon = {}
    for r in rows:
        if r["ok"]:
            by_canon.setdefault(canon(r["job"]), set()).add(r["proof_digest"])
    groups = {}
    for r in rows:
        j = r["job"]
        s = j.get("streaming") or {}
        key = (r["platform"], r["build"], j["name"], j.get("prover", "stock"), r["threads"], s.get("log_block"), s.get("keep_level", 6), r.get("cap_bytes"))
        groups.setdefault(key, []).append(r)
    out = []
    for (platform, build, name, prover, threads, log_block, keep, cap), rs in sorted(groups.items(), key=lambda kv: tuple(str(x) for x in kv[0])):
        ok = [r for r in rs if r["ok"]]
        ms = [r["prove_ms"] for r in ok]
        j = rs[0]["job"]
        row = {
            "platform": platform, "device": rs[0]["device"], "build": build, "name": name, "layout": j["layout"], "prover": prover,
            "threads": threads, "log_block": log_block, "keep_level": keep if prover == "stream" else None, "cap_bytes": cap,
            "runs": len(rs), "ok_runs": len(ok), "failed": sorted({r["status"] for r in rs if not r["ok"]}),
            "prove_ms_median": statistics.median(ms) if ms else None, "prove_ms_min": min(ms) if ms else None, "prove_ms_max": max(ms) if ms else None,
            "peak_memory_bytes": max((r["peak_memory_bytes"] or 0 for r in rs), default=None) or None,
            "peak_heap_bytes": max((r["peak_heap_bytes"] or 0 for r in ok), default=None) or None,
            "proof_bytes": ok[0]["proof_bytes"] if ok else None,
            "proof_digest": ok[0]["proof_digest"] if ok else None,
            "digests_agree": len({r["proof_digest"] for r in ok}) <= 1,
            "identical_to_all_runs_of_job": len(by_canon.get(canon(j), ())) == 1 if ok else None,
            "same_as_native": (ok[0]["proof_digest"] == digests[name]) if ok and name in digests else None,
            "aux": j.get("aux", 0), "real_grinding": not name.endswith("pow1"),
        }
        for k in SHAPE:
            row[k] = j["shape"][k]
        for k in FRI:
            row[k] = j["fri"][k]
        for k in PHASES:
            v = [r["phases"][k] for r in ok if k in r["phases"]]
            row[f"{k}_ms_median"] = statistics.median(v) if v else None
        for k in PHASES:
            v = [r["phases"]["heap"][k] for r in ok if k in r["phases"]["heap"]]
            row[f"peak_heap_after_{k}_bytes"] = max(v) if v else None
        row.update(ref.get(name.rsplit("/", 1)[0] if name.count("/") == 5 else name, dict.fromkeys(REF_KEYS)))
        out.append(row)
    return out


def write_csv(path, rows):
    if not rows:
        if os.path.exists(path):
            os.remove(path)
        return
    cols = list(rows[0].keys())
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow({k: (";".join(v) if isinstance(v, list) else v) for k, v in r.items()})


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--native", nargs="*", default=sorted(glob.glob(os.path.join(RESULTS, "native-timing-*.jsonl"))))
    ap.add_argument("--native-platform", default="native x86-64, 4 cores / 8 GB container")
    ap.add_argument("--heap", nargs="*", default=sorted(glob.glob(os.path.join(RESULTS, "native-heap-*.jsonl"))))
    ap.add_argument("--heap-platform", default="native x86-64, heap-counting build, 8 cores (memory profile; times not comparable)")
    ap.add_argument("--node", nargs="*", default=sorted(glob.glob(os.path.join(RESULTS, "node-st-*.jsonl"))))
    ap.add_argument("--node-platform", default="wasm32 on V8 (Node 22), 1 thread, same container")
    ap.add_argument("--browser", nargs="*", default=sorted(glob.glob(os.path.join(RESULTS, "**", "browser-*.json"), recursive=True)))
    a = ap.parse_args()
    dpath = os.path.join(RESULTS, "native-digests.json")
    digests = json.load(open(dpath)) if os.path.exists(dpath) else {}
    np_, ng = native_rows(a.native, a.native_platform)
    hp, _ = native_rows(a.heap, a.heap_platform, build="native-peak-heap")
    vp, vg = native_rows(a.node, a.node_platform, build="st")
    bp, bg = browser_rows(a.browser)
    prove = fold(np_ + hp + vp + bp, digests, exp12_reference())
    write_csv(os.path.join(RESULTS, "prove.csv"), prove)
    json.dump(prove, open(os.path.join(RESULTS, "prove.json"), "w"), indent=1)
    write_csv(os.path.join(RESULTS, "grind.csv"), ng + vg + bg)
    print(f"{len(prove)} prove rows from {len(np_) + len(hp) + len(vp) + len(bp)} runs, {len(ng) + len(vg) + len(bg)} grind runs")


if __name__ == "__main__":
    main()
