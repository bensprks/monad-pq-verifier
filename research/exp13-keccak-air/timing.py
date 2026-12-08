#!/usr/bin/env python3
"""Experiment 13 prover timing. Runs on the benchmark host itself (it starts the containers),
one proof at a time under the host's shared timing lock, in a container limited to 4 CPUs
and 8 GiB with affinity to cores 8-11 (rootless podman has no cpuset controller, so the
affinity is set inside the container with `taskset`). These limits mimic a 4-core, 8 GiB
machine's core count and memory, not its per-core speed, and not a phone's per-tab limits.

    timing.py plan      the configurations to time, from results/picks.json
    timing.py run       native (4 threads, real grinding) and wasm32 (+simd128) under V8 (1 thread,
                        no grinding: grinding is projected from measured browser hash rates);
                        `--targets wasm-scalar` times the build without simd128
    timing.py rerun     the log-blowup-6 narrow picks again (native and wasm32), after every other
                        step has finished, into results/timing_rerun.jsonl
    timing.py summary   median of the runs per configuration, plus the browser projection
"""

import argparse
import datetime
import json
import os
import statistics
import subprocess

WORK = os.environ.get("EXP13_WORK", "/data/exp13-keccak-air")
RES = f"{WORK}/results"
LOCK = "/data/pq-shared/timing.lock"
IMAGE = "docker.io/library/rust:1.96.0-bookworm"
PERMS = 20
RUNS = 3

# Experiment 03's measured Keccak-256 grinding rates in Chromium on an M3-class laptop, and
# its worst measured 8-thread proving speedup; experiment 12 projected browser times the same way.
HASHES_1T = 10.3e6
HASHES_8T = 67.3e6
AVG_SPEEDUP = 2.8
DESKTOP_TARGET_S = 10.0
WASM32_BYTES = 4 << 30
# `wasm`: built with `-C target-feature=+simd128` (Plonky3's batched Keccak-256 kernel has a
# simd128 path; KoalaBear arithmetic has none at this revision). `wasm-scalar`: without it, as
# Experiment 12 built.
WASM = {
    "wasm": "/work/target-simd/wasm32-wasip1/release/exp13.wasm",
    "wasm-scalar": "/work/target/wasm32-wasip1/release/exp13.wasm",
}


def jl_read(path):
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def fri_args(fri, grind):
    g = (lambda k: fri[k]) if grind else (lambda _k: 0)
    return ["--log-blowup", fri["log_blowup"], "--queries", fri["num_queries"], "--max-log-arity", fri["max_log_arity"],
            "--log-final-poly", fri["log_final_poly_len"], "--query-pow", g("query_pow_bits"),
            "--commit-pow", g("commit_pow_bits"), "--side-pow", g("side_pow_bits")]


def size_key(design, fri):
    return f"{design}/b{fri['log_blowup']}/a{fri['max_log_arity']}/f{fri['log_final_poly_len']}/q{fri['num_queries']}"


def config_key(design, fri):
    return size_key(design, fri) + f"/p{fri['query_pow_bits']}.{fri['side_pow_bits']}.{fri['commit_pow_bits']}"


def run_key(target, design, fri):
    # wasm runs do not grind, so configurations that differ only in grinding share them.
    return config_key(design, fri) if target == "native" else size_key(design, fri)


def cmd_plan(_):
    picks = json.load(open(f"{RES}/picks.json"))
    plan = {}

    sizes = {}
    for r in jl_read(f"{RES}/sizes.jsonl"):
        if "error" not in r:
            sizes[r["key"]] = r

    def add(design, fri, label):
        c = plan.setdefault(config_key(design, fri), {"design": design, "fri": fri, "picked_as": [], "priority": 2})
        c["picked_as"].append(label)
        # Main picks first; the rate ladder after.
        if label.split("/")[3].split(" ")[0] in ("cheapest_gas", "cheapest_gas_b6") and "/100/" in label:
            c["priority"] = 0
        elif label.split("/")[3].split(" ")[0] in ("cheapest_gas", "cheapest_gas_b6"):
            c["priority"] = min(c["priority"], 1)
        # Over wasm32's 4 GiB by the native peak: run as wasm32 once per design, to confirm.
        peak = sizes[size_key(design, fri)]["peak_rss_bytes"]
        c["over_wasm32"] = peak > WASM32_BYTES
        c["wasm_probe"] = c.get("wasm_probe", False) or label in (
            "logup-bus/100/g26/cheapest_gas", "register-file/100/g26/cheapest_gas")

    for k, p in sorted(picks.items()):
        design, profile, preset = k.split("/")
        if design == "wide":
            for which in ("cheapest_gas", "smallest_proof"):
                if which == "cheapest_gas" or preset == "g26":
                    add(design, p[which]["fri"], f"{k}/{which}")
            continue
        # Narrow designs: the gas-cheapest pick, the cheapest at each rate that fits wasm32
        # memory, and the other narrow design at the same settings, so the LogUp bus and the
        # register file are compared at identical FRI settings.
        other = "register-file" if design == "logup-bus" else "logup-bus"
        for which in sorted(w for w in p if w == "cheapest_gas" or w.startswith("cheapest_gas_b")):
            add(design, p[which]["fri"], f"{k}/{which}")
            add(other, p[which]["fri"], f"{k}/{which} (matched)")
    with open(f"{RES}/timing_plan.json", "w") as f:
        json.dump(plan, f, indent=1)
    print(len(plan), "configurations")


def container(cmd, threads):
    return ["flock", LOCK, "docker", "run", "--rm", "--name", "exp13-keccak-air-timing", "--cpus", "4", "--memory", "8g",
            "-v", f"{WORK}:/work", "-w", "/work/src", "-e", f"RAYON_NUM_THREADS={threads}", IMAGE,
            "taskset", "-c", "8-11", *[str(c) for c in cmd]]


def one(target, design, fri):
    if target == "native":
        cmd = ["/work/target/release/exp13", "prove", "--design", design, "--perms", PERMS, *fri_args(fri, True)]
    else:
        cmd = ["/work/node/bin/node", "--no-warnings", "/work/src/wasm/run.js", WASM[target], "prove",
               "--design", design, "--perms", PERMS, *fri_args(fri, False)]
    r = subprocess.run(container(cmd, 4), capture_output=True, text=True)
    lines = [ln for ln in r.stdout.splitlines() if ln.startswith("{")]
    if r.returncode or not lines:
        return {"error": (r.stderr or r.stdout)[-1500:], "returncode": r.returncode}
    rec = json.loads(lines[-1])
    out = {k: rec[k] for k in ("verified", "postcard_bytes", "trace_ms", "prove_ms", "verify_ms", "peak_rss_bytes")}
    out["fri_rounds"] = len(rec["parts"]["opening"]["rounds"])
    return out


def now():
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def loadavg():
    with open("/proc/loadavg") as f:
        return float(f.read().split()[0])


def other_experiments():
    # Other experiments' containers running on the host (they may share L3 and memory bandwidth).
    r = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True)
    return sorted(n for n in r.stdout.split() if n.startswith("exp") and not n.startswith("exp13-"))


def cmd_rerun(args):
    # The first timing runs overlapped this experiment's own verify workers on other cores, so
    # the log-blowup-6 picks (the ones near the 10 s target and Experiment 12's 15 s cap) are
    # timed again, after every other step, under the lock: once each, and `--runs 3 --preset g20`
    # for the picks that decide the 10 s comparison. Start/end times, the host's 1-minute load
    # average and other experiments' containers seen at start and end are recorded.
    plan = json.load(open(f"{RES}/timing_plan.json"))
    out = f"{RES}/timing_rerun.jsonl"
    done = {}
    for r in jl_read(out):
        done[(r["key"], r["target"])] = done.get((r["key"], r["target"]), 0) + 1
    for c in sorted(plan.values(), key=lambda c: config_key(c["design"], c["fri"])):
        if c["design"] == "wide" or c["fri"]["log_blowup"] != 6:
            continue
        if args.preset and c["fri"]["query_pow_bits"] != {"g26": 26, "g20": 20}[args.preset]:
            continue
        for target in ("native", "wasm"):
            key = run_key(target, c["design"], c["fri"])
            for _ in range(done.get((key, target), 0), args.runs):
                start, load0, seen = now(), loadavg(), other_experiments()
                rec = {"key": key, "target": target, "design": c["design"], "fri": c["fri"], **one(target, c["design"], c["fri"])}
                rec.update({"timing_lock": True, "started": start, "ended": now(), "loadavg_1m": [load0, loadavg()],
                            "other_experiments_running": sorted(set(seen) | set(other_experiments()))})
                with open(out, "a") as f:
                    f.write(json.dumps(rec) + "\n")
                done[(key, target)] = done.get((key, target), 0) + 1
                print(key, target, f"{(rec.get('trace_ms', 0) + rec.get('prove_ms', 0)) / 1e3:.2f} s", rec["loadavg_1m"],
                      rec["other_experiments_running"], flush=True)


def cmd_run(args):
    plan = json.load(open(f"{RES}/timing_plan.json"))
    out = f"{RES}/timing.jsonl"
    done, failed = {}, set()
    for r in jl_read(out):
        if "error" in r:
            failed.add((r["key"], r["target"]))
        else:
            done[(r["key"], r["target"])] = done.get((r["key"], r["target"]), 0) + 1
    for c in sorted(plan.values(), key=lambda c: (c["priority"], config_key(c["design"], c["fri"]))):
        for target in args.targets.split(","):
            key = run_key(target, c["design"], c["fri"])
            if (key, target) in failed:
                continue
            if target != "native" and c["over_wasm32"] and not c["wasm_probe"]:
                continue
            for _ in range(done.get((key, target), 0), RUNS):
                rec = {"key": key, "target": target, "design": c["design"], "fri": c["fri"], **one(target, c["design"], c["fri"])}
                with open(out, "a") as f:
                    f.write(json.dumps(rec) + "\n")
                total = rec.get("trace_ms", 0) + rec.get("prove_ms", 0)
                print(key, target, f"{total / 1e3:.2f} s", rec.get("peak_rss_bytes"), rec.get("error", "")[-200:], flush=True)
                if "error" in rec:
                    failed.add((key, target))
                    break
                done[(key, target)] = done.get((key, target), 0) + 1


def grinding_hashes(design, fri, rounds):
    # Expected attempts: query PoW, one per side site (OOD, FRI batch, and the LogUp
    # challenges for the bus), and one per FRI commit round.
    sites = 3 if design == "logup-bus" else 2
    return 2 ** fri["query_pow_bits"] + sites * 2 ** fri["side_pow_bits"] + rounds * 2 ** fri["commit_pow_bits"]


def projection(wasm_s, hashes):
    one_t = wasm_s + hashes / HASHES_1T
    return {"grinding_hashes": hashes, "chromium_1t_s": one_t, "avg_device_s": one_t / AVG_SPEEDUP,
            "over_desktop_target": one_t / AVG_SPEEDUP > DESKTOP_TARGET_S}


def cmd_summary(_):
    plan = json.load(open(f"{RES}/timing_plan.json"))
    runs = jl_read(f"{RES}/timing.jsonl")
    reruns = jl_read(f"{RES}/timing_rerun.jsonl")
    rows = []
    for key, c in sorted(plan.items()):
        row = {"key": key, "design": c["design"], "fri": c["fri"], "picked_as": c["picked_as"]}
        for target in ("native", "wasm", "wasm-scalar"):
            rk = run_key(target, c["design"], c["fri"])
            ok = [r for r in runs if r["key"] == rk and r["target"] == target and "error" not in r]
            bad = [r for r in runs if r["key"] == rk and r["target"] == target and "error" in r]
            if not ok:
                row[target] = {"runs": 0, "errors": len(bad), "error": bad[-1]["error"][-300:] if bad else None}
                continue
            total = [(r["trace_ms"] + r["prove_ms"]) / 1e3 for r in ok]
            row[target] = {
                "runs": len(ok), "errors": len(bad), "verified": all(r["verified"] for r in ok),
                "median_s": statistics.median(total), "min_s": min(total), "max_s": max(total),
                "peak_memory_bytes": max(r["peak_rss_bytes"] for r in ok),
            }
        w = row["wasm"]
        if w.get("runs"):
            rounds = next(r["fri_rounds"] for r in runs
                          if r["key"] == run_key("wasm", c["design"], c["fri"]) and "fri_rounds" in r)
            hashes = grinding_hashes(c["design"], c["fri"], rounds)
            row["projection"] = projection(w["median_s"], hashes)
            row["projection"]["fits_wasm32"] = w["peak_memory_bytes"] <= WASM32_BYTES
            again = {t: [r for r in reruns if r["key"] == run_key(t, c["design"], c["fri"]) and r["target"] == t
                         and "error" not in r] for t in ("native", "wasm")}
            if all(again.values()):
                row["rerun"] = {}
                for t, rs in again.items():
                    total = [(r["trace_ms"] + r["prove_ms"]) / 1e3 for r in rs]
                    row["rerun"][t] = {
                        "runs": len(rs), "median_s": statistics.median(total), "min_s": min(total), "max_s": max(total),
                        "verified": all(r["verified"] for r in rs),
                        "each": [{"s": x, **{k: r.get(k) for k in ("started", "ended", "loadavg_1m", "other_experiments_running")}}
                                 for x, r in zip(total, rs)],
                    }
                row["rerun"]["projection"] = projection(row["rerun"]["wasm"]["median_s"], hashes)
        rows.append(row)
    with open(f"{RES}/timing_summary.json", "w") as f:
        json.dump(rows, f, indent=1)
    for r in rows:
        n, w, p = r.get("native", {}), r.get("wasm", {}), r.get("projection", {})
        mark = " †" if p.get("over_desktop_target") else ""
        print(f"{r['key']:52s} native {n.get('median_s', float('nan')):6.2f} s {n.get('peak_memory_bytes', 0) / 2**20:7.0f} MiB"
              f" | wasm {w.get('median_s', float('nan')):6.2f} s {w.get('peak_memory_bytes', 0) / 2**20:7.0f} MiB"
              f" | avg device {p.get('avg_device_s', float('nan')):6.2f} s{mark}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=["plan", "run", "rerun", "summary"])
    ap.add_argument("--targets", default="native,wasm")
    ap.add_argument("--runs", type=int, default=1, help="rerun: runs per configuration")
    ap.add_argument("--preset", choices=["g26", "g20"], help="rerun: only this grinding preset")
    args = ap.parse_args()
    {"plan": cmd_plan, "run": cmd_run, "rerun": cmd_rerun, "summary": cmd_summary}[args.step](args)


if __name__ == "__main__":
    main()
