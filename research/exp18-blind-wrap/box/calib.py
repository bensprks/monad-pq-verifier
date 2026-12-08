#!/usr/bin/env python3
"""Calibration: real register-file AIR (exp13 wasm32-wasip1 +simd128) vs the exp15 shape proxy,
both under Node's V8, 1 thread, no grinding; timing slot 8-11 under the shared lock."""
import json, subprocess, sys
W = "/data/exp18-blind-wrap"
OUT = f"{W}/results/calib.jsonl"
CASES = [(1, 163), (2, 82), (3, 55), (4, 41)]
REPS = 3

def container(cmd):
    return ["flock", "/data/pq-shared/timing.lock", "docker", "run", "--rm", "--name", "exp18-blind-wrap-calib",
            "--cpus", "4", "--memory", "8g", "-v", f"{W}:/work", "-e", "RAYON_NUM_THREADS=1",
            "docker.io/library/rust:1.96.0-bookworm", "taskset", "-c", "8-11", *map(str, cmd)]

def run(cmd):
    r = subprocess.run(container(cmd), capture_output=True, text=True)
    lines = [l for l in r.stdout.splitlines() if l.startswith("{")]
    if r.returncode or not lines:
        return {"error": (r.stderr or r.stdout)[-800:], "returncode": r.returncode}
    return json.loads(lines[-1])

with open(OUT, "a") as f:
    for b, q in CASES:
        for rep in range(REPS):
            real = run(["/work/node/bin/node", "--no-warnings", "/work/exp13/research/exp13-keccak-air/wasm/run.js",
                        "/work/exp13.wasm", "prove", "--design", "register-file", "--perms", 20,
                        "--log-blowup", b, "--queries", q, "--max-log-arity", 3, "--log-final-poly", 2,
                        "--query-pow", 0, "--commit-pow", 0, "--side-pow", 0])
            keep = {k: real.get(k) for k in ("verified", "postcard_bytes", "trace_ms", "prove_ms", "peak_rss_bytes", "error")}
            f.write(json.dumps({"kind": "real", "b": b, "q": q, "rep": rep, **keep}) + "\n"); f.flush()
            job = {"name": f"exp18/calib/b{b}", "layout": "hiding",
                   "shape": {"log_height": 13, "width": 441, "preprocessed_width": 0, "degree": 4, "constraints": 770},
                   "fri": {"log_blowup": b, "num_queries": q, "pow_bits": 0, "side_pow_bits": 0, "commit_pow_bits": 0,
                           "max_log_arity": 3, "log_final_poly_len": 2, "cap_height": 0},
                   "aux": 0, "prover": "stock", "seed": 0, "verify": False}
            proxy = run(["/work/node/bin/node", "--no-warnings",
                         "/work/exp15/research/exp15-browser-ram/scripts/node-st.mjs", "run", json.dumps(job)])
            keep = {k: v for k, v in proxy.items() if not isinstance(v, (dict, list))}
            f.write(json.dumps({"kind": "proxy", "b": b, "q": q, "rep": rep, **keep}) + "\n"); f.flush()
print("DONE")
