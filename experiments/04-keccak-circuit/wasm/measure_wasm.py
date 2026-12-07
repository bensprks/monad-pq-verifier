#!/usr/bin/env python3
"""Time a keccak-xN prover's WASM build under Node or headless Chromium.

Each run is a fresh process (Node) or a fresh browser (Chromium), so memory
and JIT state never carry over. The output mirrors harness/measure_prover.py:
median and p95 wall time after warm-up, peak memory, and cold-download size.

  python3 -I measure_wasm.py --pkg <dir> --name <crate> --n 20 --env wasm-node-1t \
      --reps 5 --warmup 1 --out results/x.json

Peak memory is the module's linear-memory high-water mark (docs/metrics.md).
There is no worker pool, so the thread count is 1.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "harness"))

from measure_prover import download_sizes, median, percentile  # noqa: E402
from provenance import provenance  # noqa: E402


def prover_ms(timings: dict) -> float:
    """Witness generation plus proving (with serialization), as each prover reports it."""
    return sum(v for k, v in timings.items() if k in ("witness", "prove"))


def summarise(values):
    return {"median": round(median(values), 1), "p95": round(percentile(values, 0.95), 1),
            "min": round(min(values), 1)}


def run_once(pkg: str, name: str, n: int, profile: int, engine: str, fn: str = "run", extra: str = "[]") -> dict:
    cmd = ["node", os.path.join(HERE, "run-once.mjs"), "--pkg", pkg, "--name", name,
           "--n", str(n), "--profile", str(profile), "--env", engine, "--fn", fn, "--extra", extra]
    proc = subprocess.run(cmd, capture_output=True, text=True, cwd=HERE)
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout[-4000:] + proc.stderr[-4000:])
        raise SystemExit(f"WASM run failed ({engine}, n={n})")
    return json.loads(proc.stdout.strip().splitlines()[-1])


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--pkg", required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--n", type=int, required=True)
    p.add_argument("--profile", type=int, default=128)
    p.add_argument("--env", required=True, choices=["wasm-node-1t", "wasm-chromium-1t"])
    p.add_argument("--reps", type=int, default=5)
    p.add_argument("--warmup", type=int, default=1)
    p.add_argument("--fn", default="run", help="exported function to call (default run)")
    p.add_argument("--extra", default="[]", help="JSON array of arguments after n and profile")
    p.add_argument("--out")
    args = p.parse_args(argv)
    engine = "chromium" if "chromium" in args.env else "node"
    pkg = os.path.abspath(args.pkg)

    once = lambda: run_once(pkg, args.name, args.n, args.profile, engine, args.fn, args.extra)  # noqa: E731
    for _ in range(args.warmup):
        once()
    runs = [once() for _ in range(args.reps)]
    walls = [r["wall_ms"] for r in runs]
    files = sorted(glob.glob(os.path.join(pkg, "*.wasm")) + glob.glob(os.path.join(pkg, f"{args.name}.js")))
    report = {
        "provenance": provenance(),
        "prover": {
            "env": args.env,
            "command": ["run-once.mjs", "--pkg", os.path.relpath(pkg, ROOT), "--name", args.name,
                        "--n", str(args.n), "--profile", str(args.profile), "--env", engine,
                        "--fn", args.fn, "--extra", args.extra],
            "reps": args.reps,
            "warmup": args.warmup,
            "prover_ms": summarise([prover_ms(r["report"].get("timings_ms", {})) for r in runs]),
            "run_wall_ms": summarise(walls),
            "peak_linear_memory_bytes": max(r["linear_memory_bytes"] for r in runs),
            "instantiate_ms_median": round(median([r["instantiate_ms"] for r in runs]), 1),
            "cold_download": download_sizes(files),
            "runs": [{**{k: v for k, v in r.items() if k != "report"},
                      "timings_ms": r["report"].get("timings_ms"), "proof_bytes": r["report"].get("proof_bytes"),
                      "verified": r["report"].get("verified")} for r in runs],
            "report": runs[-1]["report"],
        },
    }
    for f in report["prover"]["cold_download"]["files"]:
        f["path"] = os.path.relpath(f["path"], ROOT)
    text = json.dumps(report, indent=2) + "\n"
    pr = report["prover"]
    sys.stderr.write(f"{args.env} n={args.n} {args.fn}{args.extra}: prover {pr['prover_ms']['median']} ms, "
                     f"run {pr['run_wall_ms']['median']} ms, memory {pr['peak_linear_memory_bytes']}\n")
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
