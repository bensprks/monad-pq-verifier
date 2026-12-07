#!/usr/bin/env python3
"""Time a keccak-xN prover's native CLI, keeping every run's JSON report.

Same method as harness/measure_prover.py (each run is a fresh process under
/usr/bin/time, warm-up first, median and p95 wall time, peak RSS), but that
script keeps only the last 2 KB of stdout, and these provers print a larger
report whose internal timings (witness, proving) are what the README compares.
So this records, per run, the process wall time, peak RSS and the report's
`timings_ms`, and summarises both.

  python3 -I measure_native.py --env native-16t --threads 16 --out results/prover/x.json \
      -- provers/plonky3/target/release/prove --n 20
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "harness"))

from measure_prover import median, percentile  # noqa: E402
from provenance import provenance  # noqa: E402


def prover_ms(timings: dict) -> float:
    """Witness generation plus proving (with serialization), as each prover reports it."""
    return sum(v for k, v in timings.items() if k in ("witness", "prove"))


def run_once(cmd, threads: int) -> dict:
    darwin = platform.system() == "Darwin"
    env = dict(os.environ, RAYON_NUM_THREADS=str(threads))
    start = time.perf_counter()
    proc = subprocess.run(["/usr/bin/time", "-l" if darwin else "-v"] + cmd,
                          capture_output=True, text=True, env=env)
    wall_ms = (time.perf_counter() - start) * 1000
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout[-4000:] + proc.stderr[-4000:])
        raise SystemExit(f"command failed ({proc.returncode}): {' '.join(cmd)}")
    if darwin:
        m = re.search(r"(\d+)\s+maximum resident set size", proc.stderr)
        peak = int(m.group(1)) if m else None
    else:
        m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", proc.stderr)
        peak = int(m.group(1)) * 1024 if m else None
    report = json.loads(proc.stdout.strip().splitlines()[-1])
    return {"wall_ms": wall_ms, "peak_rss_bytes": peak, "report": report}


def summarise(values):
    return {"median": round(median(values), 1), "p95": round(percentile(values, 0.95), 1),
            "min": round(min(values), 1)}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--env", required=True)
    p.add_argument("--threads", type=int, required=True)
    p.add_argument("--reps", type=int, default=5)
    p.add_argument("--warmup", type=int, default=1)
    p.add_argument("--out", required=True)
    p.add_argument("cmd", nargs=argparse.REMAINDER)
    args = p.parse_args(argv)
    cmd = args.cmd[1:] if args.cmd[:1] == ["--"] else args.cmd

    for _ in range(args.warmup):
        run_once(cmd, args.threads)
    runs = [run_once(cmd, args.threads) for _ in range(args.reps)]
    reports = [r["report"] for r in runs]
    out = {
        "provenance": provenance(),
        "prover": {
            "env": args.env,
            "threads": args.threads,
            "command": [os.path.relpath(cmd[0], ROOT) if os.path.isabs(cmd[0]) else cmd[0]] + cmd[1:],
            "reps": args.reps,
            "warmup": args.warmup,
            "prover_ms": summarise([prover_ms(r.get("timings_ms", {})) for r in reports]),
            "process_wall_ms": summarise([r["wall_ms"] for r in runs]),
            "peak_rss_bytes": max(r["peak_rss_bytes"] or 0 for r in runs) or None,
            "runs": [{"wall_ms": round(r["wall_ms"], 1), "peak_rss_bytes": r["peak_rss_bytes"],
                      "timings_ms": r["report"].get("timings_ms"), "proof_bytes": r["report"].get("proof_bytes"),
                      "verified": r["report"].get("verified")} for r in runs],
            "report": reports[-1],
        },
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w") as f:
        f.write(json.dumps(out, indent=2) + "\n")
    print(f"{args.env} {' '.join(cmd[1:])}: prover {out['prover']['prover_ms']['median']} ms, "
          f"wall {out['prover']['process_wall_ms']['median']} ms, rss {out['prover']['peak_rss_bytes']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
