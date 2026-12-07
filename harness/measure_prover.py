#!/usr/bin/env python3
"""Time a prover command and record its peak memory.

Runs the command under /usr/bin/time (-l on macOS, -v on Linux) for a number
of repetitions, after optional warm-up runs, and reports wall time and the
largest peak resident set size seen.

Example:
  python3 harness/measure_prover.py --reps 5 --warmup 1 --env native-4t \
      --download pkg/prover_bg.wasm --download params.bin \
      --out results/prover.json -- ./target/release/prove --threads 4

Browser (WASM) proving is measured in the page itself; see docs/metrics.md.
"""

from __future__ import annotations

import argparse
import gzip
import json
import math
import os
import platform
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from provenance import provenance  # noqa: E402


def percentile(values, pct: float) -> float:
    """Nearest-rank percentile."""
    ordered = sorted(values)
    rank = max(1, math.ceil(pct * len(ordered) - 1e-9))
    return ordered[min(rank, len(ordered)) - 1]


def median(values) -> float:
    ordered = sorted(values)
    mid = len(ordered) // 2
    return ordered[mid] if len(ordered) % 2 else (ordered[mid - 1] + ordered[mid]) / 2


def time_once(cmd) -> dict:
    darwin = platform.system() == "Darwin"
    wrapper = ["/usr/bin/time", "-l" if darwin else "-v"]
    start = time.perf_counter()
    proc = subprocess.run(wrapper + cmd, capture_output=True, text=True)
    wall_ms = (time.perf_counter() - start) * 1000
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout[-4000:] + proc.stderr[-4000:])
        raise SystemExit(f"command failed with exit code {proc.returncode}: {' '.join(cmd)}")
    if darwin:
        rss = re.search(r"(\d+)\s+maximum resident set size", proc.stderr)
        footprint = re.search(r"(\d+)\s+peak memory footprint", proc.stderr)
        peak = int(rss.group(1)) if rss else None
        extra = {"peak_footprint_bytes": int(footprint.group(1)) if footprint else None}
    else:
        rss = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", proc.stderr)
        peak = int(rss.group(1)) * 1024 if rss else None
        extra = {}
    return {"wall_ms": wall_ms, "peak_rss_bytes": peak, **extra, "stdout_tail": proc.stdout[-2000:]}


def download_sizes(paths) -> dict:
    files = []
    for path in paths:
        with open(path, "rb") as f:
            blob = f.read()
        files.append({"path": path, "bytes": len(blob), "gzip_bytes": len(gzip.compress(blob, 9))})
    return {
        "files": files,
        "bytes": sum(f["bytes"] for f in files),
        "gzip_bytes": sum(f["gzip_bytes"] for f in files),
    }


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--reps", type=int, default=5)
    p.add_argument("--warmup", type=int, default=1)
    p.add_argument("--env", required=True, help="label for where it ran, e.g. native-4t, native-1t")
    p.add_argument("--download", action="append", default=[],
                   help="a file the client must download before proving (repeatable)")
    p.add_argument("--out", help="write JSON here instead of stdout")
    p.add_argument("cmd", nargs=argparse.REMAINDER, help="-- then the prover command")
    args = p.parse_args(argv)
    cmd = args.cmd[1:] if args.cmd[:1] == ["--"] else args.cmd
    if not cmd:
        p.error("give the prover command after --")

    for _ in range(args.warmup):
        time_once(cmd)
    runs = [time_once(cmd) for _ in range(args.reps)]
    walls = [r["wall_ms"] for r in runs]
    peaks = [r["peak_rss_bytes"] for r in runs if r["peak_rss_bytes"] is not None]
    report = {
        "provenance": provenance(),
        "prover": {
            "env": args.env,
            "command": cmd,
            "reps": args.reps,
            "warmup": args.warmup,
            "time_ms_median": round(median(walls), 1),
            "time_ms_p95": round(percentile(walls, 0.95), 1),
            "time_ms_min": round(min(walls), 1),
            "peak_rss_bytes": max(peaks) if peaks else None,
            "cold_download": download_sizes(args.download) if args.download else None,
            "runs": [{k: v for k, v in r.items() if k != "stdout_tail"} for r in runs],
            "last_stdout_tail": runs[-1]["stdout_tail"],
        },
    }
    text = json.dumps(report, indent=2) + "\n"
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
