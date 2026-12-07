#!/usr/bin/env python3
"""Time a prover command and record its peak memory.

Runs the command under /usr/bin/time (-l on macOS, -v on Linux) for a number
of repetitions, after optional warm-up runs, and reports wall time and the
largest peak resident set size seen.

Every run holds the machine-wide timing lock and waits for a quiet machine
first (see quiet.py). Each repetition records how many cores other work kept
busy while it ran; a repetition above the limit is discarded and retried. If
the machine never gets quiet the command is not timed, unless --allow-busy is
given, and then the report says "quiet": false.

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

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import quiet  # noqa: E402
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
    with quiet.Window() as w:
        proc = subprocess.run(wrapper + cmd, capture_output=True, text=True)
    wall_ms = w.result["wall_s"] * 1000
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
    return {
        "wall_ms": wall_ms,
        "peak_rss_bytes": peak,
        **extra,
        "own_cores": w.result["own_cores"],
        "background_cores": w.result["background_cores"],
        "stdout_tail": proc.stdout[-2000:],
    }


def _busy(run: dict, max_cores: float) -> bool:
    bg = run["background_cores"]
    return bg is None or bg > max_cores


def timed_runs(cmd, warmup: int, reps: int, max_cores: float, wait_s: float, retries: int, allow_busy: bool,
               log=sys.stderr) -> dict:
    """Warm up, then time reps runs, each on a quiet machine where possible."""
    discarded = 0
    waits = []

    def one(label):
        nonlocal discarded
        for attempt in range(retries + 1):
            ready = quiet.wait_quiet(max_cores, 0 if allow_busy else wait_s, log)
            waits.append(ready["waited_s"])
            if not ready["quiet"] and not allow_busy:
                raise SystemExit(
                    f"the machine did not get quiet within {wait_s:.0f} s "
                    f"({ready['background_cores']} other cores busy); not timing. "
                    "Use --allow-busy for a smoke test.")
            run = time_once(cmd)
            if not _busy(run, max_cores) or attempt == retries:
                return run
            discarded += 1
            log.write(f"measure_prover: {label} ran beside {run['background_cores']} busy cores; retrying\n")
            log.flush()
        raise AssertionError("unreachable")

    for i in range(warmup):
        one(f"warm-up {i + 1}")
    runs = [one(f"repetition {i + 1}") for i in range(reps)]
    bgs = [r["background_cores"] for r in runs]
    return {
        "runs": runs,
        "quiet": not any(_busy(r, max_cores) for r in runs),
        "max_background_cores": max_cores,
        "background_cores_max": None if None in bgs else max(bgs),
        "discarded_busy_runs": discarded,
        "quiet_wait_s": round(sum(waits), 1),
    }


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
    p.add_argument("--max-background-cores", type=float, default=quiet.DEFAULT_MAX_BACKGROUND_CORES,
                   help="a repetition is valid only if other work kept at most this many cores busy")
    p.add_argument("--wait-quiet", type=float, default=quiet.DEFAULT_WAIT_QUIET_S,
                   help="seconds to wait for a quiet machine before each repetition")
    p.add_argument("--retries", type=int, default=2, help="re-runs allowed for a repetition taken on a busy machine")
    p.add_argument("--allow-busy", action="store_true",
                   help="time even on a busy machine (smoke tests only); the report says quiet: false")
    p.add_argument("cmd", nargs=argparse.REMAINDER, help="-- then the prover command")
    args = p.parse_args(argv)
    cmd = args.cmd[1:] if args.cmd[:1] == ["--"] else args.cmd
    if not cmd:
        p.error("give the prover command after --")

    with quiet.lock(" ".join(cmd)) as lock_wait:
        timing = timed_runs(cmd, args.warmup, args.reps, args.max_background_cores, args.wait_quiet,
                            args.retries, args.allow_busy)
    runs = timing.pop("runs")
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
            **timing,
            "lock_wait_s": lock_wait,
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
