#!/usr/bin/env python3
"""Client-side cost per field: build and run native/ (Rust), natively and as
WASM under Node's WASI (V8), and write results/native.json.

  python3 native_bench.py [--runs 7] [--no-wasm]

Timed runs share the machine with other experiments. If MEASURE_LOCK names a
directory path, the run holds it (atomic mkdir) while it times, and records
the 1-minute load average at the start of each timed unit.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "harness"))

from provenance import provenance  # noqa: E402

NATIVE = os.path.join(HERE, "native")
BIN = os.path.join(NATIVE, "target", "release", "field-kernels-native")
WASM = os.path.join(NATIVE, "target", "wasm32-wasip1", "release", "field-kernels-native.wasm")
PLONKY3_REV = "0d803737b681774186cd283b1fd2d8e493655c82"


class Lock:
    def __init__(self, path):
        self.path = path

    def __enter__(self):
        if self.path:
            while True:
                try:
                    os.mkdir(self.path)
                    break
                except FileExistsError:
                    time.sleep(5)
            with open(os.path.join(self.path, "owner"), "w") as fh:
                fh.write(f"exp02 native_bench {os.getpid()} {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n")
        return self

    def __exit__(self, *exc):
        if self.path:
            shutil.rmtree(self.path, ignore_errors=True)


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw)


def timed(cmd, lock):
    with Lock(lock):
        load = os.getloadavg()[0]
        out = run(cmd, cwd=NATIVE).stdout
    res = json.loads(out)
    res["load_avg_1min_at_start"] = round(load, 2)
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=7)
    ap.add_argument("--no-wasm", action="store_true")
    ap.add_argument("--out", default=os.path.join(HERE, "results", "native.json"))
    args = ap.parse_args()
    lock = os.environ.get("MEASURE_LOCK")

    run(["cargo", "build", "--release", "--locked"], cwd=NATIVE)
    report = {
        "provenance": provenance(ROOT),
        "rustc": run(["rustc", "--version"], cwd=NATIVE).stdout.strip(),
        "plonky3_rev": PLONKY3_REV,
        "method": "single thread, scalar (no SIMD packing); best of N runs; see native/src/main.rs",
        "native": timed([BIN, str(args.runs)], lock),
    }
    if not args.no_wasm:
        try:
            run(["cargo", "build", "--release", "--locked", "--target", "wasm32-wasip1"], cwd=NATIVE)
            report["node"] = run(["node", "--version"]).stdout.strip()
            report["wasm"] = timed(["node", "run_wasi.mjs", WASM, str(args.runs)], lock)
        except (subprocess.CalledProcessError, FileNotFoundError) as e:
            report["wasm"] = {"skipped": f"{type(e).__name__}: {getattr(e, 'stderr', '') or e}"[:500]}
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w") as fh:
        json.dump(report, fh, indent=1)
        fh.write("\n")
    for env in ("native", "wasm"):
        fields = report.get(env, {}).get("fields", {})
        for name, r in fields.items():
            print(f"  {env:6} {name:15} mul {r['mul_latency_ns']:8.2f} ns  (throughput {r['mul_throughput_ns']:7.2f})"
                  f"  add {r['add_latency_ns']:6.2f}  inv {r['inv_latency_ns']:9.1f}")


if __name__ == "__main__":
    main()
