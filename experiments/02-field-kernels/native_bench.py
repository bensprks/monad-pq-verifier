#!/usr/bin/env python3
"""Client-side cost per field: time the prebuilt native/ binaries, natively and
as WASM under Node's WASI (V8), and write results/native.json.

  python3 native_bench.py [--runs 7] [--no-wasm] [--out results/native.json]

Build first (run.sh does): `cargo build --release --locked` and
`cargo build --release --locked --target wasm32-wasip1` in native/. This
script only times; it never compiles, so a timing run measures nothing but
the kernels. Run it on an otherwise idle machine: the record includes the
host and the load averages before and after each run.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "harness"))

from provenance import provenance  # noqa: E402

NATIVE = os.path.join(HERE, "native")
BIN = os.path.join(NATIVE, "target", "release", "field-kernels-native")
WASM = os.path.join(NATIVE, "target", "wasm32-wasip1", "release", "field-kernels-native.wasm")
PLONKY3_REV = "0d803737b681774186cd283b1fd2d8e493655c82"


def output(cmd) -> str:
    return subprocess.run(cmd, check=True, capture_output=True, text=True, cwd=NATIVE).stdout


def timed(cmd) -> dict:
    before = os.getloadavg()
    res = json.loads(output(cmd))
    after = os.getloadavg()
    res["load_avg_before"] = [round(x, 2) for x in before]
    res["load_avg_after"] = [round(x, 2) for x in after]
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=7, help="timed runs per figure; the best is kept")
    ap.add_argument("--no-wasm", action="store_true")
    ap.add_argument("--out", default=os.path.join(HERE, "results", "native.json"))
    args = ap.parse_args()

    missing = [p for p in [BIN] + ([] if args.no_wasm else [WASM]) if not os.path.exists(p)]
    if missing:
        raise SystemExit("not built: " + ", ".join(os.path.relpath(p, HERE) for p in missing)
                         + "\nbuild with: (cd native && cargo build --release --locked"
                         + " && cargo build --release --locked --target wasm32-wasip1)")

    report = {
        "provenance": provenance(ROOT),
        "rustc": output(["rustc", "--version"]).strip(),
        "plonky3_rev": PLONKY3_REV,
        "method": "single thread, scalar (no SIMD packing); best of --runs timed runs per figure; see native/src/main.rs",
        "native": timed([BIN, str(args.runs)]),
    }
    if not args.no_wasm:
        report["node"] = output(["node", "--version"]).strip()
        report["wasm"] = timed(["node", "run_wasi.mjs", WASM, str(args.runs)])

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w") as fh:
        json.dump(report, fh, indent=1)
        fh.write("\n")
    for env in ("native", "wasm"):
        r = report.get(env)
        if not r:
            continue
        print(f"  {env}: load average {r['load_avg_before'][0]} before, {r['load_avg_after'][0]} after")
        for name, f in r["fields"].items():
            print(f"    {name:15} mul {f['mul_latency_ns']:8.2f} ns (throughput {f['mul_throughput_ns']:7.2f})"
                  f"  add {f['add_latency_ns']:6.2f}  inv {f['inv_latency_ns']:9.1f}")


if __name__ == "__main__":
    main()
