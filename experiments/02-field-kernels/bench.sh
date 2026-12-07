#!/usr/bin/env bash
# Client timings: one multiplication, addition and inversion per field, single
# thread, natively and as WASM (V8 through Node's WASI). Uses the binaries
# run.sh builds and compiles nothing. Run it on an otherwise idle machine;
# results/native.json records the host and the load average before and after.
#
#   ./bench.sh              # 7 timed runs per figure, best kept
#   ./bench.sh --runs 1     # quick check that everything runs
#
# Needs Node >= 20 for the WASM run.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here"

uptime
python3 -I native_bench.py --out results/native.json "$@"
uptime
python3 -I summarize.py --readme > /dev/null
