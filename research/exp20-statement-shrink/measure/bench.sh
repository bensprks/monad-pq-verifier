#!/bin/bash
# Build the repo with the Experiment 20 verifiers and benchmark them on anvil --network monad.
set -euo pipefail
cd /work/repo
forge build 2>&1 | tail -2
forge build --sizes 2>&1 | grep -E "StarkVerifier|HidingFriVerifier" | grep -E "K20|K3TS|K2P|P2P|HidingFriVerifier " || true
python3 -I scripts/bench_stark.py test/fixtures/exp20/* --mutations 8 --noncanonical-limit 64 --json-out /work/work/bench_exp20.json --summary-md /work/work/bench_exp20.md
echo BENCH-DONE
