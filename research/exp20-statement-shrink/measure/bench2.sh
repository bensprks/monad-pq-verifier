#!/bin/bash
# Benchmark with pre-compiled Poseidon2 verifiers (compiled separately, copied into out/).
set -euo pipefail
cd /work/repo
for n in P2P100 P2P128; do
  mkdir -p out/${n}StarkVerifier.sol && cp /work/work/out_$n/${n}StarkVerifier.sol/${n}StarkVerifier.json out/${n}StarkVerifier.sol/
done
ls out | grep -E "StarkVerifier|HidingFri" | head -20
python3 -I scripts/bench_stark.py test/fixtures/exp20/* --mutations 8 --noncanonical-limit 64 --json-out /work/work/bench_exp20.json --summary-md /work/work/bench_exp20.md
echo BENCH-DONE
