#!/bin/bash
# Table-driven (vm_p2.py) Poseidon2 path verifiers: compile and benchmark on anvil --network monad
# with the normal limits (128 KiB code, 30M transaction gas cap).
set -euo pipefail
cd /work/repo
for n in P2P100B13 P2P128 P2P100; do
  c=${n}VStarkVerifier
  rm -rf /work/work/out_v$n out/$c.sol
  forge build test/stark/exp20/$c.sol --out /work/work/out_v$n --cache-path /work/work/cache_v$n
  mkdir -p out/$c.sol && cp /work/work/out_v$n/$c.sol/$c.json out/$c.sol/
done
python3 -I scripts/bench_stark.py test/fixtures/exp20/P2P100B13V test/fixtures/exp20/P2P128V test/fixtures/exp20/P2P100V \
  --mutations 8 --noncanonical-limit 64 --json-out /work/work/bench_p2v.json --summary-md /work/work/bench_p2v.md
echo BENCH-DONE
