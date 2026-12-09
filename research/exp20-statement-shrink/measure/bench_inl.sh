#!/bin/bash
# Yul VM with operation bodies inlined into the run loops (vm_p2.py --inline), the seven Poseidon2 configurations (VARIANTS selects a subset).
set -euo pipefail
cd /work/repo
for v in ${VARIANTS:-P2P100 P2P100B13 P2P100B12 P2P100B11 P2P128 P2P128B12 P2P128B11}; do
  c=${v}IStarkVerifier
  rm -rf /work/work/out_inl_$v /work/work/bench_inl_$v.json out/$c.sol
  forge build test/stark/exp20/$c.sol --out /work/work/out_inl_$v --cache-path /work/work/cache_inl_$v
  mkdir -p out/$c.sol && cp /work/work/out_inl_$v/$c.sol/$c.json out/$c.sol/
  python3 -I scripts/bench_stark.py test/fixtures/exp20/${v}I --mutations 8 --noncanonical-limit 64 --json-out /work/work/bench_inl_$v.json
  echo INL-$v-DONE
done
