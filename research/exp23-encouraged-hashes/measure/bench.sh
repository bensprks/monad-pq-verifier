#!/bin/bash
# Deployable custom-evaluator verifiers (V) and the generator's straight-line verifier (R100B12):
# forge build each, then scripts/bench_stark.py on anvil --network monad with mutations.
set -euo pipefail
cd /work/repo
mv test/stark/exp23 /work/work/exp23_sol_aside
(time forge build --skip test --skip script) 2>&1 | grep -E "Compiler run|rror|real" | head -5
mv /work/work/exp23_sol_aside test/stark/exp23
for c in ${CONTRACTS:-R100B12V R100B11V R128B12V R100B12}; do
  n=${c}StarkVerifier
  rm -rf /work/work/out_$c out/$n.sol
  (time forge build test/stark/exp23/$n.sol --out /work/work/out_$c --cache-path /work/work/cache_$c) 2>&1 | grep -E "Compiler run|rror|real" | head -5
  mkdir -p out/$n.sol && cp /work/work/out_$c/$n.sol/$n.json out/$n.sol/
  python3 -I -c "import json,sys; d=json.load(open(sys.argv[1])); print(sys.argv[2], 'runtime bytes', (len(d['deployedBytecode']['object'])-2)//2)" out/$n.sol/$n.json $c
  python3 -I scripts/bench_stark.py test/fixtures/exp23/$c --mutations 8 --noncanonical-limit 64 --json-out /work/work/bench_$c.json 2>&1 | tail -4 || true
  echo BENCH-$c-DONE
done
