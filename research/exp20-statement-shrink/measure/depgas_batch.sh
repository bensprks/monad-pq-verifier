#!/bin/bash
# Batched deposits (L0 buffer + L1 subtree insert): generate, test against Python, measure on anvil --network monad.
set -euo pipefail
W=/work/work; P=$W/depgas
cp $W/gen_p2sol.py $W/gen_batch.py /tmp/ 2>/dev/null || true
python3 -I $W/gen_batch.py $W/p2vectors.json $P
cd $P && forge build --skip test 2>&1 | tail -3 && forge test --match-contract BatchTest 2>&1 | tail -4
forge build --sizes 2>&1 | grep -E "L0Pool" || true
python3 -I $W/depgas_batch.py /work/repo $P $W/depgas_batch.json
echo DEPBATCH-DONE
