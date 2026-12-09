#!/bin/bash
# Rescue tree insert (single) and batched compaction (B = 32, 64) on anvil --network monad, with
# Experiment 20's contracts and gas scripts; vector tests first.
set -euo pipefail
W=/work/work; P=$W/depgas
cd $P && forge build --skip test 2>&1 | tail -2 && forge test 2>&1 | tail -6
forge build --sizes 2>&1 | grep -E "P2Tree|P2Bench|L0Pool" || true
python3 -I $W/gen20/depgas.py /work/repo $P $W/depgas.json 2>&1 | tail -5
python3 -I $W/gen20/depgas_batch.py /work/repo $P $W/depgas_batch.json 2>&1 | tail -5
echo DEPGAS-DONE
