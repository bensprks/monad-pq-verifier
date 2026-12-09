#!/bin/bash
# Batched compaction above the 30M transaction cap: anvil without the cap, to measure the cost.
set -euo pipefail
export PATH=/work/work/nolimit:$PATH
python3 -I /work/work/gen20/depgas_batch.py /work/repo /work/work/depgas /work/work/depgas_batch.json 2>&1 | tail -5
echo DEPGASB-DONE
