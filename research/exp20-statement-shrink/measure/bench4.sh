#!/bin/bash
# Straight-line (--reload) Poseidon2 path verifiers are ~464 KB: not deployable on Monad. Measure
# them on anvil without the code-size limit and the transaction gas cap (verification itself stays
# far below 30M), as the gas of straight-line constraint evaluation.
set -euo pipefail
mkdir -p /work/work/anvil-nolimit && cp /work/work/anvil_nolimit.sh /work/work/anvil-nolimit/anvil && chmod +x /work/work/anvil-nolimit/anvil
export PATH=/work/work/anvil-nolimit:$PATH
cd /work/repo
python3 -I scripts/bench_stark.py test/fixtures/exp20/P2P100B13R test/fixtures/exp20/P2P128R test/fixtures/exp20/P2P100R \
  --mutations 8 --noncanonical-limit 64 --json-out /work/work/bench_p2r.json --summary-md /work/work/bench_p2r.md
echo BENCH-DONE
