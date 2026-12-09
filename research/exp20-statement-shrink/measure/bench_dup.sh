#!/bin/bash
# Control for the interpreter's cost: P2P100B13 with every run executed twice (vm_p2.py --dup).
set -euo pipefail
cd /work/repo
c=P2P100B13DStarkVerifier
rm -rf /work/work/out_dup out/$c.sol
forge build test/stark/exp20/$c.sol --out /work/work/out_dup --cache-path /work/work/cache_dup
mkdir -p out/$c.sol && cp /work/work/out_dup/$c.sol/$c.json out/$c.sol/
python3 -I scripts/bench_stark.py test/fixtures/exp20/P2P100B13D --mutations 2 --noncanonical-limit 4 --json-out /work/work/bench_dup.json
echo DUP-DONE
