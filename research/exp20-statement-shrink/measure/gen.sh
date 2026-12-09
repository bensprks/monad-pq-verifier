#!/bin/bash
# Generate exp20 measurement fixtures and verifiers (runs inside the build container).
set -euo pipefail
S=/work/target/release/monad-pq-stark
OUT=/work/repo/test/fixtures/exp20
SOL=/work/repo/test/stark/exp20
mkdir -p $OUT $SOL
g24="--ood-pow 24 --batch-pow 24 --query-pow 24 --commit-pow 20"
gen() { # name air extra...
  local name=$1 air=$2; shift 2
  local t0=$(date +%s)
  $S --air $air --proofs 3 --seed 20 $g24 --contract-name ${name}StarkVerifier --write-layout \
     --out-dir $OUT/$name --sol-out $SOL/${name}StarkVerifier.sol "$@" 2>&1 | tail -1
  echo "$name gen_s=$(( $(date +%s) - t0 ))"
}
gen K20P100 wide --width 441 --log-height 13 --log-blowup 6 --max-log-arity 3 --log-final-poly 6 --queries 26
gen K20P128 wide --width 441 --log-height 13 --log-blowup 6 --max-log-arity 3 --log-final-poly 6 --queries 36
gen K3TSP100 wide --width 441 --log-height 12 --log-blowup 7 --max-log-arity 3 --log-final-poly 5 --queries 22
gen K3TSP128 wide --width 441 --log-height 12 --log-blowup 7 --max-log-arity 3 --log-final-poly 5 --queries 31
gen K2P100 wide --width 441 --log-height 10 --log-blowup 9 --max-log-arity 3 --log-final-poly 6 --queries 17
gen K2P128 wide --width 441 --log-height 10 --log-blowup 9 --max-log-arity 3 --log-final-poly 6 --queries 24
gen P2P100 p2path --log-height 6 --log-blowup 14 --max-log-arity 2 --log-final-poly 5 --queries 11
gen P2P128 p2path --log-height 6 --log-blowup 13 --max-log-arity 2 --log-final-poly 5 --queries 17
echo GEN-DONE
