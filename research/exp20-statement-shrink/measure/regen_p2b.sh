#!/bin/bash
set -euo pipefail
S=/work/target/release/monad-pq-stark
OUT=/work/repo/test/fixtures/exp20
SOL=/work/repo/test/stark/exp20
cd /work/repo/prover && cargo build --release --bin monad-pq-stark 2>&1 | grep -E "^(error|warning)|Finished" | head -20
g24="--ood-pow 24 --batch-pow 24 --query-pow 24 --commit-pow 20"
gen() { local name=$1 air=$2; shift 2
  $S --air $air --proofs 3 --seed 20 $g24 --contract-name ${name}StarkVerifier --write-layout \
     --out-dir $OUT/$name --sol-out $SOL/${name}StarkVerifier.sol "$@" 2>&1 | tail -1; }
gen P2P100 p2path --log-height 6 --log-blowup 14 --max-log-arity 2 --log-final-poly 5 --queries 11
gen P2P100B13 p2path --log-height 6 --log-blowup 13 --max-log-arity 2 --log-final-poly 5 --queries 12
gen P2P128 p2path --log-height 6 --log-blowup 13 --max-log-arity 2 --log-final-poly 5 --queries 17
for a in fib mix bool; do $S --air $a --seed 42 --proofs 1 --sol-out /work/work/chk_$a.sol > /dev/null 2>&1; done
cd /work/repo && for a in Fibonacci:fib CubicMix:mix Bool:bool; do n=${a%%:*}; k=${a##*:}; \
  diff <(sed 1,5d test/stark/generated/${n}StarkVerifier.sol) <(sed 1,5d /work/work/chk_$k.sol) > /dev/null && echo "$k codegen unchanged" || echo "$k codegen DIFFERS"; done
grep -c "function _ec\|function _fold" $SOL/P2P100StarkVerifier.sol
echo REGEN-DONE
