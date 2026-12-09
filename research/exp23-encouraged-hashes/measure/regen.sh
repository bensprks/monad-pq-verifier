#!/bin/bash
# Proofs, fixtures, generated verifiers and the deployable custom-evaluator verifiers for the Rescue
# withdrawal AIR (k = 2, 2^8 rows), Experiment 20's §14.8 FRI settings.
set -euo pipefail
S=/work/target/release/monad-pq-stark
OUT=/work/repo/test/fixtures/exp23
SOL=/work/repo/test/stark/exp23
G=/work/work/exp23/measure/gen_rescue_eval.py
g24="--ood-pow 24 --batch-pow 24 --query-pow 24 --commit-pow 20"
gen() { local name=$1; shift
  $S --air rescue --rounds-per-row 2 --log-height 8 --proofs 3 --seed 23 $g24 --contract-name ${name}StarkVerifier --write-layout \
     --out-dir $OUT/$name --sol-out $SOL/${name}StarkVerifier.sol --max-log-arity 2 --log-final-poly 5 "$@" 2>&1 | tail -2
  python3 -I $G $SOL/${name}StarkVerifier.sol $SOL/${name}VStarkVerifier.sol ${name}VStarkVerifier 2 8
  rm -rf $OUT/${name}V && cp -r $OUT/$name $OUT/${name}V
  python3 -I -c "import json,sys; p=sys.argv[1]; d=json.load(open(p)); d['contract']=sys.argv[2]; json.dump(d,open(p,'w'),indent=1)" $OUT/${name}V/fixture.json ${name}VStarkVerifier
}
gen R100B12 --log-blowup 12 --queries 13
gen R100B11 --log-blowup 11 --queries 14
gen R128B12 --log-blowup 12 --queries 18
wc -c $SOL/*.sol
echo REGEN-DONE
