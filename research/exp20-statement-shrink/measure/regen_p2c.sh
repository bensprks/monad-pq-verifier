#!/bin/bash
# Lower-blowup HidingFriPcs picks of the Poseidon2 path AIR (the b13/b14 picks miss 10 s in
# Chromium): proofs, fixtures, generated verifiers, table-driven verifiers, benchmark.
set -euo pipefail
S=/work/target/release/monad-pq-stark
OUT=/work/repo/test/fixtures/exp20
SOL=/work/repo/test/stark/exp20
g24="--ood-pow 24 --batch-pow 24 --query-pow 24 --commit-pow 20"
gen() { local name=$1; shift
  $S --air p2path --proofs 3 --seed 20 $g24 --contract-name ${name}StarkVerifier --write-layout \
     --out-dir $OUT/$name --sol-out $SOL/${name}StarkVerifier.sol --log-height 6 --max-log-arity 2 --log-final-poly 5 "$@" 2>&1 | tail -1
  python3 -I /work/work/vm_p2.py $SOL/${name}StarkVerifier.sol $SOL/${name}VStarkVerifier.sol ${name}VStarkVerifier
  rm -rf $OUT/${name}V && cp -r $OUT/$name $OUT/${name}V
  python3 -I -c "import json,sys; p=sys.argv[1]; d=json.load(open(p)); d['contract']=sys.argv[2]; json.dump(d,open(p,'w'),indent=1)" $OUT/${name}V/fixture.json ${name}VStarkVerifier
}
gen P2P100B12 --log-blowup 12 --queries 13
gen P2P100B11 --log-blowup 11 --queries 14
gen P2P128B12 --log-blowup 12 --queries 18
gen P2P128B11 --log-blowup 11 --queries 20
cd /work/repo
for n in P2P100B12 P2P100B11 P2P128B12 P2P128B11; do
  c=${n}VStarkVerifier
  rm -rf /work/work/out_v$n out/$c.sol
  forge build test/stark/exp20/$c.sol --out /work/work/out_v$n --cache-path /work/work/cache_v$n
  mkdir -p out/$c.sol && cp /work/work/out_v$n/$c.sol/$c.json out/$c.sol/
done
python3 -I scripts/bench_stark.py test/fixtures/exp20/P2P100B12V test/fixtures/exp20/P2P100B11V test/fixtures/exp20/P2P128B12V test/fixtures/exp20/P2P128B11V \
  --mutations 8 --noncanonical-limit 64 --json-out /work/work/bench_p2c.json --summary-md /work/work/bench_p2c.md
echo REGENC-DONE
