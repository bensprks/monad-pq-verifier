#!/bin/bash
# Withdrawal with the L0 branch (Poseidon2PathL0Air): build the prover, proofs, fixtures, table-driven
# (--inline) verifiers, benchmark on anvil --network monad.
set -euo pipefail
cp /work/work/airs_exp20.rs /work/repo/prover/src/bin/monad-pq-stark/airs_exp20.rs
python3 -I /work/work/patch_prover2.py /work/repo/prover
(cd /work/repo/prover && cargo build --release --bin monad-pq-stark 2>&1 | tail -2)
S=/work/target/release/monad-pq-stark
OUT=/work/repo/test/fixtures/exp20
SOL=/work/repo/test/stark/exp20
gen() { local name=$1; shift
  $S --air p2pathl0 --proofs 3 --seed 20 --contract-name ${name}StarkVerifier --write-layout \
     --out-dir $OUT/$name --sol-out $SOL/${name}StarkVerifier.sol --log-height 6 --max-log-arity 2 --log-final-poly 5 "$@" 2>&1 | tail -1
  python3 -I /work/work/vm_p2.py $SOL/${name}StarkVerifier.sol $SOL/${name}IStarkVerifier.sol ${name}IStarkVerifier --inline
  rm -rf $OUT/${name}I && cp -r $OUT/$name $OUT/${name}I
  python3 -I -c "import json,sys; p=sys.argv[1]; d=json.load(open(p)); d['contract']=sys.argv[2]; json.dump(d,open(p,'w'),indent=1)" $OUT/${name}I/fixture.json ${name}IStarkVerifier
}
g24="--ood-pow 24 --batch-pow 24 --query-pow 24 --commit-pow 20"
gen P2L0P100B12 --log-blowup 12 --queries 13 $g24
gen P2L0P128B12 --log-blowup 12 --queries 18 $g24
gen P2L0P128B13Q26 --log-blowup 13 --queries 16 --ood-pow 26 --batch-pow 26 --query-pow 26 --commit-pow 20
cd /work/repo
for n in P2L0P100B12 P2L0P128B12 P2L0P128B13Q26; do
  c=${n}IStarkVerifier
  rm -rf /work/work/out_l0$n /work/work/bench_l0_$n.json out/$c.sol
  forge build test/stark/exp20/$c.sol --out /work/work/out_l0$n --cache-path /work/work/cache_l0$n
  mkdir -p out/$c.sol && cp /work/work/out_l0$n/$c.sol/$c.json out/$c.sol/
  python3 -I scripts/bench_stark.py test/fixtures/exp20/${n}I --mutations 8 --noncanonical-limit 64 --json-out /work/work/bench_l0_$n.json
done
echo REGENL0-DONE
