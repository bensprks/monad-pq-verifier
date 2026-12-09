#!/bin/bash
# 128-bit Poseidon2 path picks with heavier grinding (query PoW 26/28, side PoW 26): the query counts
# p3-security gives at 128 bits drop by one. Proofs, fixtures, table-driven (--inline) verifiers, benchmark.
set -euo pipefail
S=/work/target/release/monad-pq-stark
OUT=/work/repo/test/fixtures/exp20
SOL=/work/repo/test/stark/exp20
gen() { local name=$1; shift
  $S --air p2path --proofs 3 --seed 20 --contract-name ${name}StarkVerifier --write-layout \
     --out-dir $OUT/$name --sol-out $SOL/${name}StarkVerifier.sol --log-height 6 --max-log-arity 2 --log-final-poly 5 "$@" 2>&1 | tail -1
  python3 -I /work/work/vm_p2.py $SOL/${name}StarkVerifier.sol $SOL/${name}IStarkVerifier.sol ${name}IStarkVerifier --inline
  rm -rf $OUT/${name}I && cp -r $OUT/$name $OUT/${name}I
  python3 -I -c "import json,sys; p=sys.argv[1]; d=json.load(open(p)); d['contract']=sys.argv[2]; json.dump(d,open(p,'w'),indent=1)" $OUT/${name}I/fixture.json ${name}IStarkVerifier
}
gen P2P128B11Q26 --log-blowup 11 --queries 19 --ood-pow 24 --batch-pow 24 --query-pow 26 --commit-pow 20
gen P2P128B12Q28 --log-blowup 12 --queries 17 --ood-pow 24 --batch-pow 24 --query-pow 28 --commit-pow 20
gen P2P128B13Q26 --log-blowup 13 --queries 16 --ood-pow 26 --batch-pow 26 --query-pow 26 --commit-pow 20
cd /work/repo
for n in P2P128B11Q26 P2P128B12Q28 P2P128B13Q26; do
  c=${n}IStarkVerifier
  rm -rf /work/work/out_pow$n /work/work/bench_pow_$n.json out/$c.sol
  forge build test/stark/exp20/$c.sol --out /work/work/out_pow$n --cache-path /work/work/cache_pow$n
  mkdir -p out/$c.sol && cp /work/work/out_pow$n/$c.sol/$c.json out/$c.sol/
  python3 -I scripts/bench_stark.py test/fixtures/exp20/${n}I --mutations 8 --noncanonical-limit 64 --json-out /work/work/bench_pow_$n.json
done
echo REGENPOW-DONE
