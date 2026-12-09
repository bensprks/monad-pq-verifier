#!/bin/bash
# Cost stand-ins for the 128-bit Poseidon2 path picks that need query PoW 30-32 (a wider PoW witness):
# the same FRI shape (b11 q18; b13 q15) with side PoW 26 and query PoW 24. The verifier's PoW check costs
# the same whatever its bit count, so bytes and gas equal those of the qp30/qp32 configurations with
# today's one-element witness (the wide witness adds 4 bytes per widened site). Not sound at 128 bits.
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
gen P2P128B11Q18S --log-blowup 11 --queries 18 --ood-pow 26 --batch-pow 26 --query-pow 24 --commit-pow 20
gen P2P128B13Q15S --log-blowup 13 --queries 15 --ood-pow 26 --batch-pow 26 --query-pow 24 --commit-pow 20
cd /work/repo
for n in P2P128B11Q18S P2P128B13Q15S; do
  c=${n}IStarkVerifier
  rm -rf /work/work/out_wide$n /work/work/bench_wide_$n.json out/$c.sol
  forge build test/stark/exp20/$c.sol --out /work/work/out_wide$n --cache-path /work/work/cache_wide$n
  mkdir -p out/$c.sol && cp /work/work/out_wide$n/$c.sol/$c.json out/$c.sol/
  python3 -I scripts/bench_stark.py test/fixtures/exp20/${n}I --mutations 8 --noncanonical-limit 64 --json-out /work/work/bench_wide_$n.json
done
echo REGENWIDE-DONE
