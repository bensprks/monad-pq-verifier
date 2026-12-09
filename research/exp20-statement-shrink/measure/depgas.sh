#!/bin/bash
# Poseidon2 vectors -> Solidity -> vector tests -> deposit gas on anvil --network monad.
set -euo pipefail
W=/work/work; P=$W/depgas
cd /work/repo/prover && cargo build --release --bin p2vectors 2>&1 | tail -1
/work/target/release/p2vectors > $W/p2vectors.json
mkdir -p $P
cat > $P/foundry.toml <<'TOML'
[profile.default]
src = "src"
test = "test"
out = "out"
solc = "0.8.30"
evm_version = "prague"
optimizer = true
optimizer_runs = 1_000_000
via_ir = false
bytecode_hash = "none"
TOML
python3 -I $W/gen_p2sol.py $W/p2vectors.json $P
cd $P && (time forge build --skip test) 2>&1 | tail -6 && forge test 2>&1 | tail -6
forge build --sizes 2>&1 | grep -E "P2Tree|Keccak4Tree|P2Bench" || true
python3 -I $W/depgas.py /work/repo $P $W/depgas.json
echo DEPGAS-DONE
