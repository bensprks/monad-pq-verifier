#!/usr/bin/env bash
# Reproduce every on-chain and soundness figure in this experiment's README,
# and build the client benchmark. Client timings are a separate step: run
# ./bench.sh afterwards, on an otherwise idle machine.
#
# Needs: Foundry 1.9.0 (anvil --network monad); solc 0.8.30 (svm's default
# location, which `forge build` in experiments/01-monad-cost-model fills, or
# set SOLC); Rust 1.96.0 with the wasm32-wasip1 target (pinned in
# native/rust-toolchain.toml; the first build fetches Plonky3 at 0d80373 and
# arkworks 0.5.0).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here"

# 1. Field definitions: irreducibility, inverses, Frobenius, the P191 proof.
python3 -I fields.py

# 2. On-chain kernels, twice: solc's default Yul optimizer, and with its step
#    sequence emptied (YUL_SEQ=":"), which avoids the stack-compressor
#    rematerialisation that doubles some multiplications. The README reports
#    the cheaper of the two per kernel. About 12 minutes each. measure.py
#    regenerates the Yul (out/kernels/) first; every transaction goes to
#    results/raw/, which git ignores.
python3 -I measure.py --out results/raw/solc-default
YUL_SEQ=":" python3 -I measure.py --out results/raw/solc-no-yul-steps

# 3. Edge cases of the range check: p - 1 accepted, p and all-ones rejected,
#    in every coefficient position.
python3 -I boundary.py --out results/boundary.json

# 4. Proven reach of each field (pure computation).
python3 -I reach.py --out results/reach.json

# 5. Build the client benchmark, natively and for WASI.
(cd native && cargo build --release --locked && cargo build --release --locked --target wasm32-wasip1)

# 6. Tables in the README's Results section.
python3 -I summarize.py --readme
