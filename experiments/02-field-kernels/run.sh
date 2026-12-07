#!/usr/bin/env bash
# Reproduce every number in this experiment's README.
# Needs: Foundry 1.9.0 (anvil --network monad), solc 0.8.30 (svm; `forge build`
# in experiments/01-monad-cost-model installs it, or set SOLC), Rust 1.96.0
# (pinned in native/rust-toolchain.toml; first build fetches Plonky3 at
# 0d80373 and arkworks 0.5.0 from crates.io), and Node >= 20 for the WASM run.
# Optional: MEASURE_LOCK=<dir> to serialise timed runs with other experiments.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here"

# 1. Field definitions (irreducibility, inverses, Frobenius, the P191 proof)
#    and the generated kernels are current.
python3 -I fields.py
python3 -I gen_kernels.py --check

# 2. On-chain kernels, twice: solc's default Yul optimizer, and with its step
#    sequence emptied (YUL_SEQ=":"), which avoids the stack-compressor
#    rematerialisation that doubles some multiplies. The README reports the
#    cheaper of the two per kernel. About 12 minutes each.
python3 -I measure.py --out results/solc-default
YUL_SEQ=":" python3 -I measure.py --out results/solc-no-yul-steps

# Edge cases of the range check: p - 1 accepted, p and all-ones rejected, in
# every coefficient position (seconds).
python3 -I boundary.py --out results/boundary.json

# 3. Proven reach of each field (pure computation).
python3 -I reach.py --out results/reach.json

# 4. Client side: native and WASM (V8 via Node's WASI).
python3 -I native_bench.py --out results/native.json

# 5. Tables (results/summary.md and the README's Results section).
python3 -I summarize.py --readme
