#!/usr/bin/env bash
# Reproduce every figure in this experiment's README. No step is timed: gas on anvil is
# deterministic, and the Flock circuits are built but never proved.
#
# Needs: Foundry 1.9.0 (anvil --network monad); solc 0.8.30 (svm's default location, which
# `forge build` in experiments/01-monad-cost-model fills, or set SOLC); Rust 1.96.0 (pinned in
# flock_counts/rust-toolchain.toml; the first build fetches Plonky3 at 0d80373).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here"

# 1. Field definitions: GF(2^128) and the GF(2^192) pentanomial irreducible (Rabin's test), the
#    pentanomial the first in lexicographic order, no irreducible trinomial of degree 192, and
#    Plonky3's tower y^3 + y + 1 over GF(2^64) irreducible. About 2 s.
python3 -I bfields.py --out results/fields.json

# 2. Gate counts and WHIR schedules of experiment 04's Flock circuits, from experiment 04's own
#    crate. Builds the circuits; proves nothing. About 30 s to build, 1 s to run.
(cd flock_counts && cargo run --release --locked --quiet) > results/flock_counts.json

# 3. Multiplication kernels on local Monad, both solc configurations: correctness against
#    bfields.py, gas per multiplication, table setup. Regenerates the Yul in out/ first; every
#    transaction goes to results/raw/, which git ignores. About 5 minutes.
python3 -I measure_kernels.py

# 4. The verifier estimate, and the README's tables.
python3 -I price.py --out results/estimate.json --markdown
