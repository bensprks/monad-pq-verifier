#!/usr/bin/env bash
# Reproduce experiment 11 from a clean checkout.
#
#   ./run.sh                   every step below
#   STEPS="analyse" ./run.sh   only some steps: build sweep analyse onchain tables
#
# Needs: Rust 1.96.0 (pinned by prover/rust-toolchain.toml; Cargo fetches Plonky3 at the commit
# pinned in prover/Cargo.toml), Foundry 1.9.0 (anvil) for the on-chain step, Python 3.9+.
#
# Proofs come from fresh OS randomness, so proof sizes move by a few hundred bytes between runs
# (Merkle multiproofs prune differently), and so does everything estimated from them. Schedules,
# Plonky3's reports and the soundness figures are deterministic.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
steps="${STEPS:-build sweep analyse onchain tables}"
target="${CARGO_TARGET_DIR:-$root/scratch/target}"
bin="$target/release/hiding-whir"
has() { [[ " $steps " == *" $1 "* ]]; }

# 1. The prover: Plonky3's plain and hiding WHIR, with a census of every proof.
if has build; then
  (cd "$here/prover" && CARGO_TARGET_DIR="$target" cargo build --release)
fi

# 2. The grid: 3 fields x 4 sizes x 4 rates x 2 profiles, 18 mask settings each.
#    Raw reports go to results/raw/sweep.jsonl (not committed).
if has sweep; then
  python3 -I "$here/scripts/sweep.py" --bin "$bin"
fi

# 3. Plonky3's figures, the paper's Theorem 10.2, size estimates and the projected fields:
#    results/plonky3.json and results/paper.json.
if has analyse; then
  python3 -I "$here/scripts/analyse.py"
fi

# 4. The calldata floor on local Monad, 20 proofs per headline configuration:
#    results/onchain.json.
if has onchain; then
  PATH="$HOME/.foundry/bin:$PATH" python3 -I "$here/scripts/onchain.py" --bin "$bin" --n 20
fi

# 5. The README's tables.
if has tables; then
  python3 -I "$here/scripts/analyse.py" --tables
fi
