#!/usr/bin/env bash
# Reproduce experiment 10 from a clean checkout.
#
#   ./run.sh                          everything below
#   STEPS="sweep tables" ./run.sh     only some steps: build sweep measure check tables
#
# Needs Rust 1.96.0 (pinned by prover/rust-toolchain.toml; Cargo fetches Plonky3 at the
# commit pinned in prover/Cargo.toml) and Python 3.9+. Nothing is cloned: Plonky3 is a
# pinned git dependency. The sweep is deterministic. Measured proofs use fresh OS
# randomness, so their sizes move within the spread `check` prints.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
steps="${STEPS:-build sweep measure check tables}"
has() { [[ " $steps " == *" $1 "* ]]; }
cd "$here"

if has build; then
  # From prover/, so that rustup picks up prover/rust-toolchain.toml.
  (cd prover && cargo build --release && cargo test --release)
fi
# Proven query counts for every design, profile and FRI setting, then the size model
# and the projections: results/model.json.
has sweep && python3 -I model.py sweep
# 20 proofs of the proxy AIR at the calibration point and at each design's smallest
# configuration in budget (results/measured.jsonl), and multi-stark's column
# evaluations (results/multi_evals.jsonl).
has measure && python3 -I model.py measure --proofs 20
has check && python3 -I model.py check
has tables && python3 -I model.py tables
exit 0
