#!/usr/bin/env bash
# Experiment 18 box steps (can-011). Run inside tmux session `exp18-blind-wrap`.
# Builds/sweeps: cores 0-7 (shared), --cpus 4 --memory 24g. Timing: cores 8-11 or 12-15,
# --cpus 4 --memory 8g, under flock /data/pq-shared/timing.lock, median of >= 3.
#
#   STEP=setup|whir|v1count|airtime|wasm ./run_box.sh
set -euo pipefail
W=/data/exp18-blind-wrap
RUST=docker.io/library/rust:1.96.0-bookworm
REPO=https://github.com/bensprks/monad-pq-verifier

build() {  # build <name> <cmd...>
  local name=$1; shift
  docker run --rm --name "exp18-blind-wrap-$name" --cpus 4 --memory 24g -v "$W:/work" \
    -e CARGO_HOME=/work/cargo "$RUST" taskset -c 0-7 bash -lc "$*"
}

timed() {  # timed <name> <slot cores> <cmd...>
  local name=$1 cores=$2; shift 2
  flock /data/pq-shared/timing.lock docker run --rm --name "exp18-blind-wrap-$name" --cpus 4 --memory 8g \
    -v "$W:/work" -e CARGO_HOME=/work/cargo "$RUST" taskset -c "$cores" bash -lc "$*"
}

case "${STEP:-}" in
setup)
  df -h /data
  mkdir -p "$W"
  [ -d "$W/repo" ] || git clone -q "$REPO" "$W/repo"
  git -C "$W/repo" fetch -q origin 'refs/tags/research-archive:refs/tags/research-archive' \
    research/exp13-keccak-air research/exp18-blind-wrap
  [ -d "$W/exp03" ] || git -C "$W/repo" worktree add -q "$W/exp03" research-archive
  [ -d "$W/exp13" ] || git -C "$W/repo" worktree add -q "$W/exp13" origin/research/exp13-keccak-air
  [ -d "$W/foundry" ] || cp -a /data/pq-leanzk/foundry "$W/foundry"
  [ -d "$W/node" ] || cp -a /data/pq-leanzk/node "$W/node"
  ;;
whir)
  # Experiment 03 pipeline at relayer parameters (lir 6-10, pow 30) to anchor whir_model.py.
  build whir-build "cd /work/exp03/experiments/03-whir-baseline/prover && cargo build --release"
  # The sweep itself needs anvil (copied Foundry) and solc 0.8.28; see exp03 run.sh.
  ;;
v1count)
  # Counting Keccak in a copy of exp13's prover; see README.md.
  ;;
airtime)
  # Non-ZK register-file Keccak AIR proving time at relayer sizes (self-wrap / relayer time).
  ;;
wasm)
  # Layer-1 browser timing at log blowup 1-3 (wasm32 + simd128, 1 and 4 threads).
  ;;
*) echo "STEP=setup|whir|v1count|airtime|wasm"; exit 2 ;;
esac
