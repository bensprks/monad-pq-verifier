#!/usr/bin/env bash
# Reproduce every number in this experiment's README from a clean checkout.
#
# Needs: rustup with Rust 1.96.0 and its wasm32-unknown-unknown target,
# wasm-bindgen-cli 0.2.130, Node 22 or later with npm, and python3. Native
# timings use /usr/bin/time. After the build, timing takes about 40 minutes
# on an M3 Max.
#
#   ./run.sh              # fetch, build, measure everything, summarise
#   ./run.sh --build-only # stop after building
#   SKIP_EXISTING=1 ./run.sh   # keep raw results that are already there
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
cd "$here"
rust=+1.96.0

# 1. External code. Plonky3 (MIT/Apache-2.0), reilabs/circuit_whir and every
#    crates.io dependency are pinned by git revision in each Cargo.toml and by
#    the committed Cargo.lock files, and live in Cargo's cache. The other
#    upstreams are cloned at a pinned commit into gitignored scratch/ folders:
provers/keccacheck/setup.sh   # reilabs/keccacheck @ ec20ea4, plus keccacheck.patch
provers/provekit/setup.sh     # worldfnd/provekit (see the script for the commit)
provers/spartan-whir/setup.sh # ethereum/spartan-whir (see the script for the commit)

# 2. Build every prover natively (multi-threaded) and as single-threaded WASM.
wasm_bindgen() { # <crate dir> <wasm file stem>
  wasm-bindgen --target web --out-dir "$1/pkg" "$1/target/wasm32-unknown-unknown/release/$2.wasm"
}

(cd common/keccak-xn && cargo $rust test --release --quiet)

(cd provers/plonky3 &&
  cargo $rust test --release --quiet &&
  cargo $rust build --release --bin prove &&
  cargo $rust build --release --target wasm32-unknown-unknown --no-default-features --features wasm --lib)
wasm_bindgen provers/plonky3 exp04_plonky3

(cd provers/flock &&
  cargo $rust build --release --bin prove &&
  cargo $rust build --release --target wasm32-unknown-unknown --features wasm --lib)
wasm_bindgen provers/flock keccak_xn_flock

(cd provers/keccacheck &&
  cargo $rust build --release --bin keccacheck-prover &&
  cargo $rust build --release --target wasm32-unknown-unknown --features wasm --lib)
wasm_bindgen provers/keccacheck keccacheck_prover

provers/provekit/build.sh
provers/spartan-whir/build.sh

# The browser runner: playwright-core 1.64.1 drives its pinned headless Chromium 156.
(cd wasm && npm ci --silent && npx playwright-core install chromium-headless-shell)

[ "${1:-}" = "--build-only" ] && exit 0

# 3. Time every approach, one unit at a time, on an otherwise idle machine; then tabulate.
python3 -I bench.py ${SKIP_EXISTING:+--skip-existing}
python3 -I summarize.py
