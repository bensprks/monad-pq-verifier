#!/usr/bin/env bash
# Test the circuit, build the native CLI (multi-threaded through rayon) and the
# single-threaded WASM module, and generate its bindings into pkg/.
#
# The WASM build drops the default `parallel` feature, so no rayon code is
# compiled in. Nothing else differs between the native and WASM builds.
set -euo pipefail
cd "$(dirname "$0")"
rust=+1.96.0

cargo $rust test --release --lib --quiet
cargo $rust build --release --bin prove
cargo $rust build --release --target wasm32-unknown-unknown --no-default-features --features wasm --lib
wasm-bindgen --target web --out-dir pkg target/wasm32-unknown-unknown/release/exp04_spartan_whir.wasm
