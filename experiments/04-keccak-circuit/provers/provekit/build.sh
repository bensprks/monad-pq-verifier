#!/usr/bin/env bash
# Build the native wrapper (multi-threaded), compile the Noir circuits into
# prover keys (keys/, gitignored; N = 64 takes several minutes and ~15 GB), and
# build the single-threaded WASM module, which embeds the N = 20 key.
#
# Uses the nightly in rust-toolchain.toml: ProveKit's skyscraper and ntt crates
# need nightly features, so do not override it with `cargo +<toolchain>`.
set -euo pipefail
cd "$(dirname "$0")"

cargo build --release --locked --bin provekit-keccak-xn
# `prove` re-prepares a key whose circuit sources changed; this only fills gaps.
for n in 16 20 64; do
  [ -f "keys/keccak_x$n.bin" ] || ./target/release/provekit-keccak-xn prepare --n "$n"
done
cargo build --release --locked --target wasm32-unknown-unknown --features wasm --lib
wasm-bindgen --target web --out-dir pkg target/wasm32-unknown-unknown/release/provekit_keccak_xn.wasm
