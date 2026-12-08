#!/bin/bash
# Build the browser benchmark's wasm packages into web/pkg-mt (threads) and web/pkg-st (one thread).
#
# Needs: Rust 1.96.0 with the wasm32-unknown-unknown target and rust-src, and wasm-bindgen-cli
# 0.2.130 (the wasm-bindgen version in prover/Cargo.lock) on PATH.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
cd "$here/prover"
target="${CARGO_TARGET_DIR:-$here/prover/target}"

# The heap counter (feature `peak-heap`) updates two shared atomics per allocation, which slows
# allocation-heavy phases several-fold under threads, so the page's build leaves it out and
# reports the size the wasm memory reached instead. PEAK_HEAP=1 adds it back.
extra=""
[ "${PEAK_HEAP:-0}" = 1 ] && extra=",peak-heap"

# Threads need atomics and shared memory, so std is rebuilt with them (`-Z build-std`, allowed on
# a stable toolchain by RUSTC_BOOTSTRAP). The page supplies the shared memory: 16 MiB initial, up
# to the 4 GiB wasm32 limit, or less to emulate a tighter per-tab cap.
RUSTC_BOOTSTRAP=1 CARGO_TARGET_DIR="$target/wasm-mt" \
RUSTFLAGS="-C target-feature=+atomics,+bulk-memory,+mutable-globals,+simd128 \
  -C link-arg=--shared-memory -C link-arg=--import-memory \
  -C link-arg=--initial-memory=16777216 -C link-arg=--max-memory=4294967296 \
  -C link-arg=--export=__wasm_init_tls -C link-arg=--export=__tls_size \
  -C link-arg=--export=__tls_align -C link-arg=--export=__tls_base" \
  cargo build --release --lib --target wasm32-unknown-unknown --no-default-features --features "web-threads$extra" \
  -Z build-std=panic_abort,std
wasm-bindgen --target web --no-typescript --out-name exp15 --out-dir "$here/web/pkg-mt" \
  "$target/wasm-mt/wasm32-unknown-unknown/release/exp15.wasm"

# One thread, no shared memory: runs on any host, cross-origin isolated or not.
CARGO_TARGET_DIR="$target/wasm-st" RUSTFLAGS='-C target-feature=+simd128' \
  cargo build --release --lib --target wasm32-unknown-unknown --no-default-features --features "web$extra"
wasm-bindgen --target web --no-typescript --out-name exp15 --out-dir "$here/web/pkg-st" \
  "$target/wasm-st/wasm32-unknown-unknown/release/exp15.wasm"

ls -l "$here"/web/pkg-mt/*.wasm "$here"/web/pkg-st/*.wasm
