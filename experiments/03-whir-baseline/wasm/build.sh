#!/usr/bin/env bash
# Build both WASM variants of the whir-open prover into pkg/st (serial) and pkg/mt (threads).
# Uses its own target dir (./target) so the native prover's target/ is never touched.
set -euo pipefail
cd "$(dirname "$0")"
export CARGO_TARGET_DIR="$PWD/target"
NIGHTLY=nightly-2026-03-04
SIMD="+simd128" # Plonky3's Keccak has a wasm32 simd128 kernel; every current browser has SIMD128

# Serial: stable 1.96.0 (rust-toolchain.toml), whir-open without `parallel`.
RUSTFLAGS="-C target-feature=$SIMD" \
  cargo build --release --target wasm32-unknown-unknown
wasm-bindgen --target web --remove-name-section --out-dir pkg/st \
  target/wasm32-unknown-unknown/release/whir_wasm.wasm

# Threads: nightly for -Z build-std; shared, imported memory (rustc no longer adds these link
# flags by itself), 4 GiB maximum (the default for shared memory is 1 GiB).
CARGO_TARGET_DIR="$PWD/target/mt" \
RUSTFLAGS="-C target-feature=+atomics,+bulk-memory,+mutable-globals,$SIMD \
  -C link-arg=--shared-memory -C link-arg=--import-memory -C link-arg=--max-memory=4294967296 \
  -C link-arg=--export=__wasm_init_tls -C link-arg=--export=__tls_size \
  -C link-arg=--export=__tls_align -C link-arg=--export=__tls_base" \
  cargo +"$NIGHTLY" build --release --target wasm32-unknown-unknown --features threads \
  -Z build-std=panic_abort,std
rm -rf pkg/mt
wasm-bindgen --target web --remove-name-section --out-dir pkg/mt \
  target/mt/wasm32-unknown-unknown/release/whir_wasm.wasm

# wasm-bindgen-rayon's worker imports the package as '../../..', which only a bundler resolves.
# Point it at the generated module so plain browsers and Node load it too.
sed -i '' "s#import('../../..')#import('../../../whir_wasm.js')#" pkg/mt/snippets/wasm-bindgen-rayon-*/src/workerHelpers.js
grep -q "import('../../../whir_wasm.js')" pkg/mt/snippets/wasm-bindgen-rayon-*/src/workerHelpers.js

for v in st mt; do
  for f in $(cd pkg/$v && find . -name '*.js' -o -name '*.wasm' | sort); do
    printf '%s %-60s %9d raw %9d gzip-9\n' "$v" "$f" "$(wc -c < "pkg/$v/$f")" "$(gzip -9c "pkg/$v/$f" | wc -c)"
  done
done
