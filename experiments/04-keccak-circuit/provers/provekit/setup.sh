#!/usr/bin/env bash
# worldfnd/provekit (MIT) at 893f6d5866d52124e12c4a90a71c0f4d625f083b, worldfnd/whir
# at d2b16529d0a4fad4f53d088281e9062898d35f5b and Noir v1.0.0-beta.26 are git
# dependencies pinned in Cargo.toml and Cargo.lock; Cargo fetches them into its
# own cache. Nothing is cloned or patched. The toolchain is the nightly ProveKit
# pins (rust-toolchain.toml).
set -euo pipefail
cd "$(dirname "$0")"
cargo fetch --locked
