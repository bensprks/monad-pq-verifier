#!/usr/bin/env bash
# ethereum/spartan-whir has no licence file, so none of its code is in this
# repository. Cargo.toml depends on it by git revision
# 14d6da4211eda59e65cfd0af5e2dcd89d523edc3 (and on the Client-Side-Proving
# Plonky3 fork it uses, revision 458ef546a251ab4d9d73c453d24a414334786ca0);
# Cargo fetches both into its own cache. Nothing is cloned or patched.
set -euo pipefail
cd "$(dirname "$0")"
cargo +1.96.0 fetch --locked
