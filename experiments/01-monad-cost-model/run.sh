#!/usr/bin/env bash
# Reproduce results/probe.json. Needs Foundry 1.9.0 (anvil --network monad) and solc 0.8.30.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here"
forge build
python3 -I probe.py --out results/probe.json
python3 -I summarize.py results/probe.json
