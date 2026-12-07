#!/usr/bin/env bash
# Reproduce results/estimate.json and the README's tables. Standard-library
# Python 3.9+ only: no network, no build, nothing to fetch.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
python3 -I "$here/estimate.py" --out "$here/results/estimate.json"
