#!/usr/bin/env bash
# Reproduce every number in this experiment's README from a clean checkout.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
scratch="${SCRATCH:-$(mktemp -d)}"
echo "scratch: $scratch"

# 1. Fetch pinned dependencies into $scratch (never into this repository).
# git clone https://github.com/OWNER/REPO "$scratch/REPO" && git -C "$scratch/REPO" checkout <commit>

# 2. Build, prove, and measure. Per-transaction output goes to results/raw/,
#    which git ignores; the small prover report stays in results/.
# python3 -I "$root/harness/measure_prover.py" --reps 5 --warmup 1 --env native-4t \
#   --out "$here/results/prover.json" -- <prover command>
# python3 -I "$root/harness/measure_onchain.py" --contract <artifact> --calldata <proof.hex> \
#   --network monad --mutations 32 --out "$here/results/raw/onchain.json"

# 3. Summarise results/raw/ into compact files under results/ (one record per
#    line), write the *.result.json records, then refresh the README table.
# python3 -I "$root/harness/compare.py" --write
