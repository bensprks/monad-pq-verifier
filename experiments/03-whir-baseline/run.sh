#!/usr/bin/env bash
# Reproduce experiment 03 from a clean checkout.
#
#   ./run.sh                 everything below (several hours on an M3 Max)
#   STEPS="sweep" ./run.sh   only some steps: upstream build sweep bench report
#
# Needs: Rust 1.96.0 (pinned by prover/rust-toolchain.toml; Cargo fetches Plonky3 at the commit
# pinned in prover/Cargo.toml), Foundry 1.9.0 (anvil, forge), solc 0.8.28 ($SOLC), Python 3.9+,
# and for the WASM build and benchmark Node 20+, Chrome for Testing and the toolchains in
# wasm/README.md.
#
# Proofs come from fresh OS randomness, so gas figures move by the gas spread between runs; every
# other on-chain number (configurations, error terms, query counts) is deterministic. Timings
# (bench.sh) need an otherwise idle machine.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
scratch="${SCRATCH:-$(mktemp -d)}"
steps="${STEPS:-upstream build sweep bench report}"
export SOLC="${SOLC:-$HOME/Library/Application Support/svm/0.8.28/solc-0.8.28}"
echo "scratch: $scratch"
has() { [[ " $steps " == *" $1 "* ]]; }

# --- 1. Upstream reproduction: ethereum/sol-whir-p3, unlicensed, so cloned into scratch only.
if has upstream; then
  U="$scratch/sol-whir-p3"
  git clone -q https://github.com/ethereum/sol-whir-p3 "$U"
  git -C "$U" checkout -q b82359ec98e1e3c9f6f39ebf984e7aefb0eeb9be
  mkdir -p "$U/lib"
  git clone -q https://github.com/Vectorized/solady "$U/lib/solady"
  git -C "$U/lib/solady" checkout -q 9fe23ffdcd395c4169396064226ed27206b222c3
  (cd "$U" && forge build --evm-version prague \
    src/whir/k22_jb100_ext5_lir4_ff4_rsv3_pow28/WhirBlobVerifierNative5_k22_jb100_ext5_lir4_ff4_rsv3_pow28.sol)
  ST=quintic_whir_k22_jb100_ext5_lir4_ff4_rsv3_pow28_success
  ART="$U/out/WhirBlobVerifierNative5_k22_jb100_ext5_lir4_ff4_rsv3_pow28.sol/WhirBlobVerifierNative5_k22_jb100_ext5_lir4_ff4_rsv3_pow28.json"
  R="$scratch/upstream"; mkdir -p "$R/blobs" "$R/dfs" "$R/bfs"
  (cd "$U" && python3 script/merkle_dfs_transport.py "testdata/$ST.blob" \
    testdata/transcript_trace_quintic_k22_jb100_ext5_lir4_ff4_rsv3_pow28.json "$R/blobs/structured.dfs.blob")
  V="$U/testdata/quintic_valid_proofs"
  {
    python3 -I "$here/upstream/make_calldata.py" "$R/dfs/1_seed-1.hex" "$V/seed-1/success.dfs.blob" "$V/seed-1/${ST}_proof.abi"
    python3 -I "$here/upstream/make_calldata.py" "$R/dfs/2_seed-2.hex" "$V/seed-2/success.dfs.blob" "$V/seed-2/${ST}_proof.abi"
    python3 -I "$here/upstream/make_calldata.py" "$R/dfs/3_structured.hex" "$R/blobs/structured.dfs.blob" "$U/testdata/${ST}_proof.abi"
    python3 -I "$here/upstream/make_calldata.py" "$R/bfs/1_seed-1.hex" "$V/seed-1/$ST.blob" "$V/seed-1/${ST}_proof.abi"
    python3 -I "$here/upstream/make_calldata.py" "$R/bfs/2_seed-2.hex" "$V/seed-2/$ST.blob" "$V/seed-2/${ST}_proof.abi"
    python3 -I "$here/upstream/make_calldata.py" "$R/bfs/3_structured.hex" "$U/testdata/$ST.blob" "$U/testdata/${ST}_proof.abi"
  } > "$R/calldata_manifest.jsonl"
  for order in dfs bfs; do
    python3 -I "$root/harness/measure_onchain.py" --contract "$ART" --calldata-dir "$R/$order" --network both \
      --mutations 32 --out "$here/results/raw/upstream/onchain_$order.json"
  done
  python3 -I "$here/upstream/summarize.py" "$here/results/raw/upstream" "$here/results/upstream/onchain.json"
  for order in dfs bfs; do
    python3 -I "$here/upstream/noncanonical.py" --repo "$root" --contract "$ART" \
      --calldata "$R/$order/1_seed-1.hex" --calldata "$R/$order/2_seed-2.hex" --calldata "$R/$order/3_structured.hex" \
      --network both --out "$here/results/upstream/noncanonical_$order.json"
  done
  python3 -I "$here/upstream/encoding_probe.py" --repo "$root" --contract "$ART" \
    --calldata "$R/dfs/1_seed-1.hex" --out "$here/results/upstream/encoding_probe_seed-1_dfs.json"
fi

# --- 2. Build: the prover (Plonky3 pinned by commit in prover/Cargo.toml) and its WASM packages.
if has build; then
  cargo build --release --manifest-path "$here/prover/Cargo.toml"
  (cd "$here/wasm" && ./build.sh)
fi
export WHIR_OPEN="$here/prover/target/release/whir-open"

# --- 3. Configurations and the on-chain sweep: 20 proofs per configuration, each verified by
# Plonky3, re-verified and encoded by scripts/whir.py, then measured by the harness on local Monad
# with 32 mutations and x + p on field elements (every one, or a sample covering every section).
if has sweep; then
  python3 -I "$here/scripts/sweep.py" configs "$here/results/configs.json"
  # Two workers; the list is the one the README's tables were built from.
  names=( $(cat "$here/sweep_configs.txt") )
  half=$(( (${#names[@]} + 1) / 2 ))
  python3 -I "$here/scripts/sweep.py" run "$scratch/sweep" "${names[@]:0:$half}" > "$scratch/sweep0.log" &
  python3 -I "$here/scripts/sweep.py" run "$scratch/sweep" "${names[@]:$half}" > "$scratch/sweep1.log"
  wait
  python3 -I "$here/scripts/sweep.py" collect "$scratch/sweep" "$here/results"
fi

# --- 4. Timing: grinding, the prover natively and in WASM (Node and Chromium), end-to-end
# confirmation of the configurations that decide the frontier with the proof-of-work witnesses of
# every timed proof, and the cost of zero knowledge.
if has bench; then
  "$here/bench.sh"
fi

# --- 5. Tables, the frontier, result records and the repository table.
if has report; then
  mkdir -p "$here/results/raw"
  python3 -I "$here/scripts/report.py" tables "$here/results/sweep.json" "$here/results/timing.json" \
    --frontier "$here/results/frontier.json" > "$here/results/raw/tables.md"
  python3 -I "$here/scripts/records.py"
  python3 -I "$root/harness/compare.py" --write
fi
