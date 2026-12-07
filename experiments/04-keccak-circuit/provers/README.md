# Prover contract

Every approach in this experiment is a small crate here, so `run.sh` can build and time them all the same way. Upstream code stays out of the repository: each crate depends on it by git revision, or its `setup.sh` clones it at a pinned commit into a gitignored `scratch/` directory.

## Layout

```
provers/<approach>/
  Cargo.toml     own workspace ([workspace] table), upstream pinned by `rev`
  Cargo.lock     committed
  src/lib.rs     prove_report(n, profile) -> String  (the JSON below)
  src/main.rs    native CLI: prove --n N [--profile 100|128], plus per-crate flags (see ../bench.py)
  src/wasm.rs    (feature "wasm") #[wasm_bindgen] pub fn run(n: u32, profile: u32) -> String
  setup.sh, build.sh   where fetching or building needs more than cargo (keccacheck, provekit, spartan-whir)
```

Witnesses come from [`../common/keccak-xn`](../common/keccak-xn) (path dependency) with `keccak_xn::DEFAULT_SEED`, so every approach proves the same statement.

## Report

`prove_report` generates the witness, proves, verifies the proof, and returns one JSON object. The native CLI prints it as its last stdout line; the WASM `run` returns it.

```json
{
  "approach": "p3-uni-stark-keccak-air",
  "variant": "koalabear-d4-hiding-fri",
  "n": 20,
  "profile": 128,
  "field": "KoalaBear",
  "field_bits": 31,
  "extension_degree": 4,
  "pcs": "hiding FRI, Keccak-256 Merkle",
  "constraints": null,
  "columns": 2637,
  "rows": 512,
  "committed_elements": 1350144,
  "committed_breakdown": {"main trace (LDE not counted)": 1350144},
  "proof_bytes": 1234567,
  "zk": true,
  "zk_mechanism": "...",
  "soundness": {"regime": "Johnson", "proven_bits": 128.4, "conjectures": [], "notes": "..."},
  "workload": {"C1": true, "C2": true, "C3": true, "C4": true, "C5": true},
  "verified": true,
  "timings_ms": {"witness": 1.2, "prove": 345.6, "verify": 7.8}
}
```

- **`committed_elements`** counts base-field elements of every committed polynomial or vector before encoding (no Reed–Solomon blow-up), summed over all commitments. It is the witness size experiment 03 needs.
- **`proof_bytes`** is the serialized proof alone, without public inputs.
- **`timings_ms`** are the prover's own clock. The harness times the whole command separately.

## WASM

Build with Rust 1.96.0 (it has `wasm32-unknown-unknown`) and wasm-bindgen 0.2.130 (pin `wasm-bindgen = "=0.2.130"`), single-threaded:

```bash
cargo +1.96.0 build --release --target wasm32-unknown-unknown --features wasm --lib
wasm-bindgen --target web --out-dir pkg target/wasm32-unknown-unknown/release/<crate>.wasm
```

Crates whose default features turn on rayon (`plonky3`, `spartan-whir`) add `--no-default-features`. ProveKit needs the nightly its `rust-toolchain.toml` pins, so build it without a `+toolchain` override, and run `prepare --n 20` first: the WASM module embeds the N = 20 key. Each crate's exact commands are in [`../run.sh`](../run.sh) or its own `build.sh`.

Then [`../wasm/measure_wasm.py`](../wasm/measure_wasm.py) times it in fresh Node processes or fresh headless-Chromium pages.
