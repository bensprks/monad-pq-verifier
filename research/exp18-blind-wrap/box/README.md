# Box harness (Experiment 18)

Every step ran in containers on a 16-core AMD EPYC 4584PX (Zen 4) host: builds, sweeps and
`anvil` on 4 CPUs of cores 0–7; timed runs on 4 pinned cores (8–11 or 12–15), 8 GB, one timed run
at a time host-wide under a shared lock. Images: `rust:1.96.0-bookworm` and
`mcr.microsoft.com/playwright:v1.65.2-noble`. The workspace is mounted at `/work`.

| Script | What it measures | Output |
|---|---|---|
| `counting.rs` | A counting Keccak-256 for Plonky3. In a copy of Experiment 13's prover (`research/exp13-keccak-air/prover` at `6d02393`), `config.rs` swaps `Keccak256Hash` for `Counting<LEAF>` (in `SerializingHasher`), `Counting<COMPRESS>` (in `CompressionFunctionFromHasher`) and `Counting<CHALLENGER>` (in `HashChallenger`). The counters are reset after proving and read after `p3_uni_stark::verify`. | — |
| `build13.sh`, `build03.sh` | Builds the counting Experiment 13 prover and Experiment 03's WHIR prover (`research-archive`). | — |
| `v1count.py`, `v1count128.py` | Keccak-f permutations Plonky3's verifier runs on real 20-permutation `register-file` proofs, by category, at 101 and 128 bits (`g20`, `g26`), log blowup 1–6. | `results/v1count_101.json`, `results/v1count_128.json` |
| `whir_grid.py` | Plonky3 WHIR feasibility and query schedule (`whir-open config`), `k` 14–26, `log 1/ρ` 2–12, `pow` 20–30, 100 and 128 bits. | `data/whir_feasibility.json` |
| `sweep_whir.sh` | Experiment 03's pipeline at relayer parameters (prove, encode, `anvil --network monad`, mutations), 5 proofs each. Experiment 03's `scripts/sweep.py` needs one fix at the archived tag: the second `SAMPLE = (...)` (the sample-file list) shadows the sample size; rename it `SAMPLE_FILES`. | `results/whir_sweep.jsonl` |
| `airtime.sh` | Native `HidingFriPcs` proving time and peak RSS for 170–682 `register-file` permutations (stock Experiment 13 prover). | `results/airtime.jsonl` |
| `add_suite.py`, `browser.sh` | Adds an `exp18` suite (the `register-file` shape at log blowup 1–4, `g20`) to Experiment 15's benchmark page and runs it in headless Chromium at 4 and 1 threads. | `results/browser/` |
| `calib.py` | Real `register-file` AIR (Experiment 13's `wasm32-wasip1` + `simd128` build) against Experiment 15's shape proxy, both under Node's V8 on one thread without grinding. | `results/calib.jsonl` |
