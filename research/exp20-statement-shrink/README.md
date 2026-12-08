# Experiment 20: statement shrink

Code and data for `docs/RESEARCH.md` §14: the smallest withdrawal statement that keeps soundness and
long-term privacy, measured against the target. That target is a 55–65 KB proof and 3.5–4.5M Monad
gas, with statistical ZK, ≤ 10 s / 500 MiB in a desktop browser, proven soundness at 100 and 128
bits, and Keccak-256 for Fiat–Shamir and app state.

Every cost figure here is an **estimate** from the model below. Its inputs are measurements; the
labels in each file say which.

## Layout

| Path | What |
|---|---|
| `qsolve/` | Query solver: Plonky3 `p3-security` at the pinned rev (`0d803737`), Johnson regime, uni-STARK grinding sites, `hiding` or `lean` layout. Reads JSON lines on stdin, prints `{id, num_queries, proven_bits, binding, ...}`. Reproduces all 540 query counts of experiment 13. |
| `model/fit_model.py`, `model/model.json` | `HidingFriVerifier` execution-gas model from the verifier-gas work (held-out error < 2%). |
| `model/model.py` | STARK cost model: layout → trees, PCS gas (fit model generalised to several matrices per tree), STARK overhead, constraint-evaluation gas from op counts, calldata billing, projected Chromium 4-thread prover time and memory, and the sweep over FRI settings. `python3 -I model.py specs.json` prints the picks. |
| `model/floor.py` → `floor.jsonl` | Floor of PCS + calldata + STARK overhead over width (100–441) × rows (2^10–2^15), both layouts, 100 and 128 bits. |
| `model/specs_*.json` → `variants.jsonl`, `k2p2.jsonl`, `p2ref.jsonl` | Statement variants on experiment 13's `register-file` AIR (20, 3 + 14 TurboSHAKE, 3, 2 permutations), 2 Keccak-f with a Poseidon2 tree region, and the all-Poseidon2 reference. |
| `model/report.py` | Prints §14's tables from the `.jsonl` files. |
| `model/calib_small.py` | Model error on the measured 2^6-row `UniStarkVerifier` openings, and the all-Poseidon2 picks scaled by it. |
| `opgas/` | Foundry harness that measures `KoalaBear5` op gas on the repository's `src/fields/KoalaBear5.sol` (`forge test -vv` in `opgas/`). |
| `shapes.json` | Machine-readable statement shapes (columns, rows, constraints, degree, op counts) and the design target for a verifier-optimised Keccak AIR. |

## Reproduce

```bash
cd research/exp20-statement-shrink/qsolve && cargo build --release
cd ../model && python3 -I model.py specs_variants.json > variants.jsonl
python3 -I model.py specs_k2p2.json > k2p2.jsonl
python3 -I model.py specs_p2ref.json > p2ref.jsonl
python3 -I floor.py > floor.jsonl        # ~20 minutes, one core
python3 -I report.py
python3 -I calib_small.py
cd ../opgas && forge test -vv
```

## Calibration

- **PCS gas.** Against the four measured `UniStarkVerifier` openings at 2^13 rows and 26 queries (FibonacciAir and CubicMixAir, `HidingFriPcs`): PCS execution within 2–3%, proof bytes within 1.5–4%, charged gas 2.5–4.5% low. Outside that range the model runs low: on the measured 2^6-row test openings (`fib_test`, `mix_test`) it is 14–17% low on PCS execution, 0–10% low on proof bytes and 11–13% low on charged gas (`model/calib_small.py`, which also scales the all-Poseidon2 picks by the larger error).
- **Constraint evaluation.** Op counts are experiment 13's (Plonky3 symbolic builder, structural CSE). Op gas is measured here: EF5 mul 675, mulBase 190, add 62, sub 53, inv 7,363 (loop-subtracted, via-IR, 10^6 optimizer runs).
- **Prover time.** Fitted on experiment 15's Chromium (4 threads, streaming) phase timings. Per-cell commit cost falls from 13 ns at ≤ 50 columns to 7 ns at 450, matching experiment 13's measured wasm32 time of the 441-column AIR, ±30%. Grinding runs at 18.0 MH/s (experiment 15).
- **LeanZK.** Modelled as the same verifier without trace doubling, random codewords or the random tree; masked quotient chunks and `R` share one tree. LeanZK is not in `src/`, so these figures are projections.
