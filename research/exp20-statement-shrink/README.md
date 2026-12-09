# Experiment 20: statement shrink

Code and data for `docs/RESEARCH.md` §14: the smallest withdrawal statement that keeps soundness and
long-term privacy, measured against the target. That target is a 55–65 KB proof and 3.5–4.5M Monad
gas, with statistical ZK, ≤ 10 s / 500 MiB in a desktop browser, proven soundness at 100 and 128
bits, and Keccak-256 for Fiat–Shamir and app state.

The model's figures are **estimates** calibrated on measurements. `measure/` holds the end-to-end
measurements that check them: generated `UniStarkVerifier`s on `anvil --network monad`, the streaming
prover natively and in Chromium, and the deposit-side tree cost (`measured.json`).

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
| `measure/airs_exp20.rs`, `patch_prover.py`, `patch_codegen.py` | Two AIRs for `monad-pq-stark` (`--air wide --width W`: a W-column degree-4 shape stand-in; `--air p2path`: a Poseidon2-KoalaBear-16 Merkle path, one compression per row, checked against Plonky3's permutation), and a memory-spill mode for the Solidity generator above 40 named values (small AIRs generate byte-identical code). Applied to a copy of `prover/`. |
| `measure/patch_codegen2.py`, `flatten_p2.py` | Make the Poseidon2 path verifier compile under via-IR. solc's load forwarding undoes the memory spill and the stack layout fails ("Could not create stack layout"), also with the evaluation split into functions. `flatten_p2.py --reload` rewrites the generated evaluation as one field operation per statement, each statement re-deriving the scratch base from the free-memory pointer, so no value or address stays live across statements. Constraint order and values are unchanged; the verifier accepts the fixtures' proofs. |
| `measure/vm_p2.py` | The deployable evaluator. Parses the generated evaluation into a DAG (2,761 nodes, 2,390 field operations), schedules it by depth and operation type into runs over 598 reused memory slots, and emits byte tables (17.8 KB) plus a Yul interpreter: `--inline` writes the `KoalaBear5` bodies into the four run loops (64,259 B runtime); without it, one Yul function call per operation; `--dup` executes every run twice (control for the interpreter's cost). |
| `measure/gen.sh`, `regen_p2.sh`, `regen_p2b.sh`, `regen_p2c.sh` | Proofs, fixtures and verifiers for the measured configurations. |
| `measure/bench.sh`, `bench2.sh`, `bench4.sh`, `bench5.sh`, `bench_inl.sh`, `bench_dup.sh`, `anvil_nolimit.sh` | `scripts/bench_stark.py` on them: Keccak stand-ins, the straight-line Poseidon2 verifier (runtime over 128 KiB, on an anvil with the code-size limit lifted: `anvil_nolimit.sh`), and the table-driven ones under the normal limits. |
| `measure/jobs*.jsonl`, `presets.json`, `timing.sh` | Prover timing jobs (cheapest-gas picks, both layouts) for experiment 15's streaming prover: native (`scripts/native.py`) and Chromium 4 threads (`scripts/headless.sh`), from `research/exp15-browser-ram`. |
| `measure/p2vectors.rs`, `gen_p2sol.py`, `depgas.py`, `depgas.sh` | Poseidon2-KoalaBear-16 in Solidity assembly (Plonky3 constants, checked against Plonky3 vectors), append-only Poseidon2 (binary, depth 32) and Keccak-256 (4-ary, depth 16) trees, and their insert gas on `anvil --network monad`. |
| `measure/summarize.py` → `measure/measured.json` | Measurements joined with the model's predictions. Raw inputs in `measure/results/` (`bench_*.json`, `depgas.json`, `native-timing.jsonl`, `browser/*.json`). |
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

## What the measurements say about the model

- **Keccak shapes (441 columns, 2^10–2^13 rows).** Measured stand-in openings put the model 2–3.5% low on proof bytes and 1–2% low on statement gas.
- **All-Poseidon2 shape (173 columns, 2^6 rows, blowup 2^13–2^14).** Against the straight-line verifier, the model is 3.5–5% low on proof bytes and 3–5.5% low on charged gas. The deployable evaluator adds 0.40M gas that the model does not include.
- **Browser prover at 2^6 rows.** The model is 1.8–2.3× optimistic: it projected 9.4 s (blowup 2^14) and 6.2 s (2^13), against 21.8 s and 11.0–14.5 s measured (3 seeds). Within 10 s the measured picks are at blowup 2^11–2^12.
- **Deposit.** The reference Poseidon2 Yul costs 49.2k gas per compression, 3–5× the earlier estimate of 10–15k.
