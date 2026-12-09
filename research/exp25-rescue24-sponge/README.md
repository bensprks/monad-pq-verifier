# Experiment 25: Athena RESCUE(p, 24, 8) True Capacity-8 Sponge

Benchmarks Athena Consortium's unmodified **RESCUE(p, 24, 8)** true capacity-8 sponge (`t = 24, r = 16, c = 8, α = 3, 8 rounds`, KoalaBear `P = 0x7f000001`, report v1.0.1 "Encouraged") on Monad (`anvil --network monad`, `gas_limit` billing), comparing deposit + compaction gas (`Rescue24HintedSwar`), withdrawal STARK verification (`Rescue24WithdrawAir`, `k = 1`, `2^9 × 70`), proof size, and contract runtime bytecode against Experiment 23/24's feed-forward Rescue-16 and Experiment 20's feed-forward Poseidon2.

Write-up: `docs/RESEARCH.md` §19.

## Layout

- `rescue/`: `rescue_ref.py` (Athena v1.0.1 reference), `rescue24.json`, `rescue24_consts.rs`.
- `scripts/`: `gen_contracts.py` (generates `Rescue24HintedSwar`, `Rescue24Trees`, `Rescue24Batch`, and Foundry tests), `bench_exp25.py` (real Monad deposit/compaction gas benchmark).
- `contracts/`: generated Solidity/Yul contracts and Foundry tests (`forge test -vv` passes 6/6 including Athena `t=24` vector, `P-1` boundary, non-invertibility + domain separation, `B=32` compaction root match, and structured mutation reverts).
- `measure/`: `airs_exp25.rs` (`Rescue24WithdrawAir`, zero `ff` carry columns), `gen_rescue24_eval.py` (packed-constant wide-layout custom Solidity evaluator, `77,080 B` runtime), `patch_prover.py`, `patch_codegen.py`.
- `qsolve/`: `p3-security` query solver.
- `verifiers/`: generated deployable `UniStarkVerifier` contracts (`R24_100B11V`, `R24_100B10V`, `R24_128B11V`, `R24_128B10V`).
- `results/`: raw JSON outputs from `anvil --network monad` (`bench_monad_exp25_deposit.json`, `bench_R24_*V.json`, `native_prove_timing.json`).
