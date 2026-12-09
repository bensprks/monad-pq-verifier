# Experiment 24: Optimizing Rescue-Prime On-Chain Deposit Gas on Monad

Can Rescue-Prime-KoalaBear-16 (Athena Consortium report v1.0.1, `RESCUE(p,16,8)`) close the
on-chain deposit gas gap to Poseidon2 without trusted assumptions, truncated hashes, or
conjectured soundness bounds?

Write-up: `docs/RESEARCH.md` (PR from `docs/exp24-rescue-deposits`).

## Layout

- `rescue/rescue_ref.py`: Athena Rescue-Prime-KoalaBear reference implementation (copied from Exp 23).
- `scripts/gen_contracts.py`: generates all Solidity/Yul contracts and Foundry tests:
  - `contracts/src/RescueHinted.sol` — **Idea 1**: calldata-hinted inverse S-box (`y < P` SWAR canonical check + `y^3 == state mod P`) + scalar MDS.
  - `contracts/src/RescueMitm.sol` — **Idea 1b**: meet-in-the-middle round hints + scalar MDS (comparison baseline).
  - `contracts/src/RescueHintedSwar.sol` — **Idea 2**: fused in-place calldata-hinted inverse S-box + column-major 3-lane 85-bit SWAR MDS.
  - `contracts/src/RescueTrees.sol` — depth-32 single-insert trees and compression benchmarks.
  - `contracts/src/RescueBatch.sol` — `L0 -> L1` batched compaction pools (`B = 32, 64`).
  - `contracts/test/RescueExp24.t.sol` — differential tests (Athena vector, `P - 1` overflow boundary, random compressions, tree insert & batch compaction) + 536 structured mutation revert tests.
- `scripts/bench_exp24.py`: real Monad (`anvil --network monad`, `gas_limit` billing) benchmark suite.
- `scripts/model_idea3.py`: **Idea 3** calibrated cost model for STARK-proved batch compaction (`B = 32, 64, 128, 256`, 100-bit & 128-bit proven Johnson-regime soundness via `p3-security` `qsolve` + Exp 20/23 `model.py`).
- `results/bench_monad_exp24.json`: measured Monad gas & bytecode sizes for Ideas 1, 1b, and 2.
- `results/idea3_stark_batch_model.json`: modeled/projected costs for Idea 3.

## Reproducing

```bash
python3 -I rescue/rescue_ref.py
python3 -I scripts/gen_contracts.py
(cd contracts && forge build --sizes && forge test -vv)
python3 -I scripts/bench_exp24.py
(cd qsolve && cargo build --release)
python3 -I scripts/model_idea3.py
```
