# Experiment 16: lattice-based polynomial commitments on Monad

Measurements and cost model behind [`docs/RESEARCH.md` §10](../../docs/RESEARCH.md). The question:
can a lattice PCS (Module-SIS / Module-LWE) with complete, proven zero knowledge bring one proof of
20 Keccak-f[1600] permutations to ≤55–65 KB and ≤3.5–4.5M Monad gas, against 139–212 KB on the
current `HidingFriPcs` verifier? Kill gate #1 (calldata floor plus projected execution above 5M
gas, or a proof above 75 KB including ZK) fails for every scheme, so no prover was built.

## Files

| Path | What it is | Label |
|---|---|---|
| `kernels/LatticeKernels.sol` | Yul kernels a lattice-PCS verifier and a sumcheck-based Keccak PIOP would run: `Z_q` multiply/add chains, a 128-bit prime field, `F_{q^4}` over a 32-bit `q` in 4 × 64-bit SWAR lanes, Goldilocks quadratic and cubic extensions, sumcheck rounds (degree 2–8) with a Keccak-256 transcript over both fields, exact ℓ2 norms and SWAR digit range checks, a radix-2 NTT (negacyclic twist not counted), seed expansion by rejection sampling, and Akita-style direct setup scans (Keccak-256 seed expansion plus multiply-accumulate) for its fp32 and fp128 profiles. | measured |
| `scripts/bench_kernels.py` | Deploys the kernels on a fresh `anvil --network monad` node (via `scripts/monad_bench.py`), sends real transactions and records execution gas per operation as the slope between two loop counts with calldata of equal length. | measured |
| `results/kernels.json` | Execution gas per kernel. | measured |
| `model/model.py` | Size and Monad gas model for each scheme plus the Keccak PIOP, at three tiers (opcode floor; lower-bound counts with measured kernels; estimate with 1.5–2× margin), and the kill-gate verdicts. Python 3 standard library only. | estimate |
| `results/estimates.json`, `results/estimates.md` | Model output. | estimate |

## Reproduce

Kernels (needs an anvil that supports `--network monad`; 1.9.0 was used):

```bash
FOUNDRY_SRC=research/exp16-lattice-pcs/kernels FOUNDRY_OUT=out-kernels forge build --skip test
python3 -I research/exp16-lattice-pcs/scripts/bench_kernels.py \
    --artifact out-kernels/LatticeKernels.sol/LatticeKernels.json \
    --out research/exp16-lattice-pcs/results/kernels.json
```

Model (reads `results/kernels.json`, writes `results/estimates.*`):

```bash
python3 -I research/exp16-lattice-pcs/model/model.py
```

## Labels

- **Measured:** `results/kernels.json`, from forge and anvil 1.9.0 (`6056c58`), solc 0.8.30, `via_ir`, 1,000,000 optimizer runs, EVM prague. Execution gas includes loop and stack overhead and excludes calldata gas.
- **Reported:** proof sizes and parameters from the papers (page cited in `model.py`) and from Akita's official schedule catalog, `artifacts/schedule-catalog.tsv` in `LayerZero-Labs/akita` at `8512fec48637e58e1ed879e3706f9ae6e6eb9bf3`.
- **Estimate:** everything in `results/estimates.*`. Lower bounds leave out, among others: Akita's later folds, compression maps and terminal checks; the LaBRADOR verifier inside Hachi and Greyhound; every PCS-side zero-knowledge cost; and the rejection-sampling slow path.

No third-party code was built or run.
