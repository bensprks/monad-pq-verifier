# Experiment 14: GKR-proved Keccak-f on Monad

Measurements and cost model behind [`docs/RESEARCH.md` §8](../../docs/RESEARCH.md). The question:
does proving the 20 Keccak-f permutations of one withdrawal with GKR (and Libra-style
zero-knowledge GKR) beat the narrow Keccak AIR on `HidingFriPcs` or the LeanZK layout in Monad gas
and calldata?

## Files

| Path | What it is | Label |
|---|---|---|
| `GkrKernels.t.sol` | Verifier kernels a GKR-Keccak verifier over KoalaBear⁵ would run, built on `src/fields/KoalaBear5.sol` and `src/crypto/KeccakSponge.sol`: field operations, sumcheck rounds of degree 2–9 with a Keccak-256 transcript, eq tables, a 64-point NTT and 64-lag correlation. | measured |
| `results/kernels.json` | Execution gas per kernel, with provenance. | measured |
| `model.py` | Cost model for 20 permutations as one proof: pure GKR (inputs committed) and hybrids that commit every k-th state, over KoalaBear⁵ (`prime-3layer`, `prime-2layer`) and, for the GKR part only, leanVM's GF(2^128) layer (`binary-rmfe`). | estimate |
| `exp12/` | Experiment 12's proof-size and kernel model (`lean_model.py`, `model10.py`), vendored unchanged from tag `research-archive-exp12` (`research/lean-zk/`, blobs `50f8f8e` and `df4e96e`). `model.py` uses it for the committed part, calibrated to experiment 12's measured anchors. | estimate |
| `results/estimates.csv` | Every modeled configuration: GKR depth, design, PCS layout, profile, weight-evaluation bound, ZK masking, bytes and charged gas split into GKR and committed parts, next to the measured AIR anchors. | estimate |
| `results/estimates.json` | Kernel fit, calibration ratios, GKR cost per Keccak round, the `binary-rmfe` GKR part, and the cheapest configuration per layout, profile and masking. | estimate |

## Reproduce

Kernels (light, runs on a laptop):

```bash
FOUNDRY_TEST=research/gkr-keccak forge test --match-path research/gkr-keccak/GkrKernels.t.sol -vv
```

Model (Python 3 standard library only; reads `results/kernels.json`, writes `results/estimates.*`):

```bash
python3 -I research/gkr-keccak/model.py
```

## Labels

- **Measured:** `results/kernels.json` (forge 1.9.0, solc 0.8.30, `via_ir`, 1,000,000 optimizer runs, EVM prague, `src/` at `00809fb`), and experiment 12's anchors (one proof each on `anvil --network monad`, picked under a **relaxed, projected 15 s** desktop WASM cap).
- **Estimate:** everything in `results/estimates.*`. GKR operation counts are priced with the measured kernels. The committed part uses experiment 12's model, which reproduces the measured anchors' calldata within 2% and underestimates their execution gas by a factor of 1.9–2.4 (memory, control flow, transcript). `model.py` scales by both anchors' measured/model ratios and reports the range.
- **Projection:** the GF(2^128) multiply cost (scaled from experiment 02's measured GF(2^192) multiply) and the multiplications per rotation lag for evaluating rotated eq weights.

Not modeled, all in GKR's favor: the commitment and openings of Libra's mask polynomials, padding of 20 instances to 32 and of 25 lanes to 32, the constraints that build the eq columns, and prover time. No prover was built.
