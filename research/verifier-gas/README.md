# HidingFriVerifier execution-gas data

Measurements, scripts and a fitted gas model for the `HidingFriVerifier` gas optimization
(commit `00dd4c4`, which keeps the ABI, proof format, Fiat–Shamir transcript and acceptance rules of
`main` at `00809fb`). Everything here is **measured** on local Monad (`anvil --network monad`,
Foundry 1.9.0) unless it is labelled **projected**.

## Contents

| Path | What |
|---|---|
| `scripts/gasbench.py` | Deploys the verifier per configuration, measures `charged_gas_max` (`gas_limit` billing), spread across proofs, random calldata mutations and `x + p` re-encodings of every field element. |
| `scripts/profile.py`, `scripts/instrument_*.py`, `scripts/Prof.sol`, `scripts/buckets_*.json` | Per-section execution gas from an instrumented copy of the verifier (gas checkpoints at fixed source anchors). |
| `scripts/diffcampaign.py` | Accept/reject agreement of the pre-optimization and optimized verifiers on every fixture plus 48 mutations each. |
| `scripts/mkgrid.py` | Writes `configs/grid.json`: one-at-a-time variations around the README 100-bit profile and 16 seeded random held-out shapes. |
| `scripts/fit_model.py` | Fits the per-component execution-gas model (`data/model.json`) and the calldata model; `predict`, `predict_charged`, `proof_bytes` are importable. |
| `scripts/cap_projection.py` | Projected effect of Merkle caps (`cap_height > 0`). |
| `scripts/rot8-exhaustive/` | Exhaustive check over all 2^32 lanes of the little-endian canonical test used by `KoalaBear5.checkCalldataFieldsLE`. |
| `scripts/campaign.sh` | Runs everything above in order. |
| `configs/profiles.json` | README profiles (20/20/5 proofs) and the experiment-12 openings (5 proofs each; selected under a relaxed 15 s cap, see †). |
| `data/before/`, `data/final/` | Per-profile measurements of `00809fb` and `00dd4c4`. |
| `data/grid/`, `data/gridbase/` | The 50 grid shapes (one proof each), optimized and pre-optimization. |
| `data/profile_*.jsonl` | Per-section execution gas (`profile_before` is `readme-100` only). |
| `data/diff.jsonl` | Differential agreement: 155 fixtures × 48 mutations, 0 disagreements, 0 accepted mutants, every honest opening accepted by both. |
| `data/model.json`, `data/cap_projection.json` | Fitted model and cap-height projection. |

## Before and after (measured)

Charged gas is the maximum over the sample, calldata included; execution gas excludes the 21,000 base
cost and calldata. Spread is `(max − min) / max` of charged gas across proofs (before / after). The
absolute spread stays roughly the same, since it comes from calldata and Merkle work that vary with
the query set, so the relative spread rises as the total falls.

| Profile | Calldata (B) | Charged before | Charged after | Δ | Exec before | Exec after | Δ | Spread | Proofs | Mutations rejected | `x + p` rejected |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `readme-100` | 85,092 | 6.70M | 4.00M | -40.3% | 5.33M | 2.62M | -50.8% | 1.59% / 2.41% | 20 | 32/32 | 64/64 |
| `readme-100-lowram` | 92,612 | 7.63M | 4.48M | -41.3% | 6.15M | 2.99M | -51.4% | 1.82% / 2.31% | 20 | 32/32 | 64/64 |
| `readme-128` | 107,268 | 8.68M | 5.08M | -41.4% | 6.95M | 3.36M | -51.7% | 0.90% / 1.06% | 5 | 32/32 | 64/64 |
| `exp12-avg_15s_a8-keccak-air-reshaped-100` † | 106,724 | 10.12M | 5.04M | -50.2% | 8.40M | 3.32M | -60.5% | 0.76% / 1.44% | 5 | 32/32 | 64/64 |
| `exp12-avg_15s_a8-keccak-air-reshaped-128` † | 138,564 | 13.19M | 6.47M | -50.9% | 10.96M | 4.25M | -61.3% | 0.30% / 0.73% | 5 | 32/32 | 64/64 |
| `exp12-avg_15s_a8-state-floor-100` † | 81,476 | 7.21M | 3.78M | -47.6% | 5.89M | 2.46M | -58.2% | 0.38% / 0.54% | 5 | 32/32 | 64/64 |
| `exp12-avg_15s_a8-state-floor-128` † | 105,380 | 9.31M | 4.82M | -48.2% | 7.61M | 3.12M | -59.0% | 1.07% / 1.61% | 5 | 32/32 | 64/64 |
| `exp12-avg_15s_a8-zisk-narrow-100` † | 116,228 | 11.14M | 5.49M | -50.7% | 9.27M | 3.62M | -61.0% | 0.46% / 0.66% | 5 | 32/32 | 64/64 |
| `exp12-avg_15s_a8-zisk-narrow-128` † | 154,628 | 14.88M | 7.23M | -51.4% | 12.39M | 4.74M | -61.7% | 0.96% / 1.84% | 5 | 32/32 | 64/64 |
| `exp12-cheapest_avg_15s-keccak-air-reshaped-100` † | 133,188 | 8.87M | 5.44M | -38.7% | 6.73M | 3.30M | -51.0% | 1.68% / 2.02% | 5 | 32/32 | 64/64 |
| `exp12-cheapest_avg_15s-keccak-air-reshaped-128` † | 176,388 | 11.90M | 7.19M | -39.6% | 9.07M | 4.36M | -52.0% | 0.98% / 1.30% | 5 | 32/32 | 64/64 |
| `exp12-cheapest_avg_15s-state-floor-100` † | 89,988 | 6.13M | 3.88M | -36.7% | 4.68M | 2.43M | -48.1% | 0.89% / 1.03% | 5 | 32/32 | 64/64 |
| `exp12-cheapest_avg_15s-state-floor-128` † | 118,276 | 8.10M | 5.06M | -37.5% | 6.20M | 3.16M | -49.1% | 0.82% / 1.32% | 5 | 32/32 | 64/64 |
| `exp12-cheapest_avg_15s-zisk-narrow-100` † | 153,604 | 10.29M | 6.36M | -38.2% | 7.82M | 3.89M | -50.2% | 1.31% / 1.36% | 5 | 32/32 | 64/64 |
| `exp12-cheapest_avg_15s-zisk-narrow-128` † | 183,108 | 12.58M | 7.49M | -40.4% | 9.64M | 4.55M | -52.8% | 1.29% / 1.86% | 5 | 32/32 | 64/64 |

† Experiment-12 openings (`HidingFriPcs` side), selected under experiment 12's relaxed, projected
15 s desktop proving cap rather than the repo's ≤10 s target; the gas-cheapest picks measured over
10 s (see `docs/LEANZK.md`). They are used here only as verifier workloads.

Runtime size 21,927 → 32,715 bytes; deployment 5.08M → 7.38M gas (README configuration; the
experiment-12 configurations deploy for 7.38M–7.44M).

## Where the gas goes (measured, `readme-100`, one proof)

Profiling builds add a few gas per checkpoint. Section boundaries differ between the two versions, so
sections are grouped into comparable components.

| Component | Before | After | Change |
|---|---:|---:|---:|
| DEEP quotients (alpha powers, claims, denominators, row dot, combine) | 2,174,922 | 847,103 | -61% |
| FRI folding (leaf assembly + hash, fold, fold factors) | 1,931,963 | 1,018,123 | -47% |
| Merkle multiproofs (walk, sort/merge) | 703,721 | 484,104 | -31% |
| Input leaf hashing | 30,278 | 14,822 | -51% |
| Canonical < P checks | 243,472 | 123,579 | -49% |
| Final polynomial | 141,516 | 44,857 | -68% |
| Transcript, PoW, query sampling, setup, other | 106,128 | 87,524 | -18% |
| Total (profiling build) | 5,332,000 | 2,620,112 | -51% |

## Gas model

`data/model.json` gives execution gas as a sum of components, each linear (non-negative least squares)
in features of the configuration: queries `nq`, per-batch widths and opening points, FRI fold arities,
LDE height (`log_trace_height + 1 + log_blowup`) and final-polynomial length. `features()` in
`scripts/fit_model.py` defines them; Merkle hashes and sibling digests use exact expectations for
uniformly sampled queries.

```python
import json, sys
sys.path.insert(0, "scripts")
from fit_model import predict, predict_charged, proof_bytes
model = json.load(open("data/model.json"))
cfg = {"num_queries": 26, "public_widths": [96, 20], "num_points": [2, 1], "log_arities": [3, 3, 3, 3],
       "log_trace_height": 13, "log_blowup": 6, "log_final_poly_len": 2}
predict(model, cfg)          # per-component and total execution gas
proof_bytes(cfg)             # expected proof length
predict_charged(model, cfg)  # charged gas under Monad billing (EIP-7623 floor included)
```

Fit quality (relative error against uninstrumented execution gas, and against measured charged gas):

| Set | Configurations | Execution gas: RMS / max | Charged gas: RMS / max |
|---|---:|---:|---:|
| Grid (fitted) | 34 | 0.58% / 2.04% | 0.84% / 2.84% |
| Random shapes (held out) | 16 | 0.92% / 1.98% | 1.40% / 4.32% |
| README + experiment 12 (held out) | 15 | 0.47% / 0.92% | 0.63% / 1.36% |

Charged-gas error includes per-proof variation in pruned sibling counts (one proof per grid shape;
a single proof's sibling count can sit 3 standard deviations from the expectation when queries
collide high in the trees). Calldata costs 3.979 tokens per byte.

Coefficients (execution gas per unit of feature):

| Component | Gas |
|---|---|
| `fri_fold` | folds_a2 × 1,595.0, folds_a4 × 3,409.0, folds_a8 × 7,345.0 |
| `merkle` | merkle_hashes × 260.5, tree_leaves × 73.8 |
| `row_dot` | row_elems × 95.1, q_batches × 1,092.3 |
| `canonical` | row_bytes × 4.0, fri_entry_bytes × 4.0, q_batches_rounds × 268.0 |
| `leaf_hash` | row_bytes × 0.3, input_leaves × 260.7, fri_leaves × 1,112.7 |
| `deep_combine` | q_points × 747.0, q_batches × 1,748.9 |
| `deep_claims` | claims × 621.8, points × 1,575.4 |
| `deep_point_setup` | points × 17,325.0 |
| `deep_denominators` | nq × 1,181.2, q_points × 495.0 |
| `alpha_powers` | max_width × 596.0, one × 1,199.0 |
| `fri_misc` | q_rounds × 439.9, nq × 1,136.5, fold_mats × 2,150.8 |
| `final_poly` | final_terms × 72.2, final_len × 641.5, nq × 1,342.8 |
| `fixed` | one × 26,601.1, nq × 2,262.6, claims × 80.3, rounds × 4,418.3, points × 2,211.1 |

Scope: 1 or 2 opening points per matrix, all matrices at the LDE height, binary Merkle trees with
`cap_height = 0`, fold arities 2/4/8, LDE height ≤ 24, queries 8–64. Predictions outside that range
are **projections**.

## Merkle caps (projected)

The exporter and verifier support `cap_height = 0` only, so caps were not measured.
`cap_projection.py` replays the pruned multiproof walk on 400 random query sets per profile and counts
the hashes and sibling digests above level `depth − c` that a cap of height `c` removes, against the
`2^c − 1` extra digests per tree (input batches and FRI rounds) that the commitments and proof must
carry. Gas uses the fitted 261 gas per Merkle hash and 16 gas per calldata byte (standard
billing) or 40 (EIP-7623 floor); transcript absorption of the extra digests is not counted.

`readme-100`:

| Cap height | Extra digests | Δ calldata (B) | Δ execution gas | Δ charged (standard) | Δ charged (floor) | Break-even gas per hash |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 6 | +192 | -1,563 | +1,509 | +7,680 | 512 |
| 2 | 18 | +575 | -4,689 | +4,511 | +23,002 | 511 |
| 3 | 42 | +1,282 | -10,934 | +9,571 | +51,264 | 489 |
| 4 | 90 | +2,353 | -22,923 | +14,724 | +94,118 | 428 |
| 5 | 186 | +3,899 | -43,119 | +19,266 | +155,962 | 377 |
| 6 | 378 | +7,309 | -71,087 | +45,856 | +292,358 | 429 |

Across all 15 profiles no cap height lowers charged gas: cap 1 adds 1,257–2,766 gas and cap 4 adds
9,256–30,083 gas (smallest increase at any height: +1,257). Caps would pay only if a Merkle hash
cost 371–1364 gas; with 26–41 queries the top levels of every tree are already shared by the
multiproof, so the siblings a cap removes are few and the extra digests cost more calldata than the
hashes they save. Caps would also change the `commitments` interface.

## Reproduce

Build the exporter (`cargo build --release` in `prover/`), check out `00809fb` and `00dd4c4` side by
side, then run `scripts/campaign.sh <workdir> scripts configs <output dir>` (see the header of the
script for the expected layout). The measurements here ran in a container pinned to 8 cores with
`taskset`; gas does not depend on the machine. `cargo run --release` in `scripts/rot8-exhaustive/`
checks the canonical-encoding test on all 2^32 lanes (0 mismatches).
