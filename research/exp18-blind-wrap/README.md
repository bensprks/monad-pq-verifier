# Experiment 18: blind wrap (research data)

A browser makes a zero-knowledge Layer-1 proof `π1` that never goes on chain. A relayer, or the
user's own machine, proves "`V1(x, π1) = 1`" with a non-ZK Layer-2 proof tuned for Monad gas.
Write-up: `docs/RESEARCH.md` §12 and `docs/BLIND_WRAP.md` (composition proofs) on `main`'s PR.

## Layout

| Path | Contents | Status |
|---|---|---|
| `model/whir_model.py` | WHIR query schedule (Johnson regime, `m = 10`) and a least-squares fit of opening gas and bytes to Experiment 03's 96 measured configurations | fit: charged RMS 1.8 % / max 3.5 %, bytes RMS 0.3 % / max 1.0 % inside the measured range; projection outside it |
| `model/fri_model.py` | FRI query counts and opening gas and bytes, from the verifier-gas model (PR #24), for the hiding and plain (non-ZK) layouts | plain layout and LDE heights over `2^24` are projections |
| `model/v1_model.py` | What a wrapping layer must recompute to verify one `HidingFriPcs` STARK proof: Keccak-f permutations (leaf, Merkle, transcript, PoW) and `KoalaBear⁵` operations; circuit cells | estimate; to be checked against instrumented Plonky3 verifier counts |
| `model/designs.py` | End-to-end designs (Keccak-only, Poseidon2 penultimate layer) with final-layer WHIR or FRI, gas, bytes, per-user cost by batch size | estimate; writes `results/model_designs.json` |
| `model/vg_fit_model.py` | Copy of the verifier-gas `fit_model.py` | measured-fit model (PR #24) |
| `data/anchors/` | Measured anchors the models fit to (Experiment 03 WHIR sweep, verifier-gas model, Experiment 13 on-chain op counts) | measured (copied) |
| `results/model_designs.json` | Model output | estimate |

Run (no dependencies beyond Python 3.10+):

```bash
python3 -I model/whir_model.py      # validation against Experiment 03
python3 -I model/v1_model.py        # Layer-1 verifier work by blowup and grinding
python3 -I model/designs.py         # design table, writes results/model_designs.json
```
