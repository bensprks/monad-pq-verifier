# Experiment 19: capacity-regime codes

Data and scripts behind [`docs/CAPACITY_PROXIMITY.md`](../../docs/CAPACITY_PROXIMITY.md) and
`docs/RESEARCH.md` §13 (on `main`).

| Path | What it is |
|---|---|
| `scripts/capmodel.py` | Cost model: proven and reference proximity radii (Johnson, DKT26 first order, GG25 for FRS, the CZ25 ceiling, unique decoding, capacity), and charged Monad gas and calldata for FRI over RS and over FRS on three shapes. |
| `data/verifier_gas_model.json` | Per-component execution-gas model of `HidingFriVerifier` after #24, copied from branch `research/verifier-gas-data` at `61e494b` (held-out error ≤ 2% execution, ≤ 4.3% charged). |
| `results/capmodel.json`, `results/capmodel.md` | Model output: the radius table and the cheapest configuration per radius, `s`, security level, query PoW and blowup cap. |
| `grinding/index.html` | Static WebGPU page that grinds the verifier's exact Keccak-256 PoW and reports the device's hash rate. Self-contained; open it in a WebGPU browser (Chrome/Edge 113+, Safari 26+). |
| `grinding/check_kernel.mjs` | Checks the page's Keccak code without a GPU (`node check_kernel.mjs`): known answers, then the generated kernel against the reference on 300 random PoW inputs. |
| `lean/arklib-injon.patch`, `lean/README.md`, `lean/check_axioms.lean` | Lean 4 patch against ArkLib `30b8a9bbe53b` stating Lemma 1 (folded Wronskian without a generator) and the two-adic FRS subspace design. Not compiled yet, so not machine-checked. |

Reproduce the model output (Python 3.9+, standard library only):

```bash
python3 -I scripts/capmodel.py
```

What is measured and what is not:

- The gas model is fitted to measurements; everything with `s > 1` (FRI over folded codes) is an
  **estimate** of a verifier that was not built, and the capacity rows are a **conjecture** shown
  only to size the gap.
- No WebGPU hash rate has been measured on a named device yet; `check_kernel.mjs` checks
  correctness of the kernel logic, not GPU execution.
