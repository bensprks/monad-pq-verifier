# Benchmark-server environment for the Experiment 17 re-runs

All runs used containers from `docker.io/library/rust:1.96.0-bookworm` on cores 0–7 (`taskset -c 0-7`, `--cpus 4 --memory 24g`). None was a timing run: gas is deterministic.

| Run | Tooling | Output |
|---|---|---|
| Kernel and KRF-verifier gas | Foundry 1.9.0 (`6056c58`), `anvil --network monad` | `kernels_box.json`, `krf_verifier_box.json` |
| Lattice-estimator cross-check | malb/lattice-estimator `67e4e7d7f658b572128c22698a0fb6226e1e8358`; SageMath 10.7 (conda-forge, conda 26.9.4) | `estimator_check.json` |
| Lean 4 | Lean `v4.37.0-rc2`, Mathlib `0c200c9b54fe785fbaeea52be8f47c60245788bc` | `lean_check.txt` |

**Gas.** The benchmark-server re-run reproduces the local results exactly:

- `kernels_box.json` matches `kernels_anvil_local.json` on all 83 entries. The one exception is the straight-line contract's runtime size, which is 1 byte larger (metadata).
- `krf_verifier_box.json` matches `krf_verifier.json` on all 25 entries.

**Estimator.** The ℓ∞ SIS path crashed with `TypeError: Cannot convert gmpy2.mpz to sage.rings.integer.Integer` (in `estimator/prob.py`, `gaussian_cdf`). That looks like a library incompatibility with Sage 10.7. The ℓ2 path and the LWE path ran.
