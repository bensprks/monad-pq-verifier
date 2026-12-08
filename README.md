# monad-pq-verifier

An on-chain verifier for post-quantum, zero-knowledge STARK proofs on Monad.

It verifies Plonky3 proofs over the KoalaBear⁵ field with Keccak-256 commitments. Security rests on hashing alone: no elliptic curves, no pairings, no trusted setup.

**Status:** `HidingFriVerifier` (the PCS opening verifier) and `UniStarkVerifier` (`IStarkVerifier`, with generated verifiers for three small test AIRs: `fib`, `mix`, `bool`) are implemented and pass differential tests against real Plonky3 proofs. No production AIR (such as a narrow Keccak AIR) is wired up yet. **This code has not been audited.**

## At a glance

Standalone PCS opening benchmark (`HidingFriVerifier` on a 2^13-row, 96 + 20-column benchmark shape — **not** a full STARK proof or application transaction):

| | 100-bit | 100-bit, less prover RAM | 128-bit |
|---|---:|---:|---:|
| Proven soundness | 100 bits | 100 bits | 127.3 bits |
| Quantum soundness (QROM) | ~50 bits | ~50 bits | ~64 bits |
| Opening proof size | 79.1 KB | 87.7 KB | 102.5 KB |
| PCS verification gas on Monad | 4.00M | 4.48M | 5.08M |
| Gas spread across proofs | 2.4% | 2.3% | 1.1% |
| Browser proving time | PENDING | PENDING | PENDING |

All three profiles are statistically zero-knowledge in the classical random-oracle model (see [security model](docs/RESEARCH.md#5-explicit-security-model) for the 155-bit leaf-salt QROM caveat). Every mutated proof and every non-canonical re-encoding in the benchmarks was rejected.

Gas and proof size above are measured on local Monad (`anvil --network monad`, max charged gas over 20 proofs, 5 for 128-bit, calldata included) for `HidingFriVerifier.verifyOpening` alone; they do not include the STARK randomizer tree, chunked quotients, AIR constraint evaluation, or app contract logic. Soundness uses proven bounds only ([security model](docs/RESEARCH.md#5-explicit-security-model)).

**Real Keccak AIR (20 permutations, `register-file`, 441 columns, 770 degree-4 constraints):** Experiment 13 measured **139–160 KB** (100-bit) and **177–212 KB** (128-bit) proofs, with **12.3–14.2M** (100-bit) and **15.7–18.9M** (128-bit) PCS gas on the pre-optimization verifier. On the current verifier, that projects to **~6.5–7.5M** (100-bit) and **~8.3–9.9M** (128-bit) PCS gas, plus **~2.5–7.5M** projected on-chain constraint evaluation (**~10–15M total** for a full 100-bit Keccak STARK, well under Monad's 30M tx cap; not yet wired up or measured end-to-end). See [`docs/RESEARCH.md` §7](docs/RESEARCH.md#7-experiment-13-real-narrow-keccak-airs-logup-vs-lookup-free).

## What it optimizes for

- **Proven security:** soundness from proven bounds, never conjectures.
- **Full zero knowledge:** statistical hiding in the classical ROM, targeting post-quantum privacy (see [`docs/RESEARCH.md`](docs/RESEARCH.md#5-explicit-security-model) on leaf-salt sizing in the QROM).
- **Proving in a browser:** 10 s or less on a desktop browser.
- **Cheap, predictable gas on Monad:** Monad charges a transaction's gas limit, so verification cost should barely vary between proofs.

On Monad, proof size matters as much as computation: calldata alone costs about 40 gas per byte. The experiments in [`docs/RESEARCH.md`](docs/RESEARCH.md) compare the alternatives (hiding WHIR, binary fields, SmallWood+, larger prime fields, ProveKit, LeanZK and others) against these goals; each falls short on at least one.

## Use it

```bash
forge install bensprks/monad-pq-verifier
```

Requires Solidity ≥ 0.8.30 with `via_ir = true`. [`docs/INTEGRATION.md`](docs/INTEGRATION.md) covers deploying and calling the verifier, generating proofs, and running the tests.

## Documentation

| | |
|---|---|
| [`docs/INTEGRATION.md`](docs/INTEGRATION.md) | Install, deploy, verify, generate proofs, run tests, Monad-specific design, repository layout |
| [`docs/RESEARCH.md`](docs/RESEARCH.md) | Experiments, alternatives considered, security model |
| [`docs/LEANZK.md`](docs/LEANZK.md) | LeanZK, a research candidate that moves zero knowledge from the PCS into the STARK |
| [`docs/LEANZK_HVZK.md`](docs/LEANZK_HVZK.md) | Draft zero-knowledge proof for LeanZK (not yet reviewed) |

## License

[MIT](LICENSE)
