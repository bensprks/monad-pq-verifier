# monad-pq-verifier

An on-chain verifier for post-quantum, zero-knowledge STARK proofs on Monad.

It verifies Plonky3 proofs over the KoalaBear⁵ field with Keccak-256 commitments. Security rests on hashing alone: no elliptic curves, no pairings, no trusted setup.

**Status:** `HidingFriVerifier` (`IPcsVerifier`), `UniStarkVerifier` (`IStarkVerifier`, with generated verifiers for `fib`, `mix`, `bool`), `Rescue24HintedSwar` (Athena `RESCUE(p, 24, 8)` true capacity-8 sponge), and `Rescue24Withdraw100Verifier` (full 36-compression v1 withdrawal STARK verifier with recipient binding) are implemented and pass differential tests against real Plonky3 proofs. **This code has not been audited.**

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

- **Benchmark scope:** measured on local Monad (`anvil --network monad`, max charged gas incl. calldata) for `HidingFriVerifier.verifyOpening` alone—excluding the STARK layer, AIR constraints, and app logic. Every mutated and non-canonical proof was rejected.
- **Security:** proven soundness bounds only; statistical zero-knowledge in the classical ROM (see [security model](docs/RESEARCH.md#5-explicit-security-model) for the 155-bit leaf-salt QROM caveat).
- **v1 Rescue-24 withdrawals** use a 73-column × 512-row AIR and 32 public inputs. On local Monad (`anvil --network monad`), two proofs measured **59,644–60,604 B** and **3,798,047 charged gas max** with **0.66% spread**. The FRI profile has **100.98 proven bits** (`b11 q14`, `g24/g20`). Desktop browser proving time is pending measurement.
- **Real Keccak app (20 permutations, 441-column AIR):** measured **139–160 KB** (100-bit) and **177–212 KB** (128-bit) proofs, projecting to **~10–15M total gas** at 100-bit on today's verifier (PCS + constraints, not yet measured end-to-end; [details](docs/RESEARCH.md#7-experiment-13-real-narrow-keccak-airs-logup-vs-lookup-free)).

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
