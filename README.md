# Monad PQ ZK

Hash-based zero-knowledge STARK primitives for Monad.

Proofs use Plonky3 `HidingFriPcs` over KoalaBear⁵ with standard 32-byte Keccak-256 commitments and Fiat–Shamir transcripts—no elliptic curves, no pairings, no trusted setup. Application state can use Athena Consortium's unmodified `RESCUE(p, 24, 8)` true capacity-8 sponge, verified on chain.

**Status:** v0.1.0 is a reference release for integration and benchmarking. The verifiers are tested against Plonky3 proofs and include fuzz, mutation, and symbolic arithmetic checks. **This code has not been audited.**

## At a glance

Measured on local Monad with charged gas including calldata. The benchmark rejected every mutation it tested.

| | **Reference withdrawal** ([example](examples/rescue24-withdraw)) | Standalone PCS (`HidingFriVerifier`, 100-bit) | Standalone PCS (`HidingFriVerifier`, 128-bit) |
|---|---:|---:|---:|
| Scope | Full withdrawal (36 Rescue-24 sponges, 60-bit conservation, recipient binding) | Opening only (2^13 × 96+20 benchmark) | Opening only (2^13 × 96+20 benchmark) |
| Classical proof soundness | **100.98 bits** | 100 bits | 127.3 bits |
| Proof size | **59.6–60.6 KB** | 79.1 KB | 102.5 KB |
| Gas on Monad | **3.80M** | 4.00M | 5.08M |
| Gas spread across proofs | **0.66%** | 2.4% | 1.1% |
| Contract runtime *(128 KiB cap)* | **83.5 KB** | 33.2 KB | 33.2 KB |
| Browser proving time | PENDING | PENDING | PENDING |

The classical soundness figures use proven Johnson-regime bounds. See the [security model](docs/RESEARCH.md#5-explicit-security-model) for the scope of the proof guarantees, the QROM estimates, and the application hash assumptions.

## What's in this repo

| Contract | Purpose |
|---|---|
| `HidingFriVerifier` (`IPcsVerifier`) | Standalone Plonky3 `HidingFriPcs` opening verifier (`33.2 KB`). |
| `UniStarkVerifier` (`IStarkVerifier`) | Base verifier for any Plonky3 `p3-uni-stark` circuit, with Rust generator in `prover/`. |
| `Rescue24HintedSwar` | On-chain verifier for Athena `RESCUE(p, 24, 8)` true capacity-8 sponge (`~122k` gas/compression with calldata hints + 3-lane SWAR MDS). |
| `Rescue24AirEval` | Reusable packed-constant `k = 1` Rescue-24 round evaluator for custom `UniStarkVerifier` circuits. |
| `PublicInputs` | Canonical encodings for statement inputs: digests (`writeDigest`, `reduce`), bounded integers, addresses. |
| `TargetSumXmss` | Stateful Keccak-256 hash-based signature verifier (generalized XMSS over target-sum Winternitz, ePrint 2025/055), with Rust reference signer in `prover/`. |
| `TargetSumXmssVerifier` (`IHashSigVerifier`) | One `TargetSumXmss` parameter set behind a stateless verifier interface that returns the signed leaf index (`1.9 KB`). |

[`examples/rescue24-withdraw`](examples/rescue24-withdraw) is a complete privacy-pool withdrawal statement built from these primitives: circuit, generated verifier, encoder and Rust prover. It is a reference and benchmark, not a deployable protocol.

### Hash-based signature parameter sets

`TargetSumXmss` ships six parameter sets. The library has no default; each caller picks one. All use `w = 16`, full 32-byte Keccak-256 hashes, and a key of `2^h` one-time leaves. The caller must never accept two signatures under one leaf.

| Set | Chains | Leaves | Signature | Proven security (classical / quantum) | Charged gas on Monad, account with one-time-leaf check |
|---|---:|---:|---:|---|---:|
| `W16_H10` | 64 | 1,024 | 2,400 B | 226 / 98 bits | 129.6k |
| `W16_H14` | 64 | 16,384 | 2,528 B | 222 / 94 bits | 132.6k |
| `W16_V40_H10` | 40 | 1,024 | 1,632 B | 156 / 75 bits | 95.8k |
| `W16_V40_H14` | 40 | 16,384 | 1,760 B | 156 / 75 bits | 98.9k |
| `W16_V32_H10` | 32 | 1,024 | 1,376 B | 124 / 59 bits | 84.5k |
| `W16_V32_H14` | 32 | 16,384 | 1,504 B | 124 / 59 bits | 87.6k |

The security bits come from Corollary 2 of ePrint 2025/055: its random-oracle (classical) and quantum-random-oracle bounds, for up to `2^h` signatures and `2^16` signer attempts, rounded down. They are not heuristic estimates. The reference account integration inlines the library with `W16_V32_H14`. With the `IHashSigVerifier` encoding, where seed, root and leaf index travel in the signature, a transaction costs 90.7k gas.

Applications such as privacy pools `forge install` this library and own their statements, custody, deposit queues and rollover contracts.

## Install

```bash
forge install bensprks/monad-pq-zk@v0.1.0
```

The release profile pins Solidity 0.8.30, Prague, and `via_ir = true`. For Rust consumers, `monad_pq_prover` exposes the `HidingFriPcs` prover configuration, the Rescue-24 hash and AIR helpers, public-input encodings, raw proof serialization (`stark_wire`), and the Solidity verifier generator (`stark_gen`).

## Documentation

| | |
|---|---|
| [`docs/INTEGRATION.md`](docs/INTEGRATION.md) | Deploy, verify, encode public inputs, generate proofs, run tests & benchmarks, repo layout |
| [Reference withdrawal](examples/rescue24-withdraw) | Example statement, its pinned profile, and what a pool must still handle |
| [`docs/RESEARCH.md`](docs/RESEARCH.md) | Experiments 01–25, security model, why each alternative was kept or eliminated |

## License

[MIT](LICENSE)
