# Monad PQ ZK

Hash-based zero-knowledge STARK primitives for Monad.

Proofs use Plonky3 `HidingFriPcs` over KoalaBear⁵ with standard 32-byte Keccak-256 commitments and Fiat–Shamir transcripts—no elliptic curves, no pairings, no trusted setup. Application state can use Athena Consortium's unmodified `RESCUE(p, 24, 8)` true capacity-8 sponge, verified on chain.

**Status:** v0.2.0 is a reference release for integration and benchmarking. The verifiers are tested against Plonky3 proofs and include fuzz, mutation, and symbolic arithmetic checks. **This code has not been audited.**

## At a glance

Measured on local Monad with charged gas including calldata. The benchmark rejected every mutation it tested.

| | **Reference withdrawal** ([example](examples/rescue24-withdraw)) | Standalone PCS (`HidingFriVerifier`, 100-bit) | Standalone PCS (`HidingFriVerifier`, 128-bit) |
|---|---:|---:|---:|
| Scope | Full withdrawal (36 Rescue-24 sponges, 60-bit conservation, recipient binding) | Opening only (2^13 × 96+20 benchmark) | Opening only (2^13 × 96+20 benchmark) |
| Classical proof soundness | **100.98 bits** | 100 bits | 127.3 bits |
| Proof size | **45.1–48.3 KB** | 76.4–80.5 KB | 100.6–102.7 KB |
| Gas on Monad | **2.77M** | 3.97M | 5.04M |
| Gas spread across proofs | **2.8%** | 2.4% | 1.1% |
| Contract runtime *(128 KiB cap)* | **83.4 KB** | 32.4 KB | 32.4 KB |
| Browser proving time | PENDING | PENDING | PENDING |

The classical soundness figures use proven Johnson-regime bounds. See the [security model](docs/RESEARCH.md#5-explicit-security-model) for the scope of the proof guarantees, the QROM estimates, and the application hash assumptions.

## What's in this repo

| Contract | Purpose |
|---|---|
| `HidingFriVerifier` (`IPcsVerifier`) | Standalone Plonky3 `HidingFriPcs` opening verifier (`32.4 KB`). |
| `UniStarkVerifier` (`IStarkVerifier`) | Base verifier for any Plonky3 `p3-uni-stark` circuit, with an optional challenge (aux) phase for lookups, and a Rust generator in `prover/`. |
| `ConstraintProgram`, `BasePolyEval` | Bytecode constraint evaluation and periodic-column evaluation for AIRs too large for straight-line verifiers. |
| `Rescue24HintedSwar` | On-chain verifier for Athena `RESCUE(p, 24, 8)` true capacity-8 sponge (`~122k` gas/compression with calldata hints + 3-lane SWAR MDS). |
| `Rescue24AirEval` | Reusable packed-constant `k = 1` Rescue-24 round evaluator for custom `UniStarkVerifier` circuits. |
| `PublicInputs` | Canonical encodings for statement inputs: digests (`writeDigest`, `reduce`), bounded integers, addresses. |

[`examples/rescue24-withdraw`](examples/rescue24-withdraw) is a complete privacy-pool withdrawal statement built from these primitives: circuit, generated verifier, encoder and Rust prover. It is a reference and benchmark, not a deployable protocol.

Applications such as privacy pools `forge install` this library and own their statements, custody, deposit queues and rollover contracts.

## Install

```bash
forge install bensprks/monad-pq-zk@v0.2.0
```

The release profile pins Solidity 0.8.30, Prague, and `via_ir = true`. For Rust consumers, `monad_pq_prover` exposes the `HidingFriPcs` prover configuration, the Rescue-24 hash and AIR helpers, public-input encodings, raw proof serialization (`stark_wire`), the Solidity verifier generator (`stark_gen`, with an optional challenge phase for lookups), and SHA-256 and RSA-2048 chips (`sha256`, `rsa2048`) for DKIM email statements.

## Documentation

| | |
|---|---|
| [`docs/INTEGRATION.md`](docs/INTEGRATION.md) | Deploy, verify, encode public inputs, generate proofs, run tests & benchmarks, repo layout |
| [Reference withdrawal](examples/rescue24-withdraw) | Example statement, its pinned profile, and what a pool must still handle |
| [`docs/RESEARCH.md`](docs/RESEARCH.md) | Experiments 01–25, security model, why each alternative was kept or eliminated |

## License

[MIT](LICENSE)
