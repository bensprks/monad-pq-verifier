# monad-pq-verifier

Post-quantum, zero-knowledge STARK verifier primitives for Monad.

Proofs use Plonky3 `HidingFriPcs` over KoalaBear⁵ with standard 32-byte Keccak-256 commitments and Fiat–Shamir transcripts—no elliptic curves, no pairings, no trusted setup. The v1 withdrawal verifier pairs that proof system with Athena Consortium's unmodified `RESCUE(p, 24, 8)` true capacity-8 sponge.

**Status:** Core PCS, uni-STARK, and v1 Rescue-24 withdrawal verifiers pass differential, fuzz, mutation, and Halmos symbolic tests against real Plonky3 proofs. **This code has not been audited.**

## At a glance

Measured on local Monad (`anvil --network monad`, max charged gas incl. calldata; every mutated and non-canonical proof rejected):

| | **v1 Withdrawal STARK** (`Rescue24Withdraw100Verifier`) | Standalone PCS (`HidingFriVerifier`, 100-bit) | Standalone PCS (`HidingFriVerifier`, 128-bit) |
|---|---:|---:|---:|
| Scope | Full withdrawal (36 Rescue-24 sponges, 60-bit conservation, recipient binding) | Opening only (2^13 × 96+20 benchmark) | Opening only (2^13 × 96+20 benchmark) |
| Proven soundness | **100.98 bits** (~50 QROM) | 100 bits (~50 QROM) | 127.3 bits (~64 QROM) |
| Proof size | **59.6–60.6 KB** | 79.1 KB | 102.5 KB |
| Gas on Monad | **3.80M** | 4.00M | 5.08M |
| Gas spread across proofs | **0.66%** | 2.4% | 1.1% |
| Contract runtime *(128 KiB cap)* | **83.5 KB** | 33.2 KB | 33.2 KB |
| Browser proving time | PENDING | PENDING | PENDING |

All profiles use proven Johnson-regime soundness bounds and statistical zero-knowledge in the classical ROM (see [security model](docs/RESEARCH.md#5-explicit-security-model) for the 155-bit leaf-salt QROM caveat).

## What's in this repo

| Contract | Purpose |
|---|---|
| `HidingFriVerifier` (`IPcsVerifier`) | Standalone Plonky3 `HidingFriPcs` opening verifier (`33.2 KB`). |
| `UniStarkVerifier` (`IStarkVerifier`) | Base verifier for any Plonky3 `p3-uni-stark` circuit, with Rust generator in `prover/`. |
| `Rescue24HintedSwar` | On-chain verifier for Athena `RESCUE(p, 24, 8)` true capacity-8 sponge (`~122k` gas/compression with calldata hints + 3-lane SWAR MDS). |
| `Rescue24Withdraw100Verifier` | Ready-to-deploy 100-bit withdrawal verifier (`83.5 KB`, 73 cols × 512 rows, 32 public inputs incl. recipient binding). |

Downstream applications (such as privacy pools) `forge install` this library and own their own custody, batched deposit queues, and migration/rollover contracts.

## Install

```bash
forge install bensprks/monad-pq-verifier
```

Requires Solidity ≥ 0.8.30 with `via_ir = true`.

## Documentation

| | |
|---|---|
| [`docs/INTEGRATION.md`](docs/INTEGRATION.md) | Deploy, verify, encode public inputs, generate proofs, run tests & benchmarks, repo layout |
| [`docs/RESEARCH.md`](docs/RESEARCH.md) | Experiments 01–25, security model, why each alternative was kept or eliminated |

## License

[MIT](LICENSE)
