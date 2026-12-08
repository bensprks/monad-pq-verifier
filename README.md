# monad-pq-verifier

An on-chain verifier for post-quantum, zero-knowledge STARK proofs on Monad.

It verifies Plonky3 FRI proofs over the KoalaBear⁵ field with standard 32-byte Keccak-256 commitments, in Plonky3's `HidingFriPcs` zero-knowledge layout or the candidate LeanZK layout ([`docs/LEANZK.md`](docs/LEANZK.md)). Security rests on hashing alone: no elliptic curves, no pairings, no trusted setup.

**Status:** `HidingFriVerifier`, the polynomial-commitment (PCS) opening verifier, is implemented and passes differential tests against real Plonky3 proofs for both pinned layouts (`Layout.HidingFriPcs`, production default, and `Layout.LeanZk`, experimental PCS opening support) with standard 32-byte Keccak-256 Merkle digests. The application layer (`IStarkVerifier`, which checks an app's AIR constraints, including LeanZK's STARK-side changes) is not implemented yet. **This code has not been audited; LeanZK is a candidate zero-knowledge construction whose formal joint-distribution HVZK simulator proof and external review are pending.**

---

## Results

Measured on local Monad (`anvil --network monad`) with proofs shaped like the planned narrow Keccak AIR: 2^13 rows, 96 trace + 20 quotient columns.

| Profile | Rate · queries · PoW | Proof size | Gas (max charged) | Gas spread |
|---|---|---:|---:|---:|
| 100-bit | 1/64 · 26 · 24b | 79.1 KB | 6.70M | 1.6% |
| 100-bit, less prover RAM | 1/32 · 31 · 22b | 87.7 KB | 7.63M | 1.8% |
| 128-bit | 1/64 · 35 · 22/20/22b | 102.5 KB | 8.68M | 0.9% |

- Gas is the most charged for any proof in the sample, calldata included. Spread is how much that varies across 20 proofs (5 for 128-bit).
- Every mutated proof was rejected (32 of 32 per profile).
- These were measured with the verifier from [#17](https://github.com/bensprks/monad-pq-verifier/pull/17), before `Layout` support was added.
- The current verifier contract is 22.5 KB (`22,474 B`) and costs ~5.22M gas to deploy, depending on the configuration.

### LeanZK (experiment 12)

LeanZK is a candidate layout that moves zero knowledge from the PCS into the STARK while keeping standard 32-byte Keccak-256 commitments. The table below is the archived Experiment 12 comparison (`22,677 B` prototype verifier, 1 opening per config, seed 7) for Experiment 10's two Keccak AIR designs, selected under a **projected** 15 s desktop WASM criterion. Each cell gives calldata and `gas_used` for PCS verification on local Monad. These designs carry lookup columns and a degree-3 quotient, so they are larger than the opening shape above; compare within this table.

| Design | Profile | `HidingFriPcs` | LeanZK |
|---|---|---:|---:|
| `keccak-air-reshaped` | 128-bit | 174.6 KB, 11.86M | **111.7 KB, 7.72M** (−35%) |
| `keccak-air-reshaped` | 100-bit | 131.9 KB, 8.88M | **86.6 KB, 5.87M** (−34%) |
| `zisk-narrow` | 128-bit | 179.6 KB, 12.53M | **115.2 KB, 8.04M** (−36%) |
| `zisk-narrow` | 100-bit | 149.6 KB, 10.22M | **88.4 KB, 6.08M** (−40%) |

- On the current `22,474 B` verifier, a 20-proof run of `keccak-air-reshaped` 100-bit LeanZK (`seeds 1..20`, `0%` headroom) measured **5.85M max charged gas** (`1.93%` charged-gas spread, `4.44M` max exec, `32/32` random calldata mutations rejected).
- Shipped LeanZK support covers PCS opening verification only; statistical ZK is not yet established pending a formal simulator proof and external review ([`docs/LEANZK.md`](docs/LEANZK.md#3-zero-knowledge-design-notes-not-yet-formally-proved)).
- Full results, modeled soundness assumptions, rejected 25-byte digest findings, and projected desktop WASM prover measurements are in [`docs/LEANZK.md`](docs/LEANZK.md#6-results-experiment-12).

---

## Quickstart

### Run the tests

Requires [Foundry](https://book.getfoundry.sh/) ≥ 1.9.0.

```bash
git clone --recursive https://github.com/bensprks/monad-pq-verifier
cd monad-pq-verifier
forge test
```

Optional extras:

```bash
python3 scripts/monad_bench.py --selftest   # check the Monad fee-model harness (needs anvil)
halmos --contract KoalaBear5SymbolicTest    # symbolic proofs for field checks (needs Halmos)
```

### Use it in your project

```bash
forge install bensprks/monad-pq-verifier
```

Your `foundry.toml` needs Solidity ≥ 0.8.30 and `via_ir = true`; without it the verifier fails to compile with "stack too deep".

```solidity
import {IPcsVerifier} from "monad-pq-verifier/interfaces/IPcsVerifier.sol";
import {HidingFriVerifier} from "monad-pq-verifier/pcs/HidingFriVerifier.sol";
```

Deploy one `HidingFriVerifier` per proof configuration, passing a `HidingFriVerifier.Config`: `layout` (`Layout.HidingFriPcs` or `Layout.LeanZk`), trace height, blowup, final-polynomial length, queries, PoW bits, per-batch widths and opening points, fold arities and transcript seeds. Then call `verifyOpening(transcriptState, commitments, claims, proof)`, which reverts on any invalid proof. [`test/HidingFriVerifier.t.sol`](test/HidingFriVerifier.t.sol) shows the full flow with a real Plonky3 proof.

> **Upgrading from pre-`Layout` configs:** Adding `layout` changes the constructor tuple ABI (set `layout: HidingFriVerifier.Layout.HidingFriPcs` in Solidity and `"layout": 0` in fixture JSONs for existing `HidingFriPcs` deployments). The deployed `verifyOpening` ABI is unchanged.

### Generate proofs

`prover/` is a Rust CLI pinned to Plonky3 `0d80373`. It generates a `HidingFriPcs` (or `--pcs lean`) proof, checks it with Plonky3's own verifier, and exports it as a test fixture. This command reproduces `test/fixtures/arity_8_2/fixture.json` byte for byte:

```bash
cd prover
cargo run --release -- --log-height 8 --queries 8 --out-dir ../scratch/arity_8_2
```

Other flags: `--pcs hiding|lean`, `--widths`, `--points`, `--log-blowup`, `--max-log-arity`, `--log-final-poly`, `--batch-pow`, `--commit-pow`, `--query-pow`, `--seed`.

---

## How it's built for Monad

- **Proof bytes are expensive.** Under EIP-7623, every nonzero calldata byte adds 40 gas to a minimum transaction cost, so a 100 KiB proof costs roughly 4.1M gas at minimum, however cheap it is to verify. Proofs are packed raw with no ABI padding, internal Merkle trees are binary (4-ary trees cost 10–15% more in sibling bytes), and the final FRI polynomial is kept small.
- **Gas is predictable.** Monad bills a transaction's gas limit, not the gas it uses, so any headroom a wallet adds is paid for. Verification cost varies by under 2% between proofs, so that headroom can stay small.
- **One contract.** All libraries are inlined into a single 22.5 KB contract, so there are no 10,100-gas cold calls between contracts. Monad's 128 KiB code limit leaves room to add an app's constraint checks to the same contract.
- **Memory is cheap.** Monad prices memory linearly (1 MiB ≈ 16k gas), so Merkle multiproof deduplication and FRI folding run in flat scratch memory.
- **One valid encoding per proof.** Every field element, Merkle row and PoW witness must be canonical (`< p`), and the proof length must match exactly.
- **Swappable PCS.** `IPcsVerifier` (polynomial openings) is separate from `IStarkVerifier` (app constraints), so apps can share one PCS verifier and later move to leanPCS (EIP-8288).

---

## Why this design

Eleven experiments (benchmarks on local Monad plus paper audits) tested the alternatives against the same requirements: proven soundness, full zero-knowledge, proving in a browser, and affordable verification on Monad. Each alternative failed at least one:

- **Hiding WHIR:** cheap without zero-knowledge, but proven full ZK pushes proofs to 240 KB or more.
- **Binary fields (Flock):** the verifier costs 12.1B gas and exceeds Monad's 8 MiB memory cap, and no proven-ZK binary-field PCS exists.
- **SmallWood+:** evaluating circuit wiring alone costs at least 120M gas.
- **Large prime fields (P191, BN254 Fr):** multiplication is cheap, but larger elements cost more in calldata than they save.
- **ProveKit:** 39 s to prove in a browser, and not fully zero-knowledge.

A twelfth experiment explored moving zero knowledge from the PCS into the STARK (LeanZK, [`docs/LEANZK.md`](docs/LEANZK.md)). Under modeled parameters it uses 25–40% less verification gas and makes proofs 34–36% smaller.

Full numbers, sources and the security analysis are in [`docs/RESEARCH.md`](docs/RESEARCH.md). Experiment code is preserved at tags [`research-archive`](https://github.com/bensprks/monad-pq-verifier/tree/research-archive) (experiments 01–11) and [`research-archive-exp12`](https://github.com/bensprks/monad-pq-verifier/tree/research-archive-exp12/research/lean-zk) (experiment 12).

---

## Security

| Profile (`HidingFriPcs`) | Classical soundness (proven) | Quantum soundness (QROM) |
|---|---:|---:|
| 100-bit | 100 bits | ~50 bits |
| 128-bit | 127.3 bits | ~64 bits |

- Soundness uses proven Johnson-regime bounds (`p3-security`), with no conjectures. LeanZK's 100/128-bit figures are **modeled** over proxy AIRs and require the outer `IStarkVerifier` to enforce `ood_pow_bits`, live LogUp constraints, and `Z_S` boundaries ([`docs/LEANZK.md`](docs/LEANZK.md#4-modeled-soundness-accounting)).
- Under `Layout.HidingFriPcs`, zero-knowledge is statistical (Plonky3's hiding PCS), so proofs stay private against future quantum computers ("harvest now, decrypt later"). Under `Layout.LeanZk`, statistical zero-knowledge is **not yet established**: this repo ships PCS opening verification only, and a formal joint-distribution HVZK simulator proof and external review are pending ([`docs/LEANZK.md`](docs/LEANZK.md#3-zero-knowledge-design-notes-not-yet-formally-proved)).
- This code has not been audited.

See [`docs/RESEARCH.md`](docs/RESEARCH.md#5-explicit-security-model) for the full model.

---

## Repository layout

```text
src/
├── pcs/HidingFriVerifier.sol   # The verifier (implements IPcsVerifier): HidingFriPcs or LeanZK layout
├── crypto/KeccakSponge.sol     # Fiat–Shamir transcript matching Plonky3's Keccak challenger
├── crypto/PrunedMerkle.sol     # Binary Keccak-256 Merkle multiproof checks
├── fields/KoalaBear5.sol       # KoalaBear / KoalaBear⁵ arithmetic and canonical-encoding checks
└── interfaces/                 # IPcsVerifier (openings), IStarkVerifier (app proofs)
test/                           # Fuzz and differential tests, Halmos proofs, Plonky3 fixtures
prover/                         # Rust CLI that generates Plonky3 proofs and fixtures
scripts/monad_bench.py          # Gas, gas-spread and mutation benchmarks on local Monad
docs/RESEARCH.md                # The experiments and why this design was chosen
docs/LEANZK.md                  # LeanZK: layout, zero-knowledge argument, results
```

---

## License

[MIT](LICENSE)
