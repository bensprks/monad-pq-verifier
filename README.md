# monad-pq-verifier

An on-chain verifier for post-quantum, zero-knowledge STARK proofs on Monad.

It verifies Plonky3 `HidingFriPcs` proofs over the KoalaBear⁵ field with Keccak-256 commitments. Security rests on hashing alone: no elliptic curves, no pairings, no trusted setup.

**Status:** `HidingFriVerifier`, the polynomial-commitment (PCS) verifier, is implemented and passes differential tests against real Plonky3 proofs. `UniStarkVerifier` implements the application layer (`IStarkVerifier`) for Plonky3 `p3-uni-stark` proofs: a generator in `prover/` turns a Plonky3 AIR into a single verifier contract, and verifiers generated for two small test AIRs pass the same differential tests. No production AIR (such as a Keccak AIR) is wired up yet. **This code has not been audited.**

---

## Results

Measured on local Monad (`anvil --network monad`) with proofs shaped like the planned narrow Keccak AIR: 2^13 rows, 96 trace + 20 quotient columns.

| Profile | Rate · queries · PoW | Proof size | Gas (max charged) | Execution gas | Gas spread |
|---|---|---:|---:|---:|---:|
| 100-bit | 1/64 · 26 · 24b | 79.1 KB | 4.00M | 2.62M | 2.4% |
| 100-bit, less prover RAM | 1/32 · 31 · 22b | 87.7 KB | 4.48M | 2.99M | 2.3% |
| 128-bit | 1/64 · 35 · 22/20/22b | 102.5 KB | 5.08M | 3.36M | 1.1% |

- Gas is the most charged for any proof in the sample, calldata included. Execution gas is the verifier's share of it, without the 21,000 base cost and calldata. Spread is how much charged gas varies across 20 proofs (5 for 128-bit).
- Every mutated proof was rejected (32 of 32 per profile), as was every non-canonical `x + p` re-encoding of a field element (64 of 64).
- The verifier contract is 32.7 KB and costs 7.38M gas to deploy.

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

Deploy one `HidingFriVerifier` per proof configuration, passing a `HidingFriCore.Config` (trace height, blowup, final-polynomial length, queries, PoW bits, per-matrix widths and opening points, `matricesPerCommitment`, fold arities, transcript seeds). Then call `verifyOpening(transcriptState, commitments, claims, proof)`, which reverts with `IPcsVerifier.InvalidProof()` or a more specific field/PCS custom error on any invalid proof. [`test/HidingFriVerifier.t.sol`](test/HidingFriVerifier.t.sol) shows the full flow with a real Plonky3 proof.

To verify whole STARK proofs, generate a verifier for your AIR (see [Generate proofs](#generate-proofs)). The generated contract inherits `UniStarkVerifier` (which builds on `HidingFriCore` and implements `IStarkVerifier` cleanly, without exposing `verifyOpening`), has no constructor arguments, and pins the AIR, trace height and PCS parameters; `configHash()` commits to all of them. Call `verify(publicInputs, proof)`, which reverts with `IStarkVerifier.InvalidProof()` or a more specific field/PCS custom error (`NonCanonicalFieldElement()`, `InvalidProofOfWork()`, `InvalidMerkleProof()`) on any invalid proof. [`test/stark/UniStarkVerifier.t.sol`](test/stark/UniStarkVerifier.t.sol) shows the full flow.

### Generate proofs

`prover/` is a Rust CLI pinned to Plonky3 `0d80373`. It generates a `HidingFriPcs` proof, checks it with Plonky3's own verifier, and exports it as a test fixture. This command reproduces `test/fixtures/arity_8_2/fixture.json` byte for byte:

```bash
cd prover
cargo run --release -- --log-height 8 --queries 8 --out-dir ../scratch/arity_8_2
```

Other flags: `--widths`, `--points`, `--groups`, `--log-blowup`, `--max-log-arity`, `--log-final-poly`, `--batch-pow`, `--commit-pow`, `--query-pow`, `--seed`.

`monad-pq-stark` does the same for whole `p3-uni-stark` proofs. It proves a Plonky3 AIR, checks the proof with Plonky3's verifier, exports it, and generates the matching Solidity verifier from the AIR's symbolic constraints. This command reproduces `test/fixtures/stark/fib/fixture.json` and `test/stark/generated/FibonacciStarkVerifier.sol`:

```bash
cd prover
cargo run --release --bin monad-pq-stark -- --air fib --proofs 2 --seed 42 \
  --out-dir ../scratch/stark/fib --sol-out ../scratch/FibonacciStarkVerifier.sol
```

`--air` selects one of the AIRs in [`prover/src/bin/monad-pq-stark/airs.rs`](prover/src/bin/monad-pq-stark/airs.rs) (`fib`, `mix`, `bool`); to add one, implement it there and add it to the `--air` match in `main.rs`. Other flags: `--log-height`, `--ood-pow`, `--contract-name`, `--import-prefix` (use `monad-pq-verifier/` in a project that installed this repo), `--write-layout`, plus the PCS flags above. Omit `--seed` to use fresh OS entropy for PCS salts and masks (`--seed` is for deterministic public fixtures only); default FRI flags are fast test parameters, so compute proven bits with `p3-security` before production deployment. The generator supports base-field constraints over the main trace, public values, periodic columns and the first/last/transition selectors, with constraint degree up to 4. It rejects preprocessed columns, extension-field constraints, lookups, arities above 8, and empty constraint sets.

---

## How it's built for Monad

- **Proof bytes are expensive.** Under EIP-7623, every nonzero calldata byte adds 40 gas to a minimum transaction cost, so a 100 KiB proof costs roughly 4.1M gas at minimum, however cheap it is to verify. Proofs are packed raw with no ABI padding, internal Merkle trees are binary (4-ary trees cost 10–15% more in sibling bytes), and the final FRI polynomial is kept small.
- **Gas is predictable.** Monad bills a transaction's gas limit, not the gas it uses, so any headroom a wallet adds is paid for. Verification cost varies by under 2.5% (about 0.1M gas) between proofs, so that headroom can stay small.
- **One contract.** All libraries are inlined into a single 32.7 KB contract, so there are no 10,100-gas cold calls between contracts. Monad's 128 KiB code limit leaves room to add an app's constraint checks to the same contract.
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

A twelfth experiment explored moving zero knowledge from the PCS into the STARK (LeanZK, [`docs/LEANZK.md`](docs/LEANZK.md)). Under modeled parameters, prototype benchmarks showed 25–40% less verification gas (vs. the pre-optimization verifier) and 34–36% smaller proofs; it is kept out of `src/` as a documented research candidate until its zero-knowledge proof is formally established and compared end-to-end with `IStarkVerifier`.

Full numbers, sources and the security analysis are in [`docs/RESEARCH.md`](docs/RESEARCH.md). Experiment code is preserved at tags [`research-archive`](https://github.com/bensprks/monad-pq-verifier/tree/research-archive) (experiments 01–11) and [`research-archive-exp12`](https://github.com/bensprks/monad-pq-verifier/tree/research-archive-exp12/research/lean-zk) (experiment 12).

---

## Security

| Profile | Classical soundness (proven) | Quantum soundness (QROM) |
|---|---:|---:|
| 100-bit | 100 bits | ~50 bits |
| 128-bit | 127.3 bits | ~64 bits |

- Soundness uses proven bounds only (Johnson regime), with no conjectures.
- Zero-knowledge is statistical, so proofs stay private even against future quantum computers ("harvest now, decrypt later").
- This code has not been audited.

See [`docs/RESEARCH.md`](docs/RESEARCH.md#5-explicit-security-model) for the full model.

---

## Repository layout

```text
src/
├── pcs/HidingFriCore.sol       # Shared HidingFriPcs opening core (no external entry points)
├── pcs/HidingFriVerifier.sol   # Standalone PCS verifier leaf (implements IPcsVerifier)
├── pcs/FriFold.sol             # FRI folding kernel with lazy modular reduction
├── stark/UniStarkVerifier.sol  # Uni-STARK verifier base (implements IStarkVerifier); AIR-specific parts are generated
├── crypto/KeccakSponge.sol     # Fiat–Shamir transcript matching Plonky3's Keccak challenger
├── crypto/PrunedMerkle.sol     # Binary Keccak-256 Merkle multiproof checks
├── fields/KoalaBear5.sol       # KoalaBear / KoalaBear⁵ arithmetic and canonical-encoding checks
└── interfaces/                 # IPcsVerifier (openings), IStarkVerifier (app proofs)
test/                           # Fuzz and differential tests, Halmos proofs, Plonky3 fixtures
prover/                         # Rust CLI that generates Plonky3 proofs and fixtures
scripts/monad_bench.py          # Gas, gas-spread and mutation benchmarks on local Monad
scripts/bench_stark.py          # The same for generated uni-STARK verifiers, with the PCS/STARK gas split
docs/RESEARCH.md                # The experiments and why this design was chosen
docs/LEANZK.md                  # Experiment 12 (LeanZK): candidate layout, analysis, benchmarks
```

---

## License

[MIT](LICENSE)
