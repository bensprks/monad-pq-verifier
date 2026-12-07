# Roadmap

Each experiment is one pull request in `experiments/<id>-<name>/`. Each states its hypothesis, what it measures and what would stop it. Order matters only where noted; the rest can run in parallel.

## Workloads

A workload is a pinned statement every candidate proves, so results compare like for like. Each gets a spec in `workloads/` when its first experiment needs it.

| Id | Statement | Why |
|---|---|---|
| `whir-open-2^k` | One polynomial-commitment opening at 2^k variables, no circuit | Matches the upstream standalone WHIR figures, and sets the floor any WHIR-based design pays |
| `keccak-xN` | N Keccak-f[1600] permutations with private inputs and wiring (N = 16, 20, 64) | Quantum Pools' Keccak paths and nullifiers; the main cost of a Keccak-based withdrawal |
| `qp-withdraw-v0` | Synthetic Quantum Pools withdrawal: one membership path in a 4-ary Keccak-256 tree of depth 16, nullifier, 112-bit value conservation, change note, bound payout; about 20 permutations | The first real target, pinned in the [charter](charter.md#decisions). A second, curated-set path is measured as a variant. Today's binary tree with two paths would need about 68 permutations. |
| `passport-enrol-v0` | Synthetic Passport enrollment: SHA-256 over a signed DKIM header, RSA-2048 signature, challenge and expiry | The second target, with a different hash and big-integer arithmetic |

## Experiments

### 01 · Monad cost model

**Question.** Which Monad EVM facts does a verifier's cost depend on, and does anvil's `MonadTen` mode match the Monad client?

**Measures.**
- the calldata floor and gas-limit charging (already confirmed by the harness self-test),
- memory expansion pricing,
- code-size and initcode limits, and the per-transaction gas cap,
- the opcodes verifiers lean on (`KECCAK256`, `MULMOD`, `ADDMOD`, `CALLDATACOPY`, `CODECOPY`, `MCOPY`),
- cold access and MIP-8 page pricing,
- precompile prices: modexp, SHA-256, P-256, BN254 operations, blake2f.

Each is checked against the `category-labs/monad` source as well as anvil.

**Output.** `docs/monad-cost-model.md`, plus microbenchmarks the other experiments reuse.

### 02 · Field arithmetic kernels

**Question.** What does one field multiplication, inversion, Merkle step and sumcheck round cost on Monad in each candidate field?

**Candidates.**
- KoalaBear degree 4, 5, 6 and 8 extensions,
- BabyBear degree 4 and 5,
- Goldilocks degree 2 and 3,
- Mersenne-31 degree 4,
- a ~192-bit NTT-friendly prime: 24-byte elements, three-limb client arithmetic, the same 8-gas `MULMOD`,
- a ~254-bit prime field (BN254's scalar field, which already has prover tooling),
- GF(2^128) (carry-less multiply emulated with integer multiplies, the Kronecker trick).

For each field, state which domain sizes (2^16–2^24) reach 128 proven bits without a larger extension.

**Hypothesis.** A single large prime field is at least 5× cheaper per operation on chain than any small-field extension, and avoids the extension jump at 128 bits. That field is only a prime field here, with no curve or pairing, so the BN254 warning does not apply to it. The price is a slower client prover and larger first-round openings. Between 192 and 254 bits, the trade is 25% less calldata per element and faster client arithmetic against existing tooling and more soundness margin at large domains.

**Stop/choose.** Carry at most two fields into 03.

### 03 · WHIR baseline on Monad

**Question.** What does a standalone WHIR opening cost on Monad, once it is made safe for these goals?

**Method.**
- Reproduce the upstream `sol-whir-p3` / `sol-spartan-whir` figures first.
- Then sweep:
  - the 100 and 128 profiles,
  - full 32-byte digests against truncated ones,
  - witness sizes 2^16–2^22 against initial rates 1/4–1/32,
  - folding factors 3 and 4,
  - Merkle arity 2 and 4,
  - grinding at 16–28 bits, timing the grinding natively and in single- and multi-threaded WASM,
  - the field(s) chosen in 02.
- Measure every configuration over at least 20 proofs, and check non-canonical encodings.

**Why witness size matters here.** In the proven regime each query buys about ½·log₂(1/ρ) bits: one bit at rate 1/4, two at 1/16. A low rate cuts queries and proof size, but multiplies the prover's FFT. That is affordable for a 2^16 witness and not for a 2^22 one. So 04's witness size decides which rates 03 can use.

**Stop.** Any configuration that cannot prove a withdrawal-sized witness in 5 s in the browser.

**Depends on.** 02 for the field choice; it can start on the upstream configuration.

### 04 · Keccak in the circuit

**Question.** What is the cheapest way to prove `keccak-xN` with private wiring, for the client and for proof size?

**Approaches.**
- a Plonky3 AIR (`keccak-air`, with `uni-stark` or `multi-stark`),
- a GKR circuit that commits only input and output states (Plonky3's `gkr` crate, reilabs/keccacheck),
- R1CS for Spartan, over a small field and over a large prime field (ProveKit's Noir Keccak, spartan-whir),
- Flock (Plonky3's `flock` crate) as a non-ZK reference.

**Measures.** Constraints or columns, committed field elements (this sets 03's witness size), prover time and memory (native and WASM), and proof size.

**Stop.** Any approach over 5 s in the browser for N = 20.

### 05 · First end-to-end candidate

**Question.** Does Spartan + WHIR with Keccak commitments, full ZK and a Solidity verifier meet the targets on `qp-withdraw-v0` and `passport-enrol-v0`?

**Method.** Build one shared verifier. Compare per-app instances against a universal verifier, shapes A and B in the [charter](charter.md#open-question-what-general-means).

Do not write a Solidity verifier for classic Spartan with separate SPARK commitments: its full-ZK proof is ~1.84 MB. Aim for a single batched WHIR commitment, for example:
- a SuperSpartan-style or multivariate AIR with lookups,
- a stacked-commitment Spartan for Passport's R1CS.

**Depends on.** 03 and 04.

### 06 · SmallWood+

**Question.** Does SmallWood+'s reported proof size hold for the withdrawal witness, and what would its verifier cost on Monad?

**Method.**
- First check whether its parameter sets use proven bounds only; if not, it cannot qualify.
- Start from the paper and any published code.
- Count verifier operations and price them with the kernels from 02.
- Build a prover only if the numbers justify it.

**Stop.** Verifier execution over 6M gas, or no credible path to a client prover under 5 s.

### 07 · Binary-field provers

**Question.** Can Flock, BinarySpartan or a similar binary-field prover with a succinct verifier work on Monad without a carry-less multiply?

**When.** Only if 02 puts GF(2^128) multiplication within reach. A Binius64 Solidity verifier was reported at billions of gas.

### 08 · Passport through ProveKit

**Question.** Does ProveKit (Noir → R1CS → Spartan–WHIR) prove `passport-enrol-v0` within 30 s and 4 GB, and can its proof be verified directly, without its Groth16 wrapper, inside Passport's 12M-gas budget?

### 09 · Precompile variants

**Question.** Which single precompile would help most, and how much?

**Candidates.** An extension-field multiply-accumulate, NTT, or carry-less multiply, prototyped in a local Monad fork. Results are reported as extra variants beside the today's-EVM numbers.

**When.** After 03–05 produce real gas profiles.

## Already known

Results from the application repositories, not re-measured here yet:

- **Quantum Pools PR #1.**
  - A wide Keccak AIR under Plonky3 FRI produced 0.7–3 MB proofs.
  - Flock proved 128 permutations in the browser in 0.40 s with a 101 KB proof, but without zero-knowledge and without an EVM verifier.
  - A carry-less 64-bit multiply cost 1,054 gas in the EVM.
- **Community Passport PR #4.**
  - Spartan–WHIR inner proofs of the RSA/SHA-256 header took 0.26–0.38 s and 0.5–0.7 GB.
  - LeanVM recursion took 72 s and 15 GB.
  - The recursive root verified on Monad at 98 KB and 9.87M gas.
