# Roadmap

Each experiment is one pull request in `experiments/<id>-<name>/`. Each states its hypothesis, what it measures and what would stop it. Order matters only where noted; the rest can run in parallel.

## Workloads

A workload is a pinned statement every candidate proves, so results compare like for like. Each gets a spec in `workloads/` when its first experiment needs it.

| Id | Statement | Why |
|---|---|---|
| `whir-open-2^k` | One polynomial-commitment opening at 2^k variables, no circuit | Matches the upstream standalone WHIR figures, and sets the floor any WHIR-based design pays |
| `keccak-xN` | N Keccak-f[1600] permutations with private inputs and wiring (N = 16, 20, 64) | Quantum Pools' Keccak paths and nullifiers; the main cost of a Keccak-based withdrawal |
| `qp-withdraw-v0` | Synthetic Quantum Pools withdrawal: Keccak tree path(s), nullifier, 112-bit value conservation, change note, bound payout | The first real target. Tree shape (binary vs 4-ary, one vs two paths) is a parameter, because it changes the permutation count by 3–4× |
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
- KoalaBear degree 4, 5 and 8 extensions,
- BabyBear degree 4 and 5,
- Goldilocks degree 2 and 3,
- Mersenne-31 degree 4,
- a ~254-bit prime field (native `MULMOD`, no extension),
- GF(2^128) (carry-less multiply emulated with integer multiplies, the Kronecker trick).

**Hypothesis.** The ~254-bit prime field is at least 5× cheaper per operation on chain and has no 128-bit field-size cliff. That field is only a prime field here, with no curve or pairing, so the BN254 warning does not apply to it. The price is a slower client prover and larger first-round openings.

**Stop/choose.** Carry at most two fields into 03.

### 03 · WHIR baseline on Monad

**Question.** What does a standalone WHIR opening cost on Monad, once it is made safe for these goals?

**Method.**
- Reproduce the upstream `sol-whir-p3` / `sol-spartan-whir` figures first.
- Then sweep:
  - the 100 and 128 profiles,
  - full 32-byte digests against truncated ones,
  - grinding at 16–28 bits, timing the grinding natively and in WASM,
  - folding factor and rate,
  - the field(s) chosen in 02.

**Depends on.** 02 for the field choice; it can start on the upstream configuration.

### 04 · Keccak in the circuit

**Question.** What is the cheapest way to prove `keccak-xN` with private wiring, for the client and for proof size?

**Approaches.**
- R1CS for Spartan, over a small field and over a ~254-bit field,
- a Plonky3 AIR,
- a sumcheck/GKR circuit (Keccacheck-style).

**Measures.** Constraints or columns, prover time and memory (native and WASM), and committed size.

**Stop.** Any approach over 5 s in the browser for N = 20.

### 05 · First end-to-end candidate

**Question.** Does Spartan + WHIR with Keccak commitments, full ZK and a Solidity verifier meet the targets on `qp-withdraw-v0` and `passport-enrol-v0`?

**Method.** Build one shared verifier. Compare per-app instances against a universal verifier, shapes A and B in the [charter](charter.md#open-question-what-general-means).

**Depends on.** 03 and 04.

### 06 · SmallWood+

**Question.** Does SmallWood+'s reported proof size hold for the withdrawal witness, and what would its verifier cost on Monad?

**Method.** Start from the paper and any published code. Count verifier operations and price them with the kernels from 02. Build a prover only if the numbers justify it.

**Stop.** Verifier execution over 6M gas, or no credible path to a client prover under 5 s.

### 07 · Binary-field provers

**Question.** Can Flock, BinarySpartan or a similar binary-field prover with a succinct verifier work on Monad without a carry-less multiply?

**When.** Only if 02 puts GF(2^128) multiplication within reach. A Binius64 Solidity verifier was reported at billions of gas.

### 08 · Passport through ProveKit

**Question.** Does ProveKit (Noir → R1CS → Spartan–WHIR) prove `passport-enrol-v0` within 30 s and 4 GB, and can its proof be verified directly without its Groth16 wrapper?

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
