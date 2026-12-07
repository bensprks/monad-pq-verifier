# Roadmap

Each experiment is one pull request in `experiments/<id>-<name>/`, numbered as this roadmap assigns it. Each states its hypothesis, what it measures and what would stop it. Order matters only where noted; the rest can run in parallel.

## Workloads

A workload is a pinned statement every candidate proves, so results compare like for like. Each gets a spec in `workloads/` when its first experiment needs it.

| Id | Statement | Why |
|---|---|---|
| `whir-open-2^k` | One polynomial-commitment opening at 2^k variables, no circuit | Matches the upstream standalone WHIR figures, and sets the floor any WHIR-based design pays |
| `keccak-xN` | N Keccak-f[1600] permutations with private inputs and wiring (N = 16, 20, 64) | Quantum Pools' Keccak paths and nullifiers; the main cost of a Keccak-based withdrawal |
| `qp-withdraw-v0` | Synthetic Quantum Pools withdrawal: one membership path in a 4-ary Keccak-256 tree of depth 16, nullifier, 112-bit value conservation, change note, bound payout; about 20 permutations | The first real target, pinned in the [charter](charter.md#decisions). A second, curated-set path is measured as a variant. Today's binary tree with two paths would need about 68 permutations. |
| `passport-enrol-v0` | Synthetic Passport enrollment: SHA-256 over a signed DKIM header, RSA-2048 signature, challenge and expiry | The second target, with a different hash and big-integer arithmetic |

## Experiments

**Triage before 05.** Four lines are tested before 05 is built, and 05 builds on whichever survives.

| Track | Experiments | In short |
|---|---|---|
| A | 10 | A narrow Keccak AIR under hiding FRI: does full ZK fit the withdrawal targets? |
| B | 11 | Hiding WHIR with tuned masks over a larger field: does it reach the profiles? The long-term track, aligned with leanPCS ([charter decision 12](charter.md#decisions)). |
| C | 06, 07 | Rescoped with kill criteria: a SmallWood+ paper audit, and binary fields with lookup tables. |

### 01 · Monad cost model (done)

**Question.** Which Monad EVM facts does a verifier's cost depend on, and does anvil's `MonadTen` mode match the Monad client?

**Result.** See [experiment 01](../experiments/01-monad-cost-model/). anvil matches the client source on every cost measured: calldata floor and gas-limit charging, memory, code and initcode limits, the transaction cap, the opcodes verifiers lean on, cold access and storage pages, and precompile prices. Its README lists what each means for a verifier's design.

### 02 · Field arithmetic kernels (done)

**Question.** What does one field multiplication, inversion, Merkle step and sumcheck round cost on Monad in each candidate field?

**Result.** See [experiment 02](../experiments/02-field-kernels/). A large prime field multiplies for 21 gas (one `MULMOD`), 17–118× less than any extension that reaches 100 proven bits at 2^24, and reaches 128 proven bits at every domain up to 2^24 with no extension jump. It is dearer per inversion, and sending one of its elements at the calldata floor costs 46× more than multiplying it. KoalaBear (degree 5; at 128 bits, degree 6 or degree 5 with fold grinding) and P191 were carried into 03.

**Candidates.**
- KoalaBear degree 4, 5, 6 and 8 extensions,
- BabyBear degree 4 and 5,
- Goldilocks degree 2 and 3,
- Mersenne-31 degree 4,
- a ~192-bit NTT-friendly prime: 24-byte elements, three-limb client arithmetic, the same 8-gas `MULMOD`,
- GF(2^128) (carry-less multiply emulated with integer multiplies, the Kronecker trick).

BN254's scalar field was also listed here. It is no longer a candidate ([charter decision 11](charter.md#decisions)). [Experiment 02](../experiments/02-field-kernels/) measured it before that decision, and its figures stay only as a reference.

For each field, state which domain sizes (2^16–2^24) reach 128 proven bits without a larger extension.

**Hypothesis.** A single large prime field is at least 5× cheaper per operation on chain than any small-field extension, and avoids the extension jump at 128 bits. The price is a slower client prover and larger first-round openings.

**Stop/choose.** Carry at most two fields into 03.

### 03 · WHIR baseline on Monad (done)

**Question.** What does a standalone WHIR opening cost on Monad, once it is made safe for these goals?

**Result.** See [experiment 03](../experiments/03-whir-baseline/). A safe opening verifies on Monad for 2.2M–7.1M gas. A browser prover should grind 24 bits per step: 28 bits saves only 2–5% gas but takes 5.7–9.0 s per proof on average, while the 24-bit configurations meet the 5 s stretch goal. Plonky3's hiding WHIR does not reach 100 proven bits on KoalaBear⁵ as analysed today; 11 takes that up.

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

**Stop.** Any configuration that cannot prove a withdrawal-sized witness in 10 s in the browser ([charter decision 6](charter.md#decisions)).

**Depends on.** 02 for the field choice; it can start on the upstream configuration.

### 04 · Keccak in the circuit (done)

**Question.** What is the cheapest way to prove `keccak-xN` with private wiring, for the client and for proof size?

**Result.** See [experiment 04](../experiments/04-keccak-circuit/). Keccak commits 2^21 field elements at N = 20, the witness 03 has to open. Every approach but ProveKit proves N = 20 within the 5 s stretch goal on one browser thread. Only Plonky3's `uni-stark` is also zero-knowledge at 128 proven bits, with a 1.6 MB proof. Without zero knowledge, `multi-stark` with WHIR gives 373 KB and Flock 98 KB. 10 asks whether a narrow AIR closes the gap.

**Approaches.**
- a Plonky3 AIR (`keccak-air`, with `uni-stark` or `multi-stark`),
- a GKR circuit that commits only input and output states (Plonky3's `gkr` crate, reilabs/keccacheck),
- R1CS for Spartan, over a small field and over a large prime field (ProveKit's Noir Keccak, spartan-whir),
- Flock (Plonky3's `flock` crate) as a non-ZK reference.

**Measures.** Constraints or columns, committed field elements (this sets 03's witness size), prover time and memory (native and WASM), and proof size.

**Stop.** Any approach over 10 s in the browser for N = 20 ([charter decision 6](charter.md#decisions)).

### 05 · First end-to-end candidate (after the triage)

**Question.** Does Spartan + WHIR with Keccak commitments, full ZK and a Solidity verifier meet the targets on `qp-withdraw-v0` and `passport-enrol-v0`?

**Method.** Build one shared verifier. Compare per-app instances against a universal verifier, shapes A and B in the [charter](charter.md#open-question-what-general-means).

Do not write a Solidity verifier for classic Spartan with separate SPARK commitments: its full-ZK proof is ~1.84 MB. Aim for a single batched WHIR commitment, for example:
- a SuperSpartan-style or multivariate AIR with lookups,
- a stacked-commitment Spartan for Passport's R1CS.

**Depends on.** 03 and 04, and the triage's outcome (10, 11, 06 and 07), which may change the commitment scheme and field above.

### 06 · SmallWood+ paper audit (done: killed)

**Question.** Does SmallWood+ meet the bar on paper: proven 128-bit bounds with no conjectures, full zero-knowledge, and an EVM verifier under 6M gas?

**Result.** Killed, on gas. See [experiment 06](../experiments/06-smallwood-plus/). A SmallWood+ verifier for the withdrawal is estimated at 120M gas or more on Monad, 20 times the limit, because its Longfellow-style verifier evaluates the circuit's wiring in a 128-bit binary field. The estimate rests on the papers' abstracts, as their full text could not be read. The experiment lists what would reopen the line.

**Method.**
- Check every bound behind its parameter sets against [security](security.md#proven).
- Check how it achieves zero-knowledge.
- Count verifier operations from the paper and any published code, and price them with the kernels from 02.
- Build a prover only if it passes.

**Kill criteria.** The line stops if any of these holds:
- no 128-bit parameter set rests on proven bounds alone, with no conjecture,
- it is not fully zero-knowledge,
- its verifier would execute for 6M gas or more.

### 07 · Binary fields with lookup tables (triage, Track C)

**Question.** A follow-up to 02: can GF(2^192) arithmetic built on lookup tables in Monad's cheap memory make a binary-field verifier affordable without a carry-less multiply? And does a zero-knowledge binary-field PCS exist?

**Why.**
- 02 emulates GF(2^128) multiplication with integer multiplies, at 642 gas ([experiment 02](../experiments/02-field-kernels/)).
- Monad charges half a gas per word of memory, up to 8 MiB per transaction ([experiment 01](../experiments/01-monad-cost-model/)), so tables are cheap to hold.
- A Binius64 Solidity verifier was measured at 2.48 billion gas, and Flock has no zero-knowledge ([claims](claims.md#proof-systems-and-verifiers)). The [leanPCS draft](https://github.com/leanEthereum/leanPCS/blob/38432076ad4b8154f427f4e0eb851e8f799d8dc3/eip-draft_leanPCS.md) plans a zero-knowledge WHIR over GF(2^128), but its prototype is not zero-knowledge yet.

**Stop.** If a binary-field verifier still costs too much for the gas targets without a carry-less-multiply precompile, binary-field proving is dropped for v1. The precompile stays a candidate for 09.

### 08 · Passport through ProveKit (de-scoped)

**De-scoped** by [charter decision 14](charter.md#decisions). ProveKit proves over BN254's scalar field, which decision 11 drops, and reaches the chain only through a Groth16 wrapper. Passport's enrollment is measured in 05 instead.

The question was: does ProveKit (Noir → R1CS → Spartan–WHIR) prove `passport-enrol-v0` within 30 s and 4 GB, and can its proof be verified directly, without its Groth16 wrapper, inside Passport's 12M-gas budget?

### 09 · Precompile variants

**Question.** Which single precompile would help most, and how much?

**Candidates.** An extension-field multiply-accumulate, NTT, or carry-less multiply, prototyped in a local Monad fork. Results are reported as extra variants beside the today's-EVM numbers.

**When.** After 03–05 produce real gas profiles.

### 10 · Narrow Keccak AIR under hiding FRI (triage, Track A)

**Question.** Can a Keccak-f[1600] AIR of about 64–128 columns, under Plonky3's hiding FRI (`HidingFriPcs`) with Keccak commitments, give a fully zero-knowledge withdrawal proof of about 100–140 KB, within 8.85M gas for the whole transaction?

**Why.**
- A FRI proof opens every committed column at each query, so its size grows with the AIR's width, and only logarithmically with its height.
- Plonky3's stock `keccak-air` has 2,633 columns. Under hiding FRI at 128 proven bits, it gives 1.63–3.01 MB proofs for N = 20 ([experiment 04](../experiments/04-keccak-circuit/)).
- Quantum Pools already proves its Poseidon2 withdrawal with the same scheme in 110–114 KB ([charter](charter.md#first-applications)).

**Method.** Prove `qp-withdraw-v0` at both profiles. Measure the prover in the browser and the verifier on Monad over at least 20 proofs.

**Stop.** Full zero-knowledge at the `128` profile does not fit about 140 KB and 8.85M gas, or proving takes over 10 s in the browser.

### 11 · Hiding WHIR with tuned masks (triage, Track B)

**Question.** Run Plonky3's hiding WHIR (`HidingWhirPcs`) with:
- smaller masks: `ell_zk` of 3–4 and `mask_log_inv_rate` of 1–2,
- a larger field for the `128` profile: Goldilocks³, KoalaBear⁶ or P191.

Does the hiding analysis of [ePrint 2026/391](https://eprint.iacr.org/2026/391) then reach 100 and 128 proven bits, and at what proof size and gas?

**Why.**
- Plonky3's ZK benchmarks use `ell_zk` 16 and `mask_log_inv_rate` 5, after §2.7 of 2026/391 (`whir/benches/zk_overhead.rs`). This experiment asks whether much smaller masks keep the proven bits.
- This is the long-term track. The [leanPCS draft](https://github.com/leanEthereum/leanPCS/blob/38432076ad4b8154f427f4e0eb851e8f799d8dc3/eip-draft_leanPCS.md)'s first PCS version is a zero-knowledge WHIR, and the verifier's PCS interface follows leanPCS ([charter decision 12](charter.md#decisions)).

**Stop.** The hiding analysis reaches neither 100 nor 128 proven bits with these settings, in any of the three fields.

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
