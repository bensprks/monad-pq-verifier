# Charter

## Goal

A reusable proving stack for Monad that any application can adopt:

- **Transparent and post-quantum.** Hash-based commitments, no trusted setup, no pairings and no elliptic-curve operations anywhere in the proof path.
- **Fully zero-knowledge.** The proof reveals nothing beyond the public inputs.
- **Proved on the client.** In a browser or on a laptop, without sending the witness anywhere.
- **Verified on chain.** By a Solidity/Yul contract on Monad as it is today.
- **Keccak-256** for the Fiat–Shamir transcript and the proof's commitments, unless an experiment shows a reason to change.
- **Pinned per application.** Each application fixes its circuit, public-input schema, security profile and verifier configuration. Deployed verifiers are immutable; a new version is a new, opt-in deployment, never an admin swap.

The repository's job is to produce a small set of measured, reviewed options and the evidence to choose between them. It is not a production library yet.

## First applications

| | Quantum Pools | Community Passport |
|---|---|---|
| Statement | Private withdrawal: note in the pool tree, label in the matured set and optional curated set, unspent nullifier, 112-bit value conservation into a change note, binding payout, relayer and fee | A DKIM-signed email from an approved provider authorises enrolling one specific passkey; checks signer key policy, challenge, expiry and replay; the email stays private |
| Today | Poseidon2 over KoalaBear, Plonky3 hiding FRI with Keccak commitments: 110–114 KB proof, 5.59M verifier gas, 8.85M gas per withdrawal, 0.37 s browser proving (M3 Max) | Spartan–WHIR + LeanVM recursion: 98 KB, 9.87M gas, but 72 s and 15 GB to recurse |
| Proof and gas target | ≤100 KB and ≤8.85M gas for the whole withdrawal transaction | ≤12M gas for the whole enrollment transaction, for now (decision 10) |
| Client target | ≤5 s in the browser on an M3-class laptop (today 0.37 s) | ≤30 s and ≤4 GB on a laptop |
| Security profile | 128 bits proven | 100 bits proven |
| Hashes in the statement | Keccak-256 for long-lived notes, nullifiers and Merkle trees | SHA-256 (DKIM), RSA-2048 |
| Repository | `bensprks/quantum-pools` (private), PR #1 | `bensprks/community-passport`, PR #4 |

RSA DKIM and P-256 passkeys stay quantum-vulnerable on their own migration timelines. This repository removes the quantum and BN254 risk from proof verification only.

Other Monad applications are expected to reuse whatever wins, so a candidate is judged on how well it generalises, not only on these two statements.

## Decisions

Agreed on 2026-12-07.

1. **Repository.** Private, `bensprks/monad-pq-verifier`.
2. **How work lands.** The shared harness lives on `main`. Each experiment lives in `experiments/<id>-<name>/` and arrives as its own pull request. Merging an experiment means its results were reviewed and recorded, not that it was chosen. `main` keeps a running comparison table of every measured option.
3. **Security bar.** See [security.md](security.md).
   - A candidate qualifies at 100 bits of proven soundness. Conjectured bounds never count, including the Reed–Solomon proximity-gap conjecture up to capacity.
   - Every candidate reports both a 100-bit and a 128-bit proven profile, and states any field-extension jump the 128-bit profile needs.
   - Every candidate states its soundness against a quantum adversary explicitly, with the model used.
   - Each application pins its profile: Quantum Pools 128 bits, Passport 100 bits.
4. **Precompiles.** Every option must work on Monad as it is today. Where a new precompile would help, it is prototyped in a local Monad fork and reported as an extra variant, which builds the evidence a MIP would need.
5. **External claims.** The research memo that started this work was written by a model that ran nothing. Every figure an experiment relies on goes through [claims.md](claims.md) with its source and status.

Added on 2026-12-07, after review of #1 and #2:

6. **Quantum soundness.** No minimum. Every candidate still states it, with its model.
7. **Quantum Pools proving time.** A withdrawal must prove in under 5 s in the browser on an M3-class laptop. This sets the stop criteria for grinding, rate and witness size.
8. **Quantum Pools workload.** The benchmark withdrawal assumes a 4-ary Keccak-256 tree of depth 16 (4.29 billion notes, one permutation per node) with a single membership path, about 20 permutations in all. A second, curated-set path is measured as a variant. Adopting that tree is a change for the Quantum Pools repository; here it only fixes what candidates prove.
9. **Verifiers reject non-canonical encodings,** and every candidate is measured over at least 20 proofs.
10. **Passport gas budget.** At most 12M gas for the whole enrollment transaction, for now. Today's 9.87M (Passport PR #4) is the receipt gas of a transaction that only verifies a recursive root for two synthetic RSA statements, with enrollment logic outside it; its submitted limit was 10.36M, and Monad charges the limit. So 12M leaves about 1.6M for enrollment above what verification alone is charged today.

## Out of scope for now

- Client-side recursion. LeanVM recursion was measured at 72 s and 15 GB. Off-device aggregation may be compared later.
- Any wrapper or verifier that uses pairings or elliptic curves, including a Groth16 wrapper.
- Audits and production hardening.

## Open question: what "general" means

An experiment may answer this; none is assumed.

- **A. Shared library, per-app instances.** One verifier codebase, from which each application gets an immutable instance with its circuit's constants built in.
- **B. One universal verifier.** A single deployed contract; the application passes a commitment to its circuit, for example a holographic Spartan with SPARK.
- **C. A zkVM.** One verifier for one virtual machine, LeanVM-style. Today this needs recursion that is too heavy for the client.
