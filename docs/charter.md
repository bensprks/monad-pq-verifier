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
| Proof and gas target | ≤100 KB and ≤8.85M gas for the whole withdrawal transaction | ≤12M gas for the whole enrollment transaction, for now (decision 8) |
| Client target | ≤10 s in the browser on an M3-class laptop, 5 s stretch (decision 6); today 0.37 s | ≤30 s and ≤4 GB on a laptop |
| Security profile | 128 bits proven | 100 bits proven |
| Hashes in the statement | Keccak-256 for long-lived notes, nullifiers and Merkle trees | SHA-256 (DKIM), RSA-2048 |
| Repository | `bensprks/quantum-pools` (private), PR #1 | `bensprks/community-passport`, PR #4 |

RSA DKIM and P-256 passkeys stay quantum-vulnerable on their own migration timelines. This repository removes the quantum and BN254 risk from proof verification only.

Other Monad applications are expected to reuse whatever wins, so a candidate is judged on how well it generalises, not only on these two statements.

## Decisions

Agreed on 2026-12-07.

1. **How work lands.** The shared harness lives on `main`. Each experiment lives in `experiments/<id>-<name>/` and arrives as its own pull request. Merging an experiment means its results were reviewed and recorded, not that it was chosen. `main` keeps a running comparison table of every measured option.
2. **Security bar.** See [security.md](security.md).
   - A candidate qualifies at 100 bits of proven soundness. Conjectured bounds never count, including the Reed–Solomon proximity-gap conjecture up to capacity. Decision 9 says what counts as proven.
   - Every candidate reports both a 100-bit and a 128-bit proven profile, and states any field-extension jump the 128-bit profile needs. Decision 10 defines the 128-bit profile.
   - Every candidate states its soundness against a quantum adversary, with the model used. There is no minimum.
   - Every verifier rejects non-canonical encodings.
   - Each application pins its profile: Quantum Pools 128 bits, Passport 100 bits.
3. **Precompiles.** Every option must work on Monad as it is today. Where a new precompile would help, it is prototyped in a local Monad fork and reported as an extra variant, which builds the evidence a MIP would need.
4. **External claims.** No external figure is relied on until it has been checked. Every figure an experiment relies on goes through [claims.md](claims.md), with its primary source and status.
5. **At least 20 proofs per candidate.** Monad charges the gas limit, so a verifier whose cost varies between proofs makes every user overpay. Measuring many proofs shows the spread.
6. **Quantum Pools proving time.** A withdrawal must prove in at most 10 s in the browser on an M3-class laptop, with 5 s as a stretch goal. This sets the stop criteria for grinding, rate and witness size.
   - WASM SIMD and Web Workers are allowed, so multi-threaded Chromium is the primary environment.
   - The single-threaded time is still logged, as the fallback ([metrics](metrics.md#on-the-client)).
7. **Quantum Pools workload.** The benchmark withdrawal assumes a 4-ary Keccak-256 tree of depth 16 (4.29 billion notes, one permutation per node) with a single membership path, about 20 permutations in all. A second, curated-set path is measured as a variant. Adopting that tree is a change for the Quantum Pools repository; here it only fixes what candidates prove.
8. **Passport gas budget.** At most 12M gas for the whole enrollment transaction, for now. Passport's current prototype (community-passport PR #4) uses 9.87M gas, charged at a 10.36M limit, for a transaction that only verifies a recursive proof of two synthetic RSA statements. 12M leaves about 1.6M for enrollment itself.
9. **What counts as proven.** A bound counts as proven when a complete proof of it is published, in a peer-reviewed paper or in a complete preprint. This includes BCHKS25 and DKT26, the preprints behind Plonky3's proven proximity-gap bounds. Conjectures never count. See [security](security.md#proven).
10. **The 128-bit profile.** At least 128 bits of proven IOP soundness, round by round, with 256-bit Keccak digests. The argument's soundness after Fiat–Shamir compilation is a little lower. It is shown alongside, but does not decide the profile. See [security](security.md#the-fiatshamir-figure).
11. **BN254's scalar field is dropped.** It is no longer a candidate field, even as a plain prime field with no curve operations.
    - [Experiment 02](https://github.com/bensprks/monad-pq-verifier/pull/6) measured it next to P191, a 191-bit prime. P191 multiplies on chain for the same cost (one `MULMOD`), inverts for less, takes 25% less calldata per element and multiplies faster on the client.
    - BN254's scalar field kept one advantage there: existing tooling, such as ProveKit (see decision 14).
12. **A PCS-modular verifier.** The verifier is split in two.
    - The PIOP, the statement-specific part with its sumchecks and Fiat–Shamir transcript, reduces the statement to evaluation claims on committed polynomials: a commitment, a point and a value.
    - A separate polynomial-commitment-scheme (PCS) verifier checks those claims.

    Replacing the PCS with another that proves the same kind of claim then leaves the PIOP unchanged. In a deployed verifier this is still a new, opt-in deployment (see [Goal](#goal)). The split follows [leanPCS](https://github.com/leanEthereum/leanPCS/blob/38432076ad4b8154f427f4e0eb851e8f799d8dc3/eip-draft_leanPCS.md), an unfinished draft EIP from the Lean Ethereum project. In leanPCS, contracts run the PIOP themselves and declare claims of this form, which a versioned PCS proves.
13. **An optional launch guard in v1.** An application may launch its first verifier with a guard around it while it is new. Its form is not decided. A guard may only add restrictions. It can never make the application accept a proof that the verifier rejects, nor replace the verifier, so deployed verifiers stay immutable (see [Goal](#goal)).
14. **Experiment 08 is de-scoped.** Verifying ProveKit's proofs directly on chain is no longer planned, for two reasons:
    - ProveKit proves over BN254's scalar field, which decision 11 drops.
    - Its only on-chain path today is a Groth16 wrapper, which is out of scope ([claims](claims.md#proof-systems-and-verifiers)).

    Passport's enrollment stays a workload for experiment 05.

## Out of scope for now

- Client-side recursion. LeanVM recursion was measured at 72 s and 15 GB. Off-device aggregation may be compared later.
- Any wrapper or verifier that uses pairings or elliptic curves, including a Groth16 wrapper.
- Audits and production hardening.

## Open question: what "general" means

An experiment may answer this; none is assumed.

- **A. Shared library, per-app instances.** One verifier codebase, from which each application gets an immutable instance with its circuit's constants built in.
- **B. One universal verifier.** A single deployed contract; the application passes a commitment to its circuit, for example a holographic Spartan with SPARK.
- **C. A zkVM.** One verifier for one virtual machine, LeanVM-style. Today this needs recursion that is too heavy for the client.
