# Security profiles and how to state them

## Profiles

A profile fixes two things: the IOP's proven soundness, round by round, and the Merkle digest length.

| Profile | Proven IOP soundness, round by round | Merkle digests | Who pins it |
|---|---|---|---|
| `100` | ≥100 bits | ≥200 bits | Community Passport. Enrollment is rate-limited and low value per proof. |
| `128` | ≥128 bits | 256-bit Keccak-256 | Quantum Pools. It is an immutable, high-value pool and already has 127 proven bits today. |

After Fiat–Shamir compilation the argument is a little weaker than its IOP. Every candidate shows that figure alongside its profile (see [the Fiat–Shamir figure](#the-fiatshamir-figure)), but the IOP and the digests set the profile ([charter decision 10](charter.md#decisions)).

There is no minimum for quantum soundness: every candidate states it (item 5 below), and the comparison table shows it, but it does not decide qualification.

A candidate **qualifies** at the `100` profile. Every candidate still reports both profiles, so the cost of moving from 100 to 128 bits is visible. If the 128-bit profile needs a larger field or extension (for example KoalaBear degree 5 to a higher degree), say so and measure that configuration. The cost can jump, not grow smoothly with query count. Benchmarking only at 100 bits would hide that jump.

The jump depends on the domain, not just the field. In the proven (Johnson) regime, the proximity-gap error is a count of exceptional values divided by |F|. That count grows with the evaluation domain L, times a factor that depends on the rate and the proximity parameter: in proportion to |L| under BCHKS25 and DKT26, and to |L|² under BCGM26 (see [Proven](#proven)). So the bits lost grow with log₂|L|, or twice that under BCGM26, and a field that reaches 128 bits for a small witness may not for a large one. State the domain size with every soundness figure.

## Proven

"Proven" means each error term has a complete published proof behind it, in a peer-reviewed paper or in a complete preprint ([charter decision 9](charter.md#decisions)). That includes these two preprints, which Plonky3's proven proximity-gap bounds use ([`security/src/proximity.rs`](https://github.com/Plonky3/Plonky3/blob/0d803737b681774186cd283b1fd2d8e493655c82/security/src/proximity.rs)):

- **BCHKS25.** Eli Ben-Sasson, Dan Carmon, Ulrich Haböck, Swastik Kopparty and Shubhangi Saraf. *On Proximity Gaps for Reed–Solomon Codes.* Cryptology ePrint Archive, Paper [2025/2055](https://eprint.iacr.org/2025/2055), 2025.
- **DKT26.** Quang Dao, Scott Duke Kominers and Justin Thaler. *Reed–Solomon Codes Beyond Johnson: Efficient Decoding and Smaller Cryptographic Proofs.* Cryptology ePrint Archive, Paper [2026/2056](https://eprint.iacr.org/2026/2056), 2026.

Both bound mutual correlated agreement up to the Johnson radius with an exceptional set that grows linearly with the evaluation domain. The peer-reviewed comparison is **BCGM26**: Sarah Bordage, Alessandro Chiesa, Ziyi Guan and Ignacio Manzur, *All Polynomial Generators Preserve Distance with Mutual Correlated Agreement*, CCC 2026 (ePrint [2025/2051](https://eprint.iacr.org/2025/2051)). Its set grows with the square of the domain, so it gives fewer bits at large domains. A candidate whose figure rests on BCHKS25 or DKT26 may show the BCGM26 figure alongside. [Experiment 02](https://github.com/bensprks/monad-pq-verifier/pull/6) computes both.

These do not count, whether or not they turn out to hold:

- the Reed–Solomon proximity-gap or list-decoding conjecture up to capacity,
- the ethSTARK conjecture,
- any "conjectured security" setting in an upstream library.

Use the Johnson-bound (or another proven) regime.

## The Fiat–Shamir figure

A profile counts the IOP's soundness. Once compiled with Fiat–Shamir, with Keccak-256 as the random oracle, the argument also loses to an attacker who tries many transcripts or finds a Merkle collision. Every candidate shows this compiled figure next to its profile.

The BCS transform ([Ben-Sasson, Chiesa and Spooner, 2016](https://eprint.iacr.org/2016/116)) bounds a classical attacker making t hash queries by the IOP's soundness against state-restoration attacks plus a collision term. For an IOP that is sound round by round, that is roughly t·ε + t²/2^d, where ε is the round-by-round soundness error and d the digest length:
- each query is one more try for a lucky challenge,
- any two of the t queries may collide.

This is the classical counterpart of the quantum bound in item 5 below, and it is read the same way: the argument has λ bits when an attacker needs about t = 2^λ queries for the bound to reach 1.

At the `128` profile's floor, ε = 2^−128 and d = 256. Put t = 2^λ and u = 2^(λ−128). Then u + u² = 1, so u = (√5 − 1)/2 ≈ 0.618 and λ = 128 + log₂ 0.618 ≈ **127.3 bits**.

The assumptions:
- Keccak-256 is modelled as a random oracle with a 256-bit output.
- t counts every hash the attacker computes.
- The constants that "roughly" hides are taken as 1. Larger constants lower the figure, and [claims.md](claims.md#security) tracks the bound's exact statement.

The same arithmetic gives 99.3 bits at the `100` floor with 200-bit digests. With 256-bit digests the collision term is negligible there, and the figure is 100.0 bits.

Other conventions give slightly different figures for the same bound. For example, using the exact birthday term t²/2^(d+1) and asking when the attacker's success probability reaches 1/2 gives u + u²/2 = 1/2, so u = √2 − 1 and λ ≈ 126.7 bits. This repository reads every bound at success probability 1, as above, so that classical and quantum figures compare like for like.

## What every candidate must state

1. **Field.** The base field and extension used for each profile, with the extension's size in bits.
2. **Error terms.** For the full non-interactive argument:
   - every soundness error term, with its value (for a WHIR-style system: sumcheck, out-of-domain samples, proximity gaps, queries, grinding),
   - the Fiat–Shamir convention: round-by-round soundness and the attacker's hash-query budget, and the resulting [Fiat–Shamir figure](#the-fiatshamir-figure).
3. **Digests.** The Merkle digest length. Binding rests on collision resistance, so a d-bit digest gives at most d/2 classical bits.
   - A 160-bit (20-byte) digest gives 80 bits and fails both profiles.
   - The `100` profile needs at least 200-bit digests.
   - The `128` profile needs 256-bit Keccak-256 digests.
4. **Grinding.** The number of proof-of-work bits and their cost on the client (see [metrics.md](metrics.md)). k bits of grinding buy about k/2 bits against a quantum attacker, because Grover search finds the work quadratically faster.
5. **Quantum soundness.** Name the model: the quantum random oracle model (QROM), with the bound used. The widely used analysis of the BCS transform (Chiesa, Manohar and Spooner, 2019) bounds an attacker making t quantum queries by roughly t²·ε + t³/2^d. Read that way:
   - quantum bits come out near half the classical bits,
   - they are capped near d/3 by the digest, about 85 bits for Keccak-256.

   At the `128` profile's floor (ε = 2^−128, d = 256), the bound reaches 1 at t ≈ 2^64: about 64 quantum bits.

   Show the arithmetic. A rule of thumb that is not backed by a cited bound must be labelled as one. (The exact form of the bound is tracked in [claims.md](claims.md).)
6. **Zero-knowledge.** Name the mechanism: for example, an honest-verifier ZK IOP compiled with Fiat–Shamir, with hiding (salted) Merkle leaves and masking polynomials. Say whether the ZK is statistical or perfect, and how much salt each leaf carries. Blinding randomness must come from a CSPRNG and never be reused across retries.
7. **Canonical encodings.** The verifier must reject every field element (and every extension coefficient) that is not reduced: x ≥ p. It must also reject any other non-unique encoding of proof data. `MULMOD` and `ADDMOD` accept unreduced inputs, so a verifier without the range check lets a prover alter the transcript without altering the field values. Experiments test this with the harness's `--field-layout` check, which re-encodes each listed element as x + p.
8. **Assumptions.** Everything else, for example "Keccak-256 modelled as a random oracle".

## Application data

What the proof protects differs from what the application stores long-term. Quantum Pools keeps notes, nullifiers and Merkle trees for years, so its hashes must stay sound against a future quantum attacker.

| Use | Hash | Classical | Quantum |
|---|---|---|---|
| Note commitments (hiding, preimage) | Keccak-256 | 256-bit preimage | ~128 bits (Grover) |
| Nullifiers, Merkle trees (collision) | Keccak-256 | 128-bit collision | ~85 bits (generic quantum collision search) |

Algebraic hashes such as Poseidon2 add assumptions beyond the generic ones above, which is why Quantum Pools wants Keccak for long-lived state.
