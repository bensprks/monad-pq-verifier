# Security profiles and how to state them

## Profiles

| Profile | Classical soundness, proven | Who pins it |
|---|---|---|
| `100` | ≥100 bits | Community Passport. Enrollment is rate-limited and low value per proof. |
| `128` | ≥128 bits | Quantum Pools. It is an immutable, high-value pool and already has 127 proven bits today. |

There is no minimum for quantum soundness: every candidate states it (item 5 below), and the comparison table shows it, but it does not decide qualification.

A candidate **qualifies** at the `100` profile. Every candidate still reports both profiles, so the cost of moving from 100 to 128 bits is visible. If the 128-bit profile needs a larger field or extension (for example KoalaBear degree 5 to a higher degree), say so and measure that configuration. The cost can jump, not grow smoothly with query count. Benchmarking only at 100 bits would hide that jump.

The jump depends on the domain, not just the field. In the proven (Johnson) regime, the proximity-gap error grows roughly with |L|² times a polynomial factor, divided by |F|. So the bits lost grow with about twice log₂ of the evaluation domain, and a field that reaches 128 bits for a small witness may not for a large one. State the domain size with every soundness figure.

"Proven" means each error term has a published proof behind it. These do not count, whether or not they turn out to hold:

- the Reed–Solomon proximity-gap or list-decoding conjecture up to capacity,
- the ethSTARK conjecture,
- any "conjectured security" setting in an upstream library.

Use the Johnson-bound (or another proven) regime.

## What every candidate must state

1. **Field.** The base field and extension used for each profile, with the extension's size in bits.
2. **Error terms.** For the full non-interactive argument:
   - every soundness error term, with its value (for a WHIR-style system: sumcheck, out-of-domain samples, proximity gaps, queries, grinding),
   - the Fiat–Shamir convention: round-by-round soundness and the attacker's hash-query budget.
3. **Digests.** The Merkle digest length. Binding rests on collision resistance, so a d-bit digest gives at most d/2 classical bits.
   - A 160-bit (20-byte) digest gives 80 bits and fails both profiles.
   - The `100` profile needs at least 200-bit digests.
   - The `128` profile needs the full 256 bits.
4. **Grinding.** The number of proof-of-work bits and their cost on the client (see [metrics.md](metrics.md)). k bits of grinding buy about k/2 bits against a quantum attacker, because Grover search finds the work quadratically faster.
5. **Quantum soundness.** Name the model: the quantum random oracle model (QROM), with the bound used. The widely used analysis of the BCS transform (Chiesa, Manohar and Spooner, 2019) bounds an attacker making t quantum queries by roughly t²·ε + t³/2^d. Read that way:
   - quantum bits come out near half the classical bits,
   - they are capped near d/3 by the digest, about 85 bits for Keccak-256.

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
