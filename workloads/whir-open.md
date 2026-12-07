# `whir-open-2^k`: one WHIR opening, no circuit

**Statement.** The prover holds a multilinear polynomial f over the base field F with 2^k coefficients and has published a Merkle commitment to its Reed–Solomon encoding. It proves the claim f(z) = y. The opening point z ∈ EF^k is drawn by the verifier's Fiat–Shamir transcript after the commitment, and the prover supplies y.

The verifier's input is the proof. Its output is accept or reject. Nothing else is public.

**Why.** Any WHIR-based design pays for at least one opening of its witness commitment. This workload measures that floor alone. It also lines up with the upstream standalone figures (`ethereum/sol-whir-p3`, k = 22).

## Pinned choices

| Item | Choice |
|---|---|
| Witness | One column of 2^k base-field elements, uniform from independent OS randomness for each proof. Witness generation is not timed. |
| Field | KoalaBear (p = 2^31 − 2^24 + 1) with the quintic extension X^5 + X^2 − 1 (≈ 155 bits), unless a record says otherwise |
| Polynomial commitment | Plonky3 `p3-whir`, suffix variable order, one table, one column, one opening batch. Cap height is 0, so one Merkle root. |
| Hash | Keccak-256 for Merkle leaves and nodes. Plonky3's `SerializingChallenger32<KoalaBear, HashChallenger<u8, Keccak256, 32>>` for Fiat–Shamir. |
| Soundness regime | Proven Johnson-bound terms only (`SecurityAssumption::JohnsonBound`), with the profile reached by a union bound over every term |
| Sizes | k ∈ {16, 18, 20, 22} |
| Free parameters | Initial rate 1/4 … 1/32, folding factor, Merkle arity, digest length, grinding budget, profile (100 or 128). Each record states its own values. |

## Calldata

- The verifier is called with raw calldata: no selector and no ABI framing. The calldata is exactly the proof plus the commitment root, which is its first 32 bytes, and its length is fixed per configuration up to Merkle deduplication.
- Every field element travels as 4 big-endian bytes of its Montgomery form m = x·2^32 mod p. Plonky3 hashes and absorbs that form, so the verifier hashes the bytes it reads without converting them.
- The verifier rejects any m ≥ p (rule 7 of [security.md](../docs/security.md)). That includes proof-of-work witnesses.
- Rows are sent once per distinct query index, in ascending order. Merkle siblings are sent in Plonky3's pruned-path order.

**Proof bytes** are calldata bytes minus the 32-byte root. An application would bind the root to its own statement rather than receive it from the prover.

## Difference from the upstream figures

`sol-whir-p3` passes the 22-coordinate opening point (440 B) and the commitment as ABI arguments. Here, the point comes from the transcript and costs no calldata. In an application the point comes from the outer protocol's transcript, so it costs no calldata there either. Upstream's own reproduction is reported alongside, unchanged.
