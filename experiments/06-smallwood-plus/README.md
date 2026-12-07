# 06 · SmallWood+ paper audit

**Verdict: Kill.** The gas criterion decides it. We estimate that a SmallWood+ verifier for the Quantum Pools withdrawal costs at least about 120M gas on Monad, 20 times the 6M limit. The cause is how SmallWood+ verifies. It follows Longfellow ZK, whose verifier evaluates the circuit's wiring itself, at random points. As far as the abstracts show, SmallWood+ does that work for Keccak in a 128-bit binary field. One multiplication there costs about 642 gas on Monad.

The proof itself would be small: an estimated 27–41 KB, whose calldata floor is 1.1–1.6M gas. The other two criteria could not be settled for SmallWood+, because its full text could not be read. The original SmallWood, on which SmallWood+ builds, meets both: it has a proven bound in the random-oracle model with no conjecture, and it is zero-knowledge after Fiat–Shamir.

The verdict rests on two inferences from the abstracts, [A1 and A2](#assumptions). Reading the full text would confirm or overturn them. [What would reopen this line](#what-would-reopen-this-line) lists what would change the answer.

## Question

Is SmallWood+ worth an implementation for the verifier this repository is choosing? The [roadmap](../../docs/roadmap.md) asks for a paper audit before any prover is built. It answers three questions:

1. Does SmallWood+ have proven soundness bounds at 128 and 100 bits, with no conjecture?
2. Is it zero-knowledge, and does that hold after Fiat–Shamir?
3. Would its verifier cost less than 6M gas on Monad?

## Kill criteria

SmallWood+ is killed if any of these fails:

| Criterion | Bar | Result |
|---|---|---|
| Soundness | A published proof of at least 128 bits, with no proximity-gap, list-decoding or other conjecture ([security.md](../../docs/security.md)) | **Not determined** for SmallWood+: its full text could not be read. The original SmallWood passes. |
| Zero knowledge | Zero-knowledge for the non-interactive proof, not only honest-verifier ZK of the interactive protocol | **Not determined** for SmallWood+. The original SmallWood passes, with statistical ZK in the random-oracle model. |
| Gas | The whole verification transaction on Monad, calldata floor included, at most 6M gas | **Fails, by estimate**: at least 119.8M gas, 20× the limit. |

Client proving time against the browser target (at most 10 s, [charter decision 6](../../docs/charter.md#decisions)) was not assessed: no code for SmallWood+ is public.

## Sources read

All sources were accessed on 2026-12-07.

| Source | Version and date | What was read | Used for |
|---|---|---|---|
| Feneuil, Provin, Rivain, *Sum-Checking SmallWood: Smaller Hash-Based Zero-Knowledge Arguments*, [ePrint 2026/2880](https://eprint.iacr.org/2026/2880) | Preprint; received 2026-11-12, approved 2026-11-16 | **Abstract only**, from the ePrint page and the [IACR News item](https://iacr.org/news/item/30548) of 2026-11-16. The PDF returned HTTP 403 with a Cloudflare challenge (`cf-mitigated: challenge`), which was not bypassed. No other copy was found on HAL, arXiv or CryptoExperts' GitHub, and no author page hosting one was found. | Proof sizes; the construction's outline |
| Feneuil, Provin, Rivain, *Post-Quantum Anonymous Credentials and Blind Signatures from ML-DSA*, [ePrint 2026/2961](https://eprint.iacr.org/2026/2961) | Preprint; received 2026-11-20, approved 2026-11-23 | **Abstract only**: its PDF is behind the same challenge | Whether SmallWood+ proves its Keccak work over a binary field; figures for a mixed binary and prime-field statement |
| Feneuil, Rivain, *SmallWood: Hash-Based Polynomial Commitments and Zero-Knowledge Arguments for Relatively Small Instances*, IACR Communications in Cryptology 3(2), [doi:10.62056/avzojbhdj](https://doi.org/10.62056/avzojbhdj); also [ePrint 2025/1085](https://eprint.iacr.org/2025/1085), whose PDF is behind the same challenge | Submitted 2026-02-02, accepted 2026-07-22, published 2026-08-03 | Full text, from the journal's PDF at cic.iacr.org (52 pages, SHA-256 `1e7b57e8…`) | Soundness, zero knowledge, parameters and verifier of the scheme SmallWood+ builds on |
| SmallWood "Preview Writeup" for the NIST threshold call, [csrc.nist.gov](https://csrc.nist.gov/csrc/media/Projects/threshold-cryptography/documents/TCall-1/SmallWood-PW01.pdf) | Version 1.0, 2026-01-20 | Full text (8 pages) | Code links and status |
| Frigo, shelat, *Longfellow ZK*, [draft-irtf-cfrg-longfellow-00](https://www.ietf.org/archive/id/draft-irtf-cfrg-longfellow-00.txt) | 2026-10-19 | §2.2.2 (GF(2^128)), §4.4 (Ligero constraints), §§6.2–6.7 (EQ tables, quads, deferred verification) | How a Longfellow-style verifier works |
| [CryptoExperts/smallwood](https://github.com/CryptoExperts/smallwood) and [CryptoExperts/smallwood-python](https://github.com/CryptoExperts/smallwood-python) | `6d0a801` (2025-05-09) and `28c269c` (2025-08-29) | README, license and file layout, through the GitHub API; not built | Code |
| [Experiment 01](../01-monad-cost-model/) and [experiment 02](https://github.com/bensprks/monad-pq-verifier/pull/6) | 01 on `main`; 02 at `86ccde8`, still under review | Cost model; per-operation gas | Gas prices |

Third-party notes on GitHub quote the SmallWood+ paper. They are not primary sources and nothing here relies on them.

## Findings

### 1. Soundness

**SmallWood+: not determined.** Its abstract states no security level, field or hash function. Its theorems could not be read.

**SmallWood: proven, with no conjecture, in the random-oracle model.**

- **The bound.** Theorem 9 gives straight-line-extractable knowledge soundness of the non-interactive argument (SmallWood-ARK). It treats the hash and the four Fiat–Shamir functions as random oracles:

  ε ≤ (Q₀² + … + Q₄²)/2^(2λ) + Σᵢ Qᵢ·εᵢ/2^(κᵢ)

  Here Qᵢ counts the adversary's queries to each oracle and κᵢ is the grinding at round i.
- **The error terms** (equation 14):
  - degree enforcement: ε₁ = C(N, d_decs + 2)/|F|^η;
  - constraint batching: ε₂ = |F|^(−ρ);
  - evaluation queries: ε₃ = C(d_Q, ℓ′)/C(|F|, ℓ′);
  - opening: ε₄ = C(n_cols + ℓ − 1, ℓ)/C(N, ℓ).
- **Why none is a conjecture.** Each term rests on a counting or Schwartz–Zippel argument:
  - The degree-enforcing commitment (Theorem 1) uses a union bound over all (d + 2)-subsets of the N Merkle leaves.
  - There is no Reed–Solomon proximity test, so no proximity-gap or list-decoding bound is involved.
- **The convention.** Each εᵢ is set at or below 2^(−λ+κᵢ), so the bound grows linearly in the hash queries. It is stated per round and against an explicit query budget, the form [security.md](../../docs/security.md) asks for. Digests are 2λ bits, so 256 bits at λ = 128.
- **Published parameters.** For a 2^12-gate arithmetic circuit, Table 2 gives:
  - 40.8 KB over a 64-bit field (N = 8192, ℓ = 19, s = 41, η = 13, ℓ′ = 2, ρ = 1);
  - 86.6 KB over a 256-bit field (N = 8192, ℓ = 22, s = 64, η = 5, ℓ′ = ρ = 1).
  The comparison of commitment schemes (Figure 4) is stated at 128 bits. Table 2 does not restate λ.
- **The `100` profile.** No parameter set is published at 100 bits. Theorem 9 applies at λ = 100 with re-chosen parameters and 200-bit digests.
- **Quantum soundness.** None is stated. The analysis is in the classical random-oracle model only, and the abstract calls the quantum resistance of hash-based arguments conjectured.

### 2. Zero knowledge

**SmallWood+: not determined.**
- Its abstract claims zero-knowledge arguments.
- It describes hiding multilinear extensions, which keep a revealed multilinear evaluation of the witness safe in the small-field regime.
- It describes a zero-knowledge version of ring-switching.
- No theorem could be read.

**SmallWood: zero-knowledge after Fiat–Shamir, statistically, in the random-oracle model.**

- **The NIZK.** Theorem 10 states that the non-interactive argument is zero-knowledge, with distinguishing advantage ξ ≤ Q·(2^(−λ) + 2^(−2λ)) after Q oracle queries. Its simulator programs the random oracles.
- **The underlying proofs.**
  - The constraint protocol is perfectly honest-verifier ZK (Theorem 8).
  - The commitments are honest-verifier ZK with ξ ≤ Q/2^λ (Theorems 2, 4 and 6).
  - That 2^(−λ) term is the chance of guessing a leaf's λ-bit random tape, so each Merkle leaf carries λ bits of salt.
  - The proof also carries a global 2λ-bit salt.
- **The mechanism.** Masking polynomials, with salted Merkle leaves.
- **A gap in the write-up.** The simulator's description leaves grinding out and calls handling it straightforward.

### 3. Proof size (estimate)

The only SmallWood+ figures available are the abstract's:
- 18 KB for one Keccak-f[1600] permutation;
- 63 KB for 100 permutations;
- against 29 KB and 127 KB for the best previous schemes.

Their security level is not stated. The workloads here fall between those two points, so the table extrapolates them along three curves, since the true one is unknown.

**Estimate.**

| Workload | Linear | a + b·√n | Power law |
|---|---:|---:|---:|
| `qp-withdraw-v0` (20 permutations) | 26.6 KB | 35.4 KB | 40.7 KB |
| `qp-withdraw-v0`, curated-set variant (36 permutations) | 33.9 KB | 43.0 KB | 47.7 KB |

- **Against the targets.** All of these are well under the 100 KB proof target, and the calldata is cheap. At 35.4 KB the floor is 1,431,283 gas and standard calldata 564,113 gas.
- **`passport-enrol-v0`.** No figure, and none is extrapolated: SHA-256 and RSA-2048 are not what the abstract measured.
  - The nearest mixed binary and prime-field statement is the ML-DSA-44 signature proof in 2026/2961, at about 87 KB.
  - The same paper reports about 200 KB for an mdoc credential presentation.
- **Why SmallWood+ and not SmallWood.** SmallWood itself targets witnesses of 2^6–2^16 elements. Twenty Keccak-f permutations have 768,000 AND gates (20 × 24 rounds × 1,600), an order of magnitude past that range. Closing that gap is what SmallWood+ is for.

### 4. Verifier gas on Monad (estimate)

**How a Longfellow-style verifier works.** The SmallWood+ abstract places it in the Longfellow ZK paradigm: a hash-based ZK argument wraps the verification of a sum-check protocol, GKR for layered circuits or sum-check for R1CS. The [Longfellow draft](https://www.ietf.org/archive/id/draft-irtf-cfrg-longfellow-00.txt) shows what the verifier then does (§§6.5–6.7):

1. **It never sees the sum-check messages.** The prover sends them under a one-time pad.
2. **It replays sum-check symbolically.** It turns each layer's checks into a linear and a quadratic constraint on the padded values, for the commitment to prove.
3. **It evaluates each layer's wiring.** Closing a layer's constraint needs that layer's wiring polynomial at the round's random challenges: `eval_bound_quad` over the layer's sparse "quad".
   - That means binding EQ tables, in linear time (§6.2).
   - It also means summing over the quad's terms.

Step 3 costs time linear in the circuit, in the challenge field. The estimate counts only step 3.

#### Assumptions

- **A1. The SmallWood+ verifier evaluates the wiring as Longfellow's does.**
  - *Basis:* the abstract's own description, Longfellow's paradigm with GKR or sum-check for R1CS.
  - *Not confirmed:* the full text would show it.
- **A2. Keccak is proved over a binary field, with challenges from a field of about 2^128.**
  - *Basis:* the SmallWood+ abstract has a zero-knowledge ring-switching protocol and hiding for the small-field regime. The 2026/2961 abstract proves SHAKE/Keccak separately from its prime-field arithmetic. Longfellow fixes GF(2^128) (§2.2.2).
  - *Why the challenge field must be that large:* a sum-check round's error is about degree/|F|, so a much smaller challenge field cannot reach 100 or 128 bits.
  - *Not confirmed.*
- **A3. The 20 permutations form a data-parallel circuit, so the verifier evaluates one permutation's wiring for all of them.** This favours SmallWood+. Longfellow's own circuits list every gate, which would multiply the count by 20.
- **A4. Only the wiring is counted.** This favours SmallWood+. Left out:
  - the sum-check rounds;
  - Fiat–Shamir hashing;
  - SmallWood's Merkle, degree-enforcing, linear-map and constraint checks;
  - range checks;
  - the rest of the withdrawal statement.
- **A5. A GF(2^128) multiplication costs 641.75 gas.** Experiment 02 measured this with its Kronecker-trick kernel, the polynomial being GHASH's, the same as Longfellow's. A prime-field `MULMOD` costs 20.75 gas.
- **A6. Bytes are uniformly random:** 255 in 256 are nonzero. The proof is 35.4 KB, the middle curve above.

#### Arithmetic

Keccak-f[1600] runs 24 rounds on a 1,600-bit state, so each layer has 1,600 wires, padded to 2^11 = 2,048. An EQ table over 2,048 entries costs 2,047 multiplications when each pair is finished with a subtraction, and twice that as the draft's `bindeq` is written.

**GKR floor, binary field.**
- *Layout:* one layer per round. That is the fewest possible, since every round's χ is nonlinear.
- *Per layer:* three EQ tables (output, left, right), plus one multiplication for each of χ's 1,600 products. XOR terms are not counted.
- *Count:* 24 × (3 × 2,047 + 1,600) = 185,784 multiplications.
- *Gas:* 185,784 × 641.75 = 119.2M of execution. With 21,000 + 564,113 for the transaction and its calldata, Monad charges **119.8M gas**.

**GKR, Longfellow-style layout, binary field.**
- *Layout:* three layers per round:
  1. θ's column parities, plus a copy of the state: 320 × 5 + 1,600 terms;
  2. θ's update: 1,600 × 3 terms;
  3. ρ, π, χ and ι: 1,600 × 3 terms.
- *Per layer:* four EQ tables (two output claims, left, right) at 2 × 2,047.
- *Count:* 24 × (3 × 4 × 4,094 + 12,800) = 1,486,272 multiplications.
- *Gas:* **954M gas**.

**R1CS floor, binary field.**
- *Count:* one constraint per χ AND (38,400), an EQ table over 2^16 constraints, and one multiplication per nonzero, at one per matrix. That is 65,535 + 3 × 38,400 = 180,735 multiplications.
- *Gas:* **116.6M gas**.

**GKR floor, hypothetical prime field.** This is not what the abstract describes, but it tests A2.
- *Why the circuit is larger:* over a prime field every XOR is a product (a + b − 2ab). θ's outputs, each the XOR of 11 bits, have degree 11 in the round's input state, and a quadratic layer at most doubles the degree, so θ alone takes four layers.
- *Count:* 24 × (4 × 3 × 2,047 + 6,400) = 743,136 multiplications.
- *Gas:* at 20.75 gas, **16.0M gas**.

**Verifier gas for `qp-withdraw-v0` (estimate).**

| Scenario | Field | Multiplications | Execution gas | Charged gas | × 6M |
|---|---|---:|---:|---:|---:|
| GKR wiring, floor | GF(2^128) | 185,784 | 119,226,882 | 119,811,995 | 20.0 |
| GKR wiring, Longfellow-style layout | GF(2^128) | 1,486,272 | 953,815,056 | 954,400,169 | 159.1 |
| R1CS matrices, floor | GF(2^128) | 180,735 | 115,986,686 | 116,571,800 | 19.4 |
| GKR wiring, floor, prime-field circuit | 254- or 191-bit prime | 743,136 | 15,420,072 | 16,005,185 | 2.7 |

- **What it would take.** For the binary floor to fit in 6M gas, a GF(2^128) multiplication would have to cost at most 29.1 gas, 22 times less than experiment 02 measured.
- **Passport.** One SHA-256 compression already exceeds Passport's 12M budget for the whole enrollment, before RSA-2048:
  - *Count:* 64 rounds × (3 × 255 + 281) = 66,944 GF(2^128) multiplications.
  - *Gas:* 43.0M.
  - *Layout:* each round takes one layer over the 256-bit state. Its 281 products are Ch and Maj at 32 each, plus 31 carries in each of seven 32-bit additions.

These numbers come from [`estimate.py`](estimate.py), which writes [`results/estimate.json`](results/estimate.json).

### 5. Code

- **SmallWood+:** no public code was found. The 2026/2961 abstract mentions a proof of concept partly in Python, but no published copy was found.
- **SmallWood:**
  - two prototypes, both Apache-2.0, both marked as unaudited and not for production;
  - in C, [CryptoExperts/smallwood](https://github.com/CryptoExperts/smallwood), with the CAPSS signature framework;
  - in Python with SageMath, [CryptoExperts/smallwood-python](https://github.com/CryptoExperts/smallwood-python).
  - Judging by their READMEs and file layout, neither has sum-check or GKR code. Both implement SmallWood's commitments and constraint protocol; the Python one instantiates them with SHAKE or with algebraic hashes.
- **No Solidity or other EVM verifier** was found for either scheme, on GitHub or in the papers.

## Security

As far as the readable sources go, in the form [security.md](../../docs/security.md) asks for. These rows describe SmallWood; SmallWood+'s could not be read.

| Item | SmallWood (CIC 2026) | SmallWood+ |
|---|---|---|
| Field | Any finite field; parameters are published for 64-bit and 256-bit fields, and a small-field variant works over an extension | Not stated in the abstract. A binary field for Keccak is inferred (A2). |
| Error terms | ε₁–ε₄ above, plus hash collisions | Not read |
| Fiat–Shamir | Random-oracle model, bound linear in queries per round, grinding κᵢ per round | Not read |
| Digests | 2λ bits: 256 at λ = 128 | Not read |
| Conjectures | None | Not read |
| Quantum | Not analysed (classical ROM only) | Not read |
| Zero knowledge | Statistical, ROM, ξ ≤ Q·(2^(−λ) + 2^(−2λ)); λ-bit tape per leaf, 2λ-bit salt | Claimed in the abstract; not read |

## What would reopen this line

Any one of these would justify a new estimate, though not by itself a different verdict:

- **The full text shows the verifier does not evaluate the wiring** (A1 fails). Ways that could happen:
  - the wiring is committed, holographic, so the verifier opens it rather than computing it;
  - Keccak's wiring is evaluated in closed form, in polylogarithmic time per layer.
  The terms A4 leaves out would then decide the answer, and they would need counting from the paper's parameters.
- **A carry-less multiply on Monad** brings a GF(2^128) multiplication under about 30 gas. [Experiment 09](../../docs/roadmap.md#09--precompile-variants) is where such a precompile would be prototyped.
- **A prime-field instantiation of SmallWood+ with published proof sizes**, with a Keccak circuit far smaller than the floor above.

## Not checked

- **The SmallWood+ and 2026/2961 full texts.** Not read: their theorems, parameter sets, field and hash, their verifier algorithm, or the security level of their 18 KB and 63 KB figures.
- **Most of the verifier.** Only the wiring was counted. The sum-check rounds, transcript hashing and SmallWood's opening checks would only add to the estimate.
- **The prover.** None was built or timed, so the 10 s browser target was not assessed. The 2026/2961 abstract reports about 2 s for an ML-DSA proof from an unoptimised implementation partly in Python, which is not comparable.
- **SmallWood's proofs.** Its theorem statements and proof outlines were read; the proofs were not re-derived step by step.
- **Faster multipliers.** GF(2^128) multiplication was not re-optimised beyond experiment 02's kernel. It would have to become 22 times cheaper to change the verdict.
- **Passport's RSA-2048 part.**

## Reproduce

```bash
./run.sh
```

It runs `python3 -I estimate.py --out results/estimate.json`: standard library only, no network, under a second. It prints the tables above.
