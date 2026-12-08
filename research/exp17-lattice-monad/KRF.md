# Kronecker random-prime fingerprints (KRF)

KRF lets a Monad contract check ring relations of a lattice proof without computing any polynomial
product. Every coefficient of a public matrix costs about 13 gas, measured. Experiment 16
expanded the same setup from a Keccak-256 seed at 101–110 gas per coefficient.

Status labels follow `docs/RESEARCH.md` §11:

- the construction and its probability statement are **ours and unreviewed**;
- the kernel costs are **measured** on `anvil --network monad`;
- the counting argument (Lemmas 1–2, injectivity of the prime map, and the bad-transcript count) is **formally verified** in Lean 4, in [`lean/KrfLemmas.lean`](lean/KrfLemmas.lean). The random-oracle step and Proth's theorem are not.

The ingredients are classical: Kronecker substitution, fingerprinting modulo a random prime
(Karp–Rabin) and Proth's primality certificate. We did not find this combination used for lattice
verifiers in the sources we read.

Reference implementation: [`ref/krf.py`](ref/krf.py). Yul kernels: [`kernels/Exp17Kernels.sol`](kernels/Exp17Kernels.sol).

## 1. Relation

Let `R_q = Z_q[X]/(X^d + 1)`. The verifier wants to check

```
sum_{j<m} a_j z_j = t   in R_q
```

The inputs are:

- `a_j`: public, stored in a code-only "ROM" contract with canonical coefficients in `[0, q)`;
- `z_j`: sent by the prover, coefficients in `[-beta, beta]`;
- `t`: sent by the prover, canonical.

The prover also sends two integer polynomials:

- `g`, with `deg g < d`;
- `h`, with `deg h < d - 1`.

They must satisfy

```
D(X) := sum_j a_j z_j - t - q g - (X^d + 1) h = 0   in Z[X].        (1)
```

**Completeness.** Let `u = sum_j a_j z_j` over `Z[X]`.

- Take `h` to be its upper half, `h_i = u_{i+d}`.
- Then `r = u - (X^d + 1) h` has degree `< d`, and `r ≡ t (mod q)`. Take `g = (r - t)/q`.
- Hence `|h_i| <= m d (q-1) beta` and `|g_i| <= 2 m d beta + 1`.

**Reduction.** (1) holds over `Z[X]` exactly when the `R_q` relation holds and `g`, `h` are the
quotients. A false `R_q` relation therefore forces `D != 0`, whatever `g` and `h` the prover sends.

The same method checks any polynomial identity over `Z[X]` among three kinds of polynomial:

- public ROM polynomials;
- polynomials the verifier knows (challenges, weights);
- bounded polynomials from the prover, with one quotient per reduction modulo `q` or `X^d + 1`.

Tensor-structured weights `w_{j,l} = u_j v_l` reduce to a ring-element combination followed by `d`
multiplications, because `sum_{j,l} u_j v_l a_{j,l} = <v, sum_j u_j a_j>`. Multilinear evaluations
of a flattened matrix have this form.

## 2. Soundness

**Lemma 1 (Kronecker injectivity).** Let `D ∈ Z[X]` with every `|D_i| < 2^(k-1)`. If `D != 0`, then
`D(2^k) != 0`.

*Proof.*

1. Let `i` be the top index with `D_i != 0`.
2. The lower terms are small: `|sum_{l<i} D_l 2^(kl)| <= (2^(k-1) - 1)(2^(ki) - 1)/(2^k - 1) < 2^(ki)`.
3. The top term is large: `|D_i 2^(ki)| >= 2^(ki)`. So the sum cannot vanish. ∎

**Lemma 2.** A nonzero integer `V` with `|V| < 2^B` has at most `B/255` distinct prime factors `>= 2^255`.

*Proof.* If it had more, their product would exceed `|V|`. ∎

**Prime derivation.** Let `H` be the transcript hash, taken after `z, t, g, h` are absorbed. Write
`H_hi = H >> 139` for its top 117 bits. The prover picks `off ∈ [0, 512)`, and the verifier sets:

- `k_P = 2^127 + H_hi·2^10 + 2·off + 1`;
- `P = k_P·2^128 + 1`, so `P ∈ (2^255, 2^256)`.

The prover sends a witness `a`, and the verifier checks `a^((P-1)/2) ≡ -1 (mod P)` with one MODEXP.
Since `k_P < 2^128`, Proth's theorem proves `P` prime.

The map `(H_hi, off) -> P` is injective. Its inverse is `k_P = (P-1)/2^128`.

**Theorem (KRF, one query).** Suppose:

- the `R_q` relation is false;
- every prover coefficient is held inside the bounds that make `|D_i| < 2^(k-1)`;
- `H` is a random oracle.

Then the verifier accepts with probability at most `(B/255)·2^-117`, where `B = log2 |D(2^k)| <= (2d - 1)k`.

*Proof.*

1. `D != 0` (§1), so Lemma 1 gives `V = D(2^k) != 0`.
2. By Lemma 2, at most `B/255` primes `>= 2^255` divide `V`.
3. By injectivity, each such prime is reached by at most one value of `H_hi`.
4. So at most `B/255` of the `2^117` values of `H_hi` admit an accepting `off`. ∎

At `d = 64`, `k = 64`:

- `B/255 <= 33`, so one prime gives `ε <= 2^-112`. That suffices for the 100-bit profile.
- The bound does not grow with the number `m` of ring elements in a row, because `deg D < 2d`.
- The 128-bit profile uses two primes from independent transcript outputs, for `ε <= 2^-224`.

Proth and Pocklington certificates leave at most about 128 free bits in a 256-bit prime, so one
prime cannot reach 128 bits. Brillhart–Lehmer–Selfridge (F ≥ P^(1/3)) would allow about 170 bits,
at the cost of an integer-square test on-chain. We did not build it.

**Fiat–Shamir.** The KRF step is one public-coin challenge with statistical soundness `ε`:

- classical ROM: `Q` hash queries give at most `Q·ε`;
- QROM: the generic Fiat–Shamir bound for one challenge round is `(2Q+1)^2·ε` (Don, Fehr, Majenz, CRYPTO 2020, Thm 2; it tightens DFMS19). With `ε = 2^-112`, a quantum adversary needs about `2^55` queries. That is in line with §5's ~50-bit QROM figure for the 100-bit profile.

When KRF is embedded in a multi-round lattice argument, the QROM accounting must cover the whole protocol. Route F in `RESEARCH.md` §11.2 covers this.

**Completeness failure.** Each candidate is prime with probability about `1/89`. So all 512 values
of `off` fail with probability about `e^-5.8 ≈ 0.3%`. The prover then re-randomises (fresh ZK
randomness) and retries.

**Bounds are structural.** Prover vectors travel as fixed-width offset lanes, `lane = z + 2^(w-1)`.
Every lane value is a legal coefficient, so the ℓ∞ check costs nothing. The lane width must cover
`|g|`, `|h|` and `|z|`.

## 3. EVM layout and measured cost

A ROM polynomial is stored with its coefficients in `k`-bit slots, big-endian. That byte string is
the integer `a(2^k)`. Its residue mod `P` is a Horner pass over 32-byte words, one `MULMOD` and one
`ADDMOD` per word.

All numbers are measured on `anvil --network monad` with Foundry 1.9.0.
Source data: `results/kernels_anvil_local.json`.

| Kernel | Gas |
|---|---:|
| ROM read: one full 128 KiB contract, `EXTCODECOPY` | 24,968 |
| ROM read: two contracts (256 KiB) | 49,502 |
| ROM read: each extra 128 KiB contract | +24,534 |
| ROM read: slope | 0.109 / byte |
| Fingerprint of a ROM word, net | 48.1 / word |
| Fingerprint of a ROM word, including the `EXTCODECOPY` | 51.6 / word, i.e. 12.9 / coefficient at `k = 64` |
| Same, two primes (compiler-bound) | 147.5 / word |
| Seed expansion with Keccak-256, then fingerprint | 105.5 / word |
| Row check at `d = 64`, `k = 64` | 1,069 / ring element of `A` |
| Prover lanes, spread fingerprint (loop) | 43.8 / coefficient |
| Prover lanes, per-coefficient Horner (unrolled) | 63.3 / coefficient |
| Prover lanes, exact ℓ2 (unrolled) | 44.8 / coefficient |
| Proth certificate (one `MODEXP`, 256-bit) | 4,784 |
| Product in `R_q`, `d = 64`: NTT, straight-line, via-IR without optimizer | 16,452 per transform |
| Product in `R_q`, `d = 64`: NTT, loop | 37,025 per transform |
| Product in `R_q`, `d = 64`: schoolbook | 502,436 |
| Product in `R_q`, `d = 64`: Kronecker `MODEXP`, two squarings | 79,929 |

**`MODEXP` is no lever on Monad.**

- Monad prices `MODEXP` by EIP-7883: 719 / 2,267 / 8,411 / 32,987 gas per squaring of a 64 / 256 / 512 / 1024-byte modulus.
- EIP-7823 caps operands at 1,024 bytes, so `d > 64` at 64-bit slots does not fit.
- A product costs 8.2k / 23.9k / 79.9k gas at `d` = 16 / 32 / 64. That is about break-even with a straight-line NTT product (three transforms) at `d ≤ 32`, and 1.6× worse at `d = 64`.
- KRF makes exact products unnecessary for verification.

**Calldata cost.** KRF adds the quotients `g` and `h`, about 590 bytes per checked row at `d = 64`,
`q ≈ 2^32`, `m = 8` and `β = 2^10`. Here `h` takes 63 lanes of 52 bits and `g` takes 64 lanes of 22 bits. With `κ = ⌈λ/log q⌉` random row combinations (4 at λ = 128, q ≈ 2^32), that is
about 2.3 KB, or roughly 94k gas of calldata.

## 4. What KRF does not fix

- **The prime must be fresh.** `P` must be derived after the prover's messages, so a fixed matrix's fingerprint cannot be precomputed. With `P` fixed, a cheating `D` is a short vector in a knapsack lattice, which LLL finds.
- **Verifier-random matrices.** JL projections, as in LaBRADOR and LNP22, are fresh per proof, so they cannot live in ROM. A fixed public projection has a kernel the prover can exploit.
- **Proof size and zero knowledge.** KRF lowers execution gas only. Both are untouched, and §11 shows they are the binding limits.

## 5. End-to-end prototype (measured)

[`kernels/KrfRowVerifier.sol`](kernels/KrfRowVerifier.sol) checks one lifted row at `d = 64`, `k = 64`. Its proof layout is `m + 3` ring elements as 64-bit slots, plus the Proth offset and witness. It does five things:

1. checks the exact proof length;
2. checks lane bounds with SWAR masks (`z + 2^15 < 2^16`, `t < q`, `g + 2^23 < 2^24`, `h + 2^55 < 2^56`);
3. absorbs `rom || m || z || t || g || h` into Keccak-256;
4. derives and certifies the Proth prime;
5. fingerprints the ROM matrix and the prover's vectors, then compares both sides.

[`scripts/test_krf_verifier.py`](scripts/test_krf_verifier.py) builds proofs with `krf.lift_row` and recomputes the transcript and prime exactly as the contract does. It then compares the contract's verdict with the reference across 66 cases:

- honest proofs: all accept;
- wrong `t`, `g`, `h` or `z`, or a lift against a different matrix: all reject. Each cheat re-derives the prime after the change, so the fingerprint identity itself is tested;
- out-of-lane `z` or `h`, non-canonical `t`, a wrong length or a wrong Proth offset: all revert.

One case of the 66 needed a re-randomised transcript because no prime existed among the 512 offsets.

| Matrix ring elements `m` | Execution per verification | Proof bytes | Transaction gas (EIP-7623 floor binds) |
|---:|---:|---:|---:|
| 1 | 18,350 | 2,112 | 75,020 |
| 4 | 29,817 | 3,648 | 101,870 |
| 8 | 45,095 | 5,696 | 137,710 |

**What the numbers show.**

- Each extra matrix ring element costs about 3.8k gas of execution. That covers one ROM fingerprint, one prover fingerprint, the lane check, and hashing and copying 512 bytes.
- The 64-bit slot layout is calldata-heavy for `z`: each 16-bit value carries six zero bytes. Packing lanes and spreading them, as the measured `lanesFingerprint16` kernel does, would cut calldata about 1.75×.

Source data: `results/krf_verifier.json`.

## 6. Formal verification

[`lean/KrfLemmas.lean`](lean/KrfLemmas.lean) compiles under Lean `v4.37.0-rc2` with Mathlib `0c200c9b54fe785fbaeea52be8f47c60245788bc`. It uses no `sorry`, and `#print axioms` lists only `propext`, `Classical.choice` and `Quot.sound` (`results/lean_check.txt`).

- **`kron_ne_zero`, `eval_two_pow_ne_zero`.** These are Lemma 1 for coefficient lists and for `ℤ[X]`. They need only `|D_i| < 2^k`, a weaker hypothesis than the `2^(k-1)` assumed above.
- **`card_large_prime_factors`.** This is Lemma 2, in the form `255·#S < B`.
- **`prothP_ge`, `prothP_injective`.** The prime map lands above `2^255` and is injective for `off < 512`.
- **`card_bad_transcripts`.** Fewer than `B/255` transcript values `h` admit an offset whose Proth prime divides a nonzero `V` with `|V| < 2^B`.

Not formalized:

- Proth's theorem;
- uniform `h` (the random oracle);
- the reduction from the `R_q` relation to `D ≠ 0`, which is §1's lifting argument.

## 7. Open items

- Proth's theorem, and the random-oracle step of the theorem, in Lean.
- The two-prime kernel at its opcode floor, about 2× one prime, instead of the measured 3×.
- Packed prover lanes in the end-to-end verifier.
