# 02 · Field arithmetic kernels

**Verdict.** On Monad a large prime field multiplies for 21 gas (one `MULMOD`), 17–118× less than any extension that reaches 100 proven bits at 2^24, and it reaches 128 proven bits at every domain up to 2^24 with no extension jump. But it is only 2.2× cheaper per addition and dearer per inversion, and sending one of its elements at the calldata floor costs 46× more than multiplying it. **Carry KoalaBear (degree 5; at 128 bits, degree 6 or degree 5 with 5–8 bits of fold grinding) and P191 = 2^191 − 193·2^96 + 1 into 03.** Proven bits are DKT26's and BCHKS25's, the bounds the charter counts as proven. The conservative, peer-reviewed BCGM26 bound is shown alongside, and leaves P191 2.1 bits short of 128 at 2^24 (see [Security](#security)).

## Question

On Monad, in each candidate field, what do one multiplication, one inversion, one Merkle step and one sumcheck round cost? And which fields reach 100 and 128 proven bits for evaluation domains of 2^16–2^24 without a larger extension?

## Hypothesis and stop criteria

From the [roadmap](../../docs/roadmap.md): *a single large prime field is at least 5× cheaper per operation on chain than any small-field extension, and avoids the extension jump at 128 bits.* The price is a slower client and larger first-round openings.

Stop/choose: carry at most two fields into 03.

## Method

**Candidates.** All twelve fields are defined in [`fields.py`](fields.py), with a reference implementation that the kernels are checked against. `python3 fields.py` re-checks:
- each modulus is irreducible;
- the inverse by extended Euclid equals a^(p^d − 2);
- the Frobenius map equals a^p;
- the P191 primality proof.

| Field | Modulus | Source |
|---|---|---|
| KoalaBear⁴, ⁸ | X^4 − 3, X^8 − 3 | Plonky3 |
| KoalaBear⁵ | X^5 + X^2 − 1 | Plonky3 |
| KoalaBear⁶ | X^6 − X − 18 | this experiment: the first irreducible X^6 − X − c. No binomial exists, since 3 ∤ p − 1 = 2^24·127, and Plonky3 has none. |
| BabyBear⁴, ⁵ | X^4 − 11, X^5 − 2 | Plonky3 |
| Goldilocks² | X^2 − 7 | Plonky3 |
| Goldilocks³ | X^3 − X − 1 | Plonky3 |
| Mersenne-31⁴ | u^4 − 4u^2 + 5 | the power basis of Plonky3's QM31 = M31[i][u]/(u² − 2 − i); the same field |
| P191 | 2^191 − 193·2^96 + 1 | this experiment (see below) |
| BN254 Fr | BN254's scalar field, as a prime field only | measured as a reference point; [charter decision 11](../../docs/charter.md#decisions) drops it from the candidates |
| GF(2^128) | x^128 + x^7 + x^2 + x + 1 | GHASH's polynomial |

*Why P191.* It is the smallest c ≥ 1 such that p = 2^191 − c·2^96 + 1 is prime. It was chosen for four properties:
- **24-byte elements.**
- **p < 2^191.** This leaves the top bit of three 64-bit limbs free, which ark-ff's no-carry Montgomery multiplication needs.
- **Two-adicity 96.** Domains far beyond 2^24 are available.
- **A short deterministic primality proof.** Since 2^96 > √p, Pocklington with witness 3 proves primality, and 3 is also a non-residue.

**Kernels.** [`gen_kernels.py`](gen_kernels.py) writes one Yul object per field, plus one for Merkle steps, into `out/kernels/`. They are generated, not committed: `python3 gen_kernels.py` writes them in a second, with no dependencies, and `measure.py` regenerates them before every run. Every kernel loops n times, with n taken from calldata, and returns its result so nothing is dead code.

*Representation.* One 256-bit word per element.
- Extension coefficients sit in 32-bit lanes (64-bit for Goldilocks), coefficient i at bits [224 − 32i, 256 − 32i). That is exactly what `calldataload` returns for the big-endian encoding.
- The prime fields and GF(2^128) are a plain value.

*Canonical check.* Every element read from calldata is range-checked inside the measured loop, and anything ≥ p in any coefficient reverts.
- 31-bit lanes: one SWAR expression per element, `(w | ((w & LOW31) + BIAS)) & HIGH`.
- 64-bit lanes: one comparison per lane.
- Prime fields: `lt(x, p)`.
- GF(2^128): no check, because every 16-byte string is canonical.

Operands already in registers are not re-checked.

*Multiplication.*
- Extensions: schoolbook with lazy reduction, one `MOD` per output coefficient.
- Prime fields: `MULMOD`.
- GF(2^128): the Kronecker trick, which splits operands into five interleaved bit-masks and runs 25 integer `MUL`s on spaced bits, then reduces modulo the pentanomial.

*Inversion.*
- Extensions use the Frobenius norm: a^-1 = a^(p + … + p^(d−1)) / N(a). The base-field inverse comes either from a sliding-window `MULMOD` chain (Fermat) or from the `MODEXP` precompile; both are measured.
- GF(2^128) uses an Itoh–Tsujii chain.

*Merkle step.* Keccak-256 with 32-byte digests, with the sibling or siblings read from calldata and the position bit applied branchlessly.
- 2-to-1: one 64-byte hash.
- 4-to-1: one 128-byte hash, which fits one Keccak permutation.

*Sumcheck round* (degree 2 and degree 3), in five steps:
1. Read the coefficients c₀, c₂ (and c₃), each range-checked.
2. Derive c₁ = claim − 2c₀ − c₂ − c₃.
3. Absorb the coefficients into a Keccak-256 transcript.
4. Squeeze the challenge r: 64-bit chunks reduced mod p for 31-bit fields, 128-bit chunks for Goldilocks, the state mod p for prime fields, the low 128 bits for GF(2^128).
5. Evaluate at r by Horner to get the next claim.

*Leaf.* Range-check and hash 16 base-field elements, as a first-round leaf opening would.

**Measurement.** [`measure.py`](measure.py) runs on local Monad (`anvil --network monad`, Foundry 1.9.0, `MonadTen` rules) using the harness.

*Correctness.* Each kernel is first checked against the Python reference with `eth_call` at n = 2 and n = 3.

*Gas.* Each kernel gets 23 transactions:
- n₁, 2n₁ and 3n₁ iterations;
- 20 independent random inputs at 3n₁;
- one input re-encoded by the harness as x + p, which must revert.

n₁ is sized so execution is about 1.2M gas, far above the calldata floor.

*Edges.* [`boundary.py`](boundary.py) checks the edges the random and x + p inputs miss. In every coefficient position of an extension element and of a 16-element leaf, p − 1 must be accepted, and p and the all-ones encoding must be rejected. That is 195 cases in eleven fields, and all pass.

*Per-operation cost* = (gas slope in n − the empty loop's slope) / unroll. The unroll is 8 for the cheap operations and 1 for inversion, Merkle and sumcheck. The figure includes the stack work and, where there is one, the Yul function call that a verifier's inner loop would also pay. It excludes the loop's own bookkeeping.

*Compiler.* solc 0.8.30 `--strict-assembly --optimize --optimize-runs 1000000 --evm-version prague`. Two problems arose:
- Solc's Yul optimizer rewrites wide lane masks into `SHL`/`SUB` expressions that it recomputes at every use, which doubled the range check. Wide constants are therefore emitted as opaque `PUSHn` through `verbatim`, which costs the same 3 gas as a literal.
- Its stack compressor recomputes lane extractions and partial sums when an extension multiply needs more than 16 stack slots. That inflated KoalaBear⁵'s multiplication from 685 to 1,171 gas.

So every field is measured twice, with the default optimizer and with its step sequence emptied (`--yul-optimizations ':'`). The tables report the cheaper of the two per kernel. [`results/kernels.json`](results/kernels.json) keeps both configurations' summaries.

**Reach.** [`reach.py`](reach.py) evaluates, per field, the exceptional-set count |E| of one fold under three proven Johnson-regime bounds. The exact statements and sources are in [claims.md](../../docs/claims.md#field-choice-experiment-02).
- **BCGM26** (CCC 2026): (m+½)^7·n²/(3ρ^{3/2}). This is mutual correlated agreement (MCA), the same count as BCIKS20.
- **BCHKS25** (preprint): (2(m+½)^5 + 3(m+½)γρ)/(3ρ^{3/2})·n + (m+½)/√ρ.
- **DKT26** (preprint): (8/3)·n·(m+½)³/ρ⁻. This is what Plonky3's `JohnsonBound` implements, and `reach.py` reproduces Plonky3's four pinned test values exactly.

The grid covers n = 2^16 … 2^24, rate 1/2 … 1/16 and m ∈ {3, 10}. Each fold is a line, with no grinding, and bits = log₂|F| − log₂|E|. The fold term is the only soundness term that no number of queries can reduce, so it decides whether a field is large enough.

**Client.** [`native/`](native/) is a Rust crate:
- Plonky3 fields at `0d80373` (MIT/Apache);
- ark-ff 0.5 for P191 and ark-bn254 0.5 for BN254 Fr (MIT/Apache);
- Plonky3's `Ghash128` for GF(2^128);
- a small schoolbook KoalaBear⁶ of its own.

It times one multiplication (latency, and throughput over 8 independent chains), one addition and one inversion, single-threaded and scalar, natively and as WASM (`wasm32-wasip1` on Node's WASI, i.e. V8). [`bench.sh`](bench.sh) times the prebuilt binaries through [`native_bench.py`](native_bench.py), which records the host, the toolchain and the load average before and after each run.

## Results

<!-- tables: generated by summarize.py -->

### On-chain cost per operation (execution gas, Monad rules)

Each figure is (slope of gas in n for the kernel − slope of the empty loop) / unroll, over 23 transactions per kernel (n₁, 2n₁ and 20 inputs at 3n₁, plus a non-canonical variant). Across all kernels and both compiler configurations the gas spread over inputs is 0 and the largest residual from a line is 0. Every input read from calldata is range-checked; operands already in registers are not.

| Field | Bytes | add | mul | mul by base | inverse (Fermat / MODEXP) | load + range check | range check alone | sumcheck round deg 2 / 3 | 16-element base leaf |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| KoalaBear⁴ | 16 | 44.8 | 433.8 | 150.5 | 2,255 / 2,239 | 62.9 | 38.5 | 1,436 / 2,039 | 164 |
| KoalaBear⁵ | 20 | 44.8 | 684.8 | 191.5 | 4,857 / 4,952 | 62.9 | 38.5 | 2,040 / 2,879 | 164 |
| KoalaBear⁶ | 24 | 44.8 | 1,915.8 | 232.5 | 11,835 / 11,930 | 62.9 | 38.5 | 4,552 / 6,631 | 164 |
| KoalaBear⁸ | 32 | 44.8 | 2,444.8 | 302.5 | 18,147 / 17,927 | 56.9 | 40.0 | 5,653 / 8,255 | 164 |
| BabyBear⁴ | 16 | 44.8 | 433.8 | 150.5 | 2,255 / 2,239 | 62.9 | 38.5 | 1,436 / 2,039 | 164 |
| BabyBear⁵ | 20 | 44.8 | 611.8 | 191.5 | 3,612 / 3,630 | 62.9 | 38.5 | 1,890 / 2,660 | 164 |
| Goldilocks² | 16 | 99.6 | 188.8 | 81.6 | 1,719 / 1,422 | 86.9 | 62.5 | 1,168 / 1,686 | 575 |
| Goldilocks³ | 24 | 162.0 | 348.8 | 133.5 | 2,400 / 2,109 | 122.9 | 98.5 | 2,023 / 2,879 | 575 |
| Mersenne-31⁴ | 16 | 44.8 | 523.8 | 150.5 | 2,654 / 2,661 | 62.9 | 38.5 | 1,622 / 2,312 | 164 |
| P191 | 24 | 20.8 | 20.8 | 18.5 | 4,092 / 3,233 | 44.9 | 21.2 | 331 / 443 | 617 |
| BN254 Fr | 32 | 20.8 | 20.8 | 18.5 | 5,274 / 4,241 | 38.9 | 22.0 | 319 / 425 | 557 |
| GF(2^128) | 16 | 1.9 | 641.8 | 639.9 | 52,142 / — | 21.0 | 0.0 | 1,427 / 2,113 | 127 |

GF(2^128) addition is one XOR (3 gas plus stack work); its figure is below that because solc cancels part of the unrolled XOR chain, so read it as "a few gas". GF(2^128) has no subfield, so its multiplication by a base element is a full one.

Compiler configuration that gave each mul above (both are in `results/kernels.json`): BabyBear⁴ no-yul-steps, BabyBear⁵ no-yul-steps, BN254 Fr default, GF(2^128) no-yul-steps, Goldilocks² default, Goldilocks³ no-yul-steps, KoalaBear⁴ no-yul-steps, KoalaBear⁵ no-yul-steps, KoalaBear⁶ no-yul-steps, KoalaBear⁸ default, Mersenne-31⁴ no-yul-steps, P191 default.

### Keccak-256 Merkle steps (32-byte digests, path from calldata)

| Step | Execution gas per step | Per binary level | Calldata per step |
|---|---:|---:|---|
| 2-to-1 | 121 | 121 | 1 sibling digest: 32 B, ≈1,276 gas at the floor |
| 4-to-1 | 157 | 78.5 | 3 sibling digests: 96 B, ≈3,829 gas at the floor |

### Calldata per element

Floor = 10 gas per zero byte, 40 per nonzero byte (EIP-7623, applies on Monad); standard = 4 / 16. Expected nonzero bytes are for uniformly random canonical elements.

| Field | Bytes per element | Expected nonzero bytes | Floor gas | Standard gas | Sending one element ÷ multiplying it | Base-field element: bytes, floor gas |
|---|---:|---:|---:|---:|---:|---|
| KoalaBear⁴ | 16 | 15.92 | 638 | 255 | 1.5× | 4 B, 159 |
| KoalaBear⁵ | 20 | 19.9 | 797 | 319 | 1.2× | 4 B, 159 |
| KoalaBear⁶ | 24 | 23.88 | 956 | 383 | 0.5× | 4 B, 159 |
| KoalaBear⁸ | 32 | 31.84 | 1,275 | 510 | 0.5× | 4 B, 159 |
| BabyBear⁴ | 16 | 15.92 | 638 | 255 | 1.5× | 4 B, 159 |
| BabyBear⁵ | 20 | 19.9 | 797 | 319 | 1.3× | 4 B, 159 |
| Goldilocks² | 16 | 15.94 | 638 | 255 | 3.4× | 8 B, 319 |
| Goldilocks³ | 24 | 23.91 | 957 | 383 | 2.7× | 8 B, 319 |
| Mersenne-31⁴ | 16 | 15.92 | 638 | 255 | 1.2× | 4 B, 159 |
| P191 | 24 | 23.9 | 957 | 383 | 46.1× | 24 B, 957 |
| BN254 Fr | 32 | 31.86 | 1,276 | 510 | 61.5× | 32 B, 1,276 |
| GF(2^128) | 16 | 15.94 | 638 | 255 | 1.0× | 16 B, 638 |

### Hypothesis check: small-field extension ÷ P191, per operation

| Field | mul | add | inverse (best of two) | load + check | sumcheck round deg 2 | sumcheck round deg 3 |
|---|---:|---:|---:|---:|---:|---:|
| KoalaBear⁴ | 20.9× | 2.2× | 0.69× | 1.40× | 4.3× | 4.6× |
| KoalaBear⁵ | 33.0× | 2.2× | 1.50× | 1.40× | 6.2× | 6.5× |
| KoalaBear⁶ | 92.3× | 2.2× | 3.66× | 1.40× | 13.8× | 15.0× |
| KoalaBear⁸ | 117.8× | 2.2× | 5.55× | 1.27× | 17.1× | 18.6× |
| BabyBear⁴ | 20.9× | 2.2× | 0.69× | 1.40× | 4.3× | 4.6× |
| BabyBear⁵ | 29.5× | 2.2× | 1.12× | 1.40× | 5.7× | 6.0× |
| Goldilocks² | 9.1× | 4.8× | 0.44× | 1.94× | 3.5× | 3.8× |
| Goldilocks³ | 16.8× | 7.8× | 0.65× | 2.74× | 6.1× | 6.5× |
| Mersenne-31⁴ | 25.2× | 2.2× | 0.82× | 1.40× | 4.9× | 5.2× |

### Reach: proven bits of one fold's proximity-gap term, n = 2^24, m = 3

Bits = log₂|F| − log₂|E| (lines, no grinding), as the range over rates 1/2 … 1/16 (worst first). 'Largest n' is the largest domain 2^16 … 2^24 that reaches the target at every rate in that range; — means none. DKT26 and BCHKS25 are the proven bounds, and DKT26 gives the most bits. BCGM26 is the conservative, peer-reviewed figure, shown alongside.

| Field | log₂\|F\| | DKT26 (n) bits | largest n for 100 / 128 | BCHKS25 (n) bits | largest n for 100 / 128 | BCGM26 (n², conservative) bits | largest n for 100 / 128 |
|---|---:|---:|---|---:|---|---:|---|
| KoalaBear⁴ | 124.0 | 89.1–92.1 | — / — | 85.5–90.0 | — / — | 58.9–63.4 | — / — |
| KoalaBear⁵ | 154.9 | 120.1–123.1 | 2^24 / 2^16 | 116.5–121.0 | 2^24 / — | 89.9–94.4 | 2^18 / — |
| KoalaBear⁶ | 185.9 | 151.1–154.1 | 2^24 / 2^24 | 147.5–152.0 | 2^24 / 2^24 | 120.9–125.4 | 2^24 / 2^20 |
| KoalaBear⁸ | 247.9 | 213.1–216.1 | 2^24 / 2^24 | 209.5–214.0 | 2^24 / 2^24 | 182.8–187.3 | 2^24 / 2^24 |
| BabyBear⁴ | 123.6 | 88.8–91.8 | — / — | 85.2–89.7 | — / — | 58.6–63.1 | — / — |
| BabyBear⁵ | 154.5 | 119.7–122.7 | 2^24 / — | 116.1–120.6 | 2^24 / — | 89.5–94.0 | 2^18 / — |
| Goldilocks² | 128.0 | 93.2–96.2 | 2^17 / — | 89.5–94.0 | — / — | 62.9–67.4 | — / — |
| Goldilocks³ | 192.0 | 157.2–160.2 | 2^24 / 2^24 | 153.5–158.0 | 2^24 / 2^24 | 126.9–131.4 | 2^24 / 2^23 |
| Mersenne-31⁴ | 124.0 | 89.2–92.2 | — / — | 85.5–90.0 | — / — | 58.9–63.4 | — / — |
| P191 | 191.0 | 156.2–159.2 | 2^24 / 2^24 | 152.5–157.0 | 2^24 / 2^24 | 125.9–130.4 | 2^24 / 2^22 |
| BN254 Fr | 253.6 | 218.8–221.8 | 2^24 / 2^24 | 215.1–219.6 | 2^24 / 2^24 | 188.5–193.0 | 2^24 / 2^24 |
| GF(2^128) | 128.0 | 93.2–96.2 | 2^17 / — | 89.5–94.0 | — / — | 62.9–67.4 | — / — |

### Client: one operation, single thread, scalar code

Apple M3 Max, 16 cores, 48 GB. Nothing else heavy was running: the 1-minute load average stayed between 3.3 and 4.4 on 16 cores, and the benchmark uses one thread. Native: rustc 1.96.0 (ac68faa20 2026-05-25), best of 7 runs. WASM: wasm32-wasip1 on Node v26.13.1 (V8). Latency is a dependent chain (x ← x·y); throughput is 8 independent chains. KoalaBear⁶ is this experiment's own schoolbook code without delayed reduction (Plonky3 has no degree-6 KoalaBear), so it is an upper bound; Plonky3's tuned KoalaBear⁸ shows what a tuned higher degree costs.

| Field | mul latency (ns) | mul throughput (ns) | add (ns) | inverse (ns) | WASM mul latency (ns) | WASM mul throughput (ns) | WASM inverse (ns) |
|---|---:|---:|---:|---:|---:|---:|---:|
| KoalaBear⁴ | 8.28 | 2.09 | 1.54 | 158 | 7.36 | 5.87 | 168 |
| KoalaBear⁵ | 10.67 | 2.53 | 1.57 | 197 | 16.80 | 9.06 | 209 |
| KoalaBear⁶ | 55.86 | 28.83 | 1.56 | 454 | 38.58 | 33.92 | 464 |
| KoalaBear⁸ | 12.08 | 5.71 | 1.51 | 190 | 22.27 | 20.26 | 188 |
| BabyBear⁴ | 9.01 | 2.55 | 1.54 | 155 | 7.28 | 5.62 | 162 |
| BabyBear⁵ | 11.22 | 2.43 | 1.49 | 178 | 15.82 | 8.25 | 194 |
| Goldilocks² | 3.41 | 1.68 | 0.86 | 267 | 12.55 | 6.69 | 320 |
| Goldilocks³ | 5.81 | 3.89 | 0.95 | 279 | 16.17 | 13.85 | 374 |
| Mersenne-31⁴ | 7.51 | 4.80 | 1.56 | 162 | 12.86 | 7.10 | 164 |
| P191 | 7.11 | 5.89 | 0.78 | 1,620 | 20.98 | 20.46 | 2,116 |
| BN254 Fr | 12.39 | 10.73 | 1.07 | 2,536 | 42.77 | 43.36 | 3,586 |
| GF(2^128) | 6.22 | 0.73 | 0.13 | 129 | 43.73 | 38.86 | 212 |
| KoalaBear (base field) | 3.22 | 0.50 | 0.79 | 132 | 4.35 | 0.57 | 268 |

One P191 multiplication takes 7.1 ns (21.0 ns in WASM), against 12.4 ns (42.8 ns in WASM) for BN254 Fr and 10.7 ns (16.8 ns in WASM) for KoalaBear⁵. A prover spends most of its time in the base field, where KoalaBear's multiplication throughput is 12× P191's natively and 36× in WASM, before any SIMD packing.

<!-- /tables -->

## Hypothesis

**Per operation, the prime field wins where the extension multiplies, and loses where it does not.**

*Multiplication.* P191 and BN254 Fr cost the same 20.8 gas, because both are one `MULMOD`.
- That is 9.1× less than Goldilocks², the cheapest extension, and 16.8–118× less than every extension that reaches 100 proven bits at 2^24 (KoalaBear⁵ and up, BabyBear⁵, Goldilocks³).
- The small-field kernels here are schoolbook. sol-whir-p3's tuned packed multiplier does BabyBear⁵ in 468 gas against 612 here (see claims). Even a 3× better KoalaBear⁶ would still be about 30× the prime field.

*Addition.* Only 2.2× cheaper than in 31-bit extensions, where one SWAR addition handles every lane. It is 4.8–7.8× cheaper than in Goldilocks.

*Inversion.* With `MODEXP`, a 191- or 254-bit inversion costs 3,233 or 4,241 gas (Fermat in the EVM costs more). That is dearer than the Frobenius-norm inversion of degree-4 extensions and of Goldilocks, and comparable to BabyBear⁵. Verifiers batch inversions, so this rarely matters.

*Sumcheck round.* Keccak transcript work is the same in every field, so ratios shrink here: 3.5–4.9× against the degree-2 to 4 extensions, and 5.7–18.6× against the extensions that reach 100 bits at 2^24.

*Range check.* 21–24 gas for prime fields, 38–42 for 31-bit extensions and 62–98 for Goldilocks.

*Client.* The price the roadmap expected is real, and larger than the on-chain gain suggests. On one thread, scalar (figures in the client table under Results):
- P191, with three 64-bit limbs, multiplies faster than BN254 Fr with four, and its latency is of the same order as one KoalaBear⁵ multiplication.
- But a prover spends most of its time in the base field, where one KoalaBear multiplication is a single 32-bit Montgomery product, at least an order of magnitude cheaper than P191's.
- That gap widens further with Plonky3's SIMD packing, which a 191-bit prime cannot use.

**The extension jump at 128 bits.**
- *P191* avoids it. Under the proven bounds it reaches 128 bits at every n ≤ 2^24, with 156.2–159.2 bits at 2^24 under DKT26 and 152.5–157.0 under BCHKS25. Under the conservative BCGM26 bound it reaches 128 bits up to 2^22, and at 2^24 falls 0.6 and 2.1 bits short at rates 1/8 and 1/16. BN254 Fr avoids it under every bound.
- *31-bit fields* reach 100 bits at degree 5 at every n ≤ 2^24 under the proven bounds. Under BCGM26 that holds only up to 2^18.
  - 128 bits needs degree 6; KoalaBear⁵ reaches it only at 2^16. Under BCGM26 it needs degree 8 beyond 2^20.
  - On chain the jump from KoalaBear⁵ to KoalaBear⁶ multiplies the cost of a multiplication by 2.8 (685 → 1,916 gas; KoalaBear⁶ is a trinomial). It also adds 20% to calldata per element.
  - KoalaBear⁵ with fold-round grinding is the alternative. At 2^24 it needs 5–8 bits under DKT26 (8–12 under BCHKS25), which is cheap. Under BCGM26 it would need 34–39 bits, which is impractical in a browser.

**But per-operation arithmetic is not what Monad charges most for.** A P191 element costs 957 gas to send at the floor and 21 gas to multiply. Monad charges max(floor, standard calldata + execution), so a verifier whose execution stays below about 24 gas per nonzero byte sent pays only the floor, and its arithmetic is free ([metrics.md](../../docs/metrics.md)).
- A large-prime verifier is likely to sit there.
- A small-field verifier is not. sol-whir-p3's KoalaBear⁵ WHIR executes 2.08M gas against a floor of about 2.2M for its 54.7 KB.

So the two kinds compete on different terms:
- **Prime field:** bytes per proof. Every first-round leaf element is 24 B, against 4 B for KoalaBear.
- **Small field:** execution gas.

Only a whole opening (03) can compare them.

**Verdict on the hypothesis:**
- *Confirmed* for multiplication, and for sumcheck rounds against every extension that reaches 100 bits at 2^24.
- *Refuted* for addition and inversion.
- *Confirmed* for avoiding the 128-bit jump: P191 has at least 24 proven bits to spare at 2^24. Under the conservative BCGM26 bound it would need up to 3 bits of fold grinding there.

## Carried into 03

1. **KoalaBear**, degree 5 at the `100` profile. At `128`: degree 6 (X^6 − X − 18), or degree 5 with 5–8 bits of fold-round grinding (DKT26; 8–12 under BCHKS25).
   - It has the cheapest first-round openings: 4-byte base elements, 159 gas each at the floor.
   - It is the field of Quantum Pools today, Plonky3's WHIR and sol-whir-p3.
   - **BabyBear** is the close alternative. Its degree-5 binomial multiplies for 612 gas against KoalaBear⁵'s 685. Unlike KoalaBear it has a degree-6 binomial (3 | p − 1 = 2^27·15), which was not measured. If 03 lands on degree 6 for `128`, that is worth a kernel.
2. **P191**, the large prime.
   - It reaches 128 proven bits at every n ≤ 2^24, with at least 24 bits to spare at 2^24. Only the conservative BCGM26 bound leaves it short there, by up to 2.1 bits.
   - Against BN254 Fr, the other large prime measured, it has the same on-chain arithmetic, a cheaper inversion and 25% less calldata per element (24 B against 32 B), and it multiplies faster in the client, natively and in WASM.

Dropped:
- Mersenne-31⁴ reaches 100 bits at no n ≤ 2^24 at every rate down to 1/16. Goldilocks² does so only for n ≤ 2^17, and only under DKT26.
- KoalaBear⁴ and BabyBear⁴ reach 100 bits at no n.
- Goldilocks³ reaches 128 bits but costs more to range-check and to hash per leaf than KoalaBear, with 8-byte base elements.
- KoalaBear⁸ reaches 128 bits under every bound but is the most expensive extension per operation. Only the conservative BCGM26 bound would call for it, beyond 2^20.
- GF(2^128): its integer-emulated multiplication (642 gas) is a 31-bit extension's price for a field that reaches 100 bits only up to 2^17, and 128 bits at no n.
- BN254 Fr: [charter decision 11](../../docs/charter.md#decisions) drops it from the candidate fields. Its one advantage over P191 was existing tooling, such as ProveKit. Its figures stay in the tables as a reference point for a large prime.

## Security

This experiment measures kernels, not a proof system, so no candidate has a full error vector yet. Three things carry over to 03 and 05.

**1. Which bounds count as proven.** [Charter decision 9](../../docs/charter.md#decisions) counts the complete preprints that Plonky3 relies on, DKT26 and BCHKS25, as proven, and conjectures never count (see [security.md](../../docs/security.md#proven)). The reach table shows how much the bound moves the answer:
- **DKT26** and **BCHKS25** give O(n) counts. DKT26 gives 2.1–3.6 more bits than BCHKS25 everywhere on the grid at m = 3, and it is what Plonky3 ships. This README's reach statements rest on these two.
- **BCGM26** (CCC 2026, peer-reviewed) gives an O(n²) count, about 30 bits fewer than DKT26 at 2^24. It is shown alongside as the conservative figure. Under it KoalaBear⁵ reaches 100 bits only up to 2^18, 128 bits needs degree 8 beyond 2^20, and P191 falls 2.1 bits short at 2^24.

**2. The fold term depends on the field.** The table gives the bits of one fold's proximity-gap term, on lines, at m = 3, i.e. radius 1 − (7/6)√ρ. The `128` profile asks for 128 bits of proven round-by-round soundness ([charter decision 10](../../docs/charter.md#decisions)), so in every fold round this term alone must reach 128 bits.
- A larger m, such as Plonky3's default m = 10 (radius 1 − 1.05√ρ), saves queries but costs bits: 4.8 bits under DKT26, 7.9 under BCHKS25 and 11.1 under BCGM26. Both m values are in `results/reach.json`.
- A batched fold along a degree-l curve multiplies |E| by l.
- The other field-size terms of a WHIR round are the fold sumcheck, the combination of initial claims and out-of-domain sampling. The first two are far smaller than the fold term.
- Out-of-domain sampling with one sample costs about ℓ²k/(2|F|) (WHIR Lemma 4.25), within a few bits of DKT26's fold count. A second sample makes it negligible.

**3. Quantum soundness and challenge derivation.**
- *Quantum.* Under the BCS-in-QROM reading in [security.md](../../docs/security.md), which is "to verify" in the claims ledger, round-by-round soundness of κ classical bits with Keccak-256 gives roughly κ/2 quantum bits: about 50 at `100` and 64 at `128`. That is a rule of thumb until the ledger row is verified. Grinding bits count inside κ before halving.
- *Challenge sampling.* Reducing a 64-bit chunk mod a 31-bit p makes some residues likelier than others by a factor of at most (1 + p/2^64) per coefficient, which costs under 2^-29 bits. A 256-bit hash mod BN254's p costs up to 0.25 bits. Mod P191 it costs nothing measurable.

## Not measured

- **No proof system.** These are per-operation kernels: no WHIR opening, no query count and no proof size. They are not result records, and there are no calibration records either. The result schema describes a whole verification transaction for a workload and security profile, which a kernel does not have.
- **Small-field multiplication is not fully optimized.** The kernels are schoolbook with lazy reduction. A packed (Kronecker) multiplier like sol-whir-p3's would cut KoalaBear⁵ and BabyBear⁵ by about a quarter, and likely more for degrees 6 and 8. The prime-field ratios above are therefore upper bounds, though the 5× conclusions survive a 3× improvement.
- **BabyBear⁶** (binomial) was not measured. Nor were degree-6 or degree-8 extensions of BabyBear in the client.
- **Client SIMD.** The client figures are scalar, one thread. Plonky3's packed (NEON/AVX/WASM-SIMD) base-field arithmetic is several times faster per element. A 191-bit prime has no such packing, so the client gap is larger in a real prover than shown here.
- **Browser.** WASM ran under Node's WASI (V8), not in a browser tab, and without the `simd128` target feature.
- **Hash-based Merkle variants.** No truncated digests, Poseidon or arities above 4.

## Reproduce

```bash
./run.sh
```

It runs, in order:
1. `fields.py`, which checks the field definitions;
2. `measure.py` twice, once per compiler configuration (about 12 minutes each). Every transaction goes to `results/raw/`, which git ignores;
3. `boundary.py`;
4. `reach.py`;
5. `cargo build` of `native/`, natively and for `wasm32-wasip1`, with Rust 1.96.0 (the first build fetches the pinned Plonky3 and arkworks crates);
6. `summarize.py`, which merges the two configurations into `results/kernels.json` and writes the tables above.

Client timings are a separate step, because they need a quiet machine:

```bash
./bench.sh
```

It times the binaries `run.sh` built, writes `results/native.json` and regenerates the tables. It compiles nothing. `./bench.sh --runs 1` is a quick check that everything runs.

Gas figures are deterministic: a re-run reproduces them exactly, the per-transaction reports in `results/raw/` included. Client timings depend on the machine; `results/native.json` records the host, the toolchain and the load average before and after each run.
