# 11 · Hiding WHIR with tuned masks (triage, Track B)

**Verdict: no fit for Quantum Pools; Passport only on estimates, for small witnesses.** The stop criterion is not met, because 100 and 128 proven bits are reachable. They are not reachable the way the question proposed, though.

- **The proposed masks carry no proof.** With `ell_zk` of 3–4, neither analysis gives a complete proven figure in any field. Plonky3's `HidingWhirPcs` has no bound at all for its rounds before the base case. ePrint 2026/391's Theorem 10.2 does not cover that protocol. The theorem needs every mask in one mask code whose message length is at least each oracle's randomness plus its out-of-domain samples: 35–122 elements here, not 3–4.
- **The theorem's own protocol reaches the profiles.** It needs one mask code, Plonky3's schedule with one to three more out-of-domain samples per code switch, and up to 24 bits of grinding per challenge. It then reaches 128 proven bits in Goldilocks³ (131.0), KoalaBear⁶† (130.8), P191† (130.9) and KoalaBear⁸ (134.4). It reaches 100 in every field, KoalaBear⁵ included. KoalaBear⁵ stops at 110.3 at 128 bits.
- **Its proofs are too large for Quantum Pools.** The smallest is KoalaBear⁸ at 2^16: an estimated 240 KB with a 9.6M-gas calldata floor, against ≤100 KB and ≤8.85M. At Quantum Pools' witness size, 2^21 elements ([experiment 04](../04-keccak-circuit/)), it is 458–563 KB, and only KoalaBear⁸ reaches 128 bits there.
- **Passport might fit, on estimates only.** At 100 bits and 2^16–2^18, the estimated calldata floor is 7.4–9.2M gas. About 10.4M of Passport's 12M is left after enrollment itself. Nothing here measures that protocol: Plonky3 does not implement it, and no verifier exists. Its execution gas is unknown.

† Projected from KoalaBear⁸'s and Goldilocks³'s schedules and proofs. Neither field has a Plonky3 implementation.

Timing would not change the verdict, so none was recorded.

## Question

The roadmap asks this question for Track B ([roadmap, 11](../../docs/roadmap.md)). Run Plonky3's hiding WHIR (`HidingWhirPcs`) with:
- smaller masks: `ell_zk` 3–4 and `mask_log_inv_rate` 1–2;
- a larger field for the `128` profile: Goldilocks³, KoalaBear⁶ or P191.

Does the hiding analysis of [ePrint 2026/391](https://eprint.iacr.org/2026/391) then reach 100 and 128 proven bits? At what proof size and gas?

[Experiment 03](../03-whir-baseline/) ran `HidingWhirPcs` with Plonky3's benchmark masks: `ell_zk` 16 and mask rate 1/32. It added 130–180 KB to the plain proof. On KoalaBear⁵, Plonky3's own analysis gave 0–8 proven bits.

This experiment answers four parts:
1. What does 2026/391 require of `ell_zk` and the mask rate, for zero-knowledge and for soundness? Are 16 and 1/32 there for a reason in a proof?
2. How large are the proofs when the masks shrink?
3. Which fields reach 128 proven bits?
4. What do they cost on Monad?

## Hypothesis and stop criteria

**Hypothesis.** Smaller masks shrink the hiding overhead. A field of about 190 bits restores the proven bits that KoalaBear⁵ lacks.

**Stop.** The hiding analysis reaches neither 100 nor 128 proven bits with these settings, in any of the three fields. Both mechanisms count here: 2026/391's mask code, and masked interleaved Reed–Solomon WHIR as ProveKit uses it.

## Method

**Workload.** `whir-open-2^k` ([workloads/whir-open.md](../../workloads/whir-open.md)), as in experiment 03. One multilinear polynomial of 2^k base-field coefficients is opened at one random point. Calldata is the 32-byte Merkle root followed by the proof, each field element fixed-width and big-endian. The sizes are k = 16, 18, 20, 22.

**Prover.** [`prover/`](prover/) uses Plonky3 at [`0d80373`](https://github.com/Plonky3/Plonky3/tree/0d803737b681774186cd283b1fd2d8e493655c82), the commit experiment 03 used:
- Keccak-256 Merkle trees with 32-byte digests and a Keccak sponge;
- folding factor 4, initial rates 1/4 to 1/32, and a grinding budget of 24 bits per step.

The plain schedule is experiment 03's: the smallest per-term level whose union bound reaches the profile. [`prover/src/security.rs`](prover/src/security.rs) is experiment 03's file, made generic over the field. `HidingWhirPcs` is built on that schedule, with salted Merkle leaves, at 18 mask settings: `ell_zk` 3, 4 and 16, each at mask rates 1/2 to 1/64. The grid covers 3 fields, 4 sizes, 4 rates and 2 profiles. Plonky3's own verifier checks every proof.

**Sizes.** A serde serializer ([`census.rs`](prover/src/census.rs)) walks each proof and writes it as calldata. It counts base elements, extension elements and digest bytes by section. Lengths and tags are not counted, since a verifier fixes the proof's shape from its configuration.

**Two analyses of each schedule.**
1. **Plonky3's.** Its hiding soundness reports for the base case and each earlier round (`hiding_base_case_security_report`, `hiding_intermediate_source_security_reports`), as it computes them.
2. **The paper's.** Theorem 10.2 of 2026/391 (PDF p.62–63), with every round-by-round error evaluated in [`scripts/bounds.py`](scripts/bounds.py). The theorem is stated for a protocol in which every mask lies in one mask code. Applying it to Plonky3's schedule means:
   - one mask code whose message length covers every oracle's randomness plus its out-of-domain samples;
   - randomness equal to Plonky3's mask spot-check count;
   - Plonky3's mask rate.

   The coding bounds are the ones Plonky3 uses, all proven in the Johnson regime:
   - list size 10/ρ at radius 1 − 1.05√ρ;
   - DKT26 Theorem 5.12 for mutual correlated agreement;
   - 2026/391 Lemma 3.13 for interleaved lists (PDF p.28);
   - Lemma 3.15 for interleaved MCA (p.29).

   Tests check these against Plonky3's own figures.

**Retuning.** Plonky3's schedule is built for plain WHIR, so its one out-of-domain sample per round falls far short under Theorem 10.2. `retune` makes three changes:
- It adds out-of-domain samples until each such term clears the target by 5 bits. The mask code's message grows with them, as zero-knowledge requires.
- It adds queries where they plus the grinding budget fall short.
- It then grinds before any challenge whose terms still fall short, up to 24 bits.

Rates, folding and the base case's query count stay Plonky3's. The figure reported is the union bound over every term.

**Size of the paper's protocol.** Plonky3 does not implement it, so its size is estimated from Plonky3's measured `ell_zk` 3 proof of the same schedule (`paper_size` in [`analyse.py`](scripts/analyse.py)). Section by section, the estimate:
- grows the sumcheck polynomials and the base case's mask messages to the one code's message length;
- re-sizes the mask trees to the one code's domain;
- adds the extra out-of-domain answers and queries.

Merkle openings are modelled by the expected size of a pruned multiproof. Against the measured mask openings of all 1,183 Plonky3 proofs in [`results/plonky3.json`](results/plonky3.json), that model is within −2.2% to +3.2%, with a mean of +0.04%.

**Projected fields.** KoalaBear⁶ (X^6 − X − 18, |F| ≈ 2^185.9) and P191 (2^191 − 193·2^96 + 1) come from [experiment 02](../02-field-kernels/). Neither has a Plonky3 implementation. Each takes the schedule and proof of the nearest implemented field: KoalaBear⁸ for KoalaBear⁶, Goldilocks³ for P191. Those are re-priced at its element width and salt, and analysed at its field size. Every such row carries `projected_from`.

**Gas.** There is no EVM verifier for hiding WHIR. Two kinds of figure are reported:
- **Measured.** [`scripts/onchain.py`](scripts/onchain.py) measures the calldata floor on local Monad: anvil 1.9.0 in `MonadTen` mode, with `harness/measure_onchain.py --runtime-hex 00`, a contract that stops at once. It does this for the smallest Plonky3 hiding proof per field, profile and size (2^16 and 2^22), over 20 proofs each.
- **Estimated.** For the paper's protocol, the floor is priced as 21,000 + 40 gas per byte, which treats every byte as non-zero. On the measured proofs this is about 0.3% above the measured floor.

**Source for 2026/391.** The PDF of the 25 February 2026 version on ePrint: the copy experiment 03 cites in [docs/claims.md](../../docs/claims.md). Page numbers are the PDF's.

## Results

### Proof size of Plonky3's hiding WHIR

Calldata at `ell_zk` 3, smallest over the four initial rates (`results/plonky3.json`):

| Field | Size | Profile | Plain | mask 1/2 | mask 1/4 | mask 1/8 | mask 1/16 | mask 1/32 | mask 1/64 | Plonky3 default (16, 1/32) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| KoalaBear⁵ | 2^16 | 100 | 38 KB | 386 KB | 235 KB | 195 KB | 170 KB | 160 KB | 156 KB | 167 KB |
| KoalaBear⁵ | 2^16 | 128 | 51 KB | 520 KB | 321 KB | 254 KB | 230 KB | 212 KB | 206 KB | 226 KB |
| KoalaBear⁵ | 2^18 | 100 | 43 KB | 395 KB | 242 KB | 203 KB | 177 KB | 174 KB | 162 KB | 179 KB |
| KoalaBear⁵ | 2^18 | 128 | 58 KB | 525 KB | 324 KB | 257 KB | 236 KB | 216 KB | 212 KB | 234 KB |
| KoalaBear⁵ | 2^20 | 100 | 56 KB | 536 KB | 328 KB | 273 KB | 239 KB | 228 KB | 218 KB | 238 KB |
| KoalaBear⁵ | 2^20 | 128 | 92 KB | 732 KB | 457 KB | 367 KB | 341 KB | 312 KB | 302 KB | 333 KB |
| KoalaBear⁵ | 2^22 | 100 | 63 KB | 549 KB | 340 KB | 281 KB | 250 KB | 235 KB | 230 KB | 244 KB |
| KoalaBear⁵ | 2^22 | 128 | 122 KB | 767 KB | 499 KB | 399 KB | 371 KB | 343 KB | 340 KB | 367 KB |
| Goldilocks³ | 2^16 | 100 | 41 KB | 424 KB | 254 KB | 209 KB | 183 KB | 170 KB | 164 KB | 176 KB |
| Goldilocks³ | 2^16 | 128 | 55 KB | 556 KB | 338 KB | 266 KB | 240 KB | 219 KB | 213 KB | 236 KB |
| Goldilocks³ | 2^18 | 100 | 47 KB | 428 KB | 258 KB | 215 KB | 187 KB | 178 KB | 173 KB | 184 KB |
| Goldilocks³ | 2^18 | 128 | 62 KB | 563 KB | 347 KB | 274 KB | 249 KB | 225 KB | 219 KB | 243 KB |
| Goldilocks³ | 2^20 | 100 | 61 KB | 586 KB | 353 KB | 293 KB | 252 KB | 241 KB | 229 KB | 252 KB |
| Goldilocks³ | 2^20 | 128 | 80 KB | 764 KB | 464 KB | 365 KB | 330 KB | 300 KB | 294 KB | 325 KB |
| Goldilocks³ | 2^22 | 100 | 68 KB | 593 KB | 360 KB | 298 KB | 264 KB | 248 KB | 237 KB | 256 KB |
| Goldilocks³ | 2^22 | 128 | 88 KB | 772 KB | 472 KB | 375 KB | 336 KB | 309 KB | 300 KB | 336 KB |
| KoalaBear⁸ | 2^16 | 100 | 45 KB | 520 KB | 301 KB | 241 KB | 206 KB | 191 KB | 183 KB | 201 KB |
| KoalaBear⁸ | 2^16 | 128 | 59 KB | 681 KB | 398 KB | 309 KB | 273 KB | 245 KB | 236 KB | 265 KB |
| KoalaBear⁸ | 2^18 | 100 | 51 KB | 524 KB | 307 KB | 247 KB | 214 KB | 198 KB | 192 KB | 204 KB |
| KoalaBear⁸ | 2^18 | 128 | 67 KB | 686 KB | 406 KB | 318 KB | 282 KB | 254 KB | 241 KB | 272 KB |
| KoalaBear⁸ | 2^20 | 100 | 66 KB | 715 KB | 416 KB | 336 KB | 291 KB | 269 KB | 252 KB | 284 KB |
| KoalaBear⁸ | 2^20 | 128 | 86 KB | 930 KB | 546 KB | 423 KB | 376 KB | 337 KB | 326 KB | 364 KB |
| KoalaBear⁸ | 2^22 | 100 | 72 KB | 726 KB | 423 KB | 344 KB | 298 KB | 277 KB | 259 KB | 291 KB |
| KoalaBear⁸ | 2^22 | 128 | 95 KB | 937 KB | 552 KB | 429 KB | 382 KB | 344 KB | 335 KB | 375 KB |

**Smaller masks make proofs larger.**
- **`ell_zk` matters little.** Moving from 16 to 3 saves 2–31 KB. Moving from 3 to 4 changes the size by −5 to +6 KB, which is within the noise of Merkle pruning.
- **The mask rate decides the size.** A mask oracle is opened at enough positions to cover the profile, and a denser code gives fewer bits per position. At 2^16 and 128 bits that is 310–315 positions at rate 1/2 and 46–47 at rate 1/64. Each position is one more Merkle path into every mask tree. Rates 1/2 and 1/4, the settings the question proposed, give the largest proofs in the grid: 1.35–2.6× Plonky3's default.

### Plonky3's own analysis, and why its list reaches 2^146

Plonky3's bound for the base case's combination round, in proven bits (range over sizes, rates and profiles; `ell_zk` 3):

| Field | mask 1/2 | mask 1/4 | mask 1/8 | mask 1/16 | mask 1/32 | mask 1/64 |
|---|---:|---:|---:|---:|---:|---:|
| KoalaBear⁵ | 50–84 | 36–74 | 20–62 | 0–25 | 0–8 | 0 |
| Goldilocks³ | 88–121 | 74–111 | 57–99 | 6–62 | 0–45 | 0 |
| KoalaBear⁸ | 144–177 | 130–167 | 113–155 | 62–118 | 39–101 | 0–52 |

Its spot-check round gives 78.6–110.7 bits before grinding. For every earlier round, at every setting, Plonky3 reports `Unavailable`. In its own words, the report "encodes no composition of the masked sumcheck, code-switching MCA/list, and batching errors" ([`security/src/whir/hiding.rs`](https://github.com/Plonky3/Plonky3/blob/0d803737b681774186cd283b1fd2d8e493655c82/security/src/whir/hiding.rs#L376-L381)). So Plonky3's protocol has no complete proven figure at any setting, and a larger field cannot change that.

**Where 2^146 comes from.** Take Goldilocks³ at 2^16, rate 1/4, 128 bits and mask rate 1/32. Plonky3's combination error is the product of one list per mask group, divided by |F|: 191 − 146.0 = 45 bits.

`HidingWhirPcs` gives each kind of mask its own Reed–Solomon code:
- the sumcheck masks: message `ell_zk`;
- one code per code switch: message r_j + t_ood,j.

The base case then combines six components:
- the last oracle, RS[4096, 16 + 37] paired with its fresh copy: 18.6 bits;
- three sumcheck mask groups, each RS[2048, 3 + 55] with 4 masks and their fresh masks: 31.4 bits each, by Lemma 3.13;
- two code-switch masks with their fresh masks, RS[8192, 116 + 55] and RS[4096, 45 + 55]: 16.6 bits each.

Plonky3 multiplies one list per group ([`hiding.rs#L532`](https://github.com/Plonky3/Plonky3/blob/0d803737b681774186cd283b1fd2d8e493655c82/security/src/whir/hiding.rs#L532-L536)).

The reviewer asked three things about this.
- **Is it `ell_zk`?** No. Plonky3 sizes every mask domain as the next power of two above message plus spot checks, times the inverse mask rate ([`config.rs#L340`](https://github.com/Plonky3/Plonky3/blob/0d803737b681774186cd283b1fd2d8e493655c82/whir/src/pcs/zk/config.rs#L340-L360)). At the dyadic dimension Plonky3 analyses, every mask code's rate is therefore the mask rate, whatever `ell_zk` is. The product is 146.0 bits at `ell_zk` 3, 4 and 16 alike, and `results/plonky3.json` shows the same at every setting.
- **Is it the mask rate?** Yes. A list in the Johnson regime holds 10/ρ words, so each lane costs log₂ 10 plus the mask rate's log in bits, and there are six groups. That is why the table above improves from 1/64 towards 1/2.
- **Does Plonky3 lack a theorem the paper gives?** Yes. Plonky3's protocol is not the one 2026/391 analyses. Theorem 10.2 puts every mask into one code C_zk, with ℓzk ≥ max r_i (PDF p.62). Its base case (Lemma 7.4, p.45) then pays |Λ(C^≡2)|·|Λ(C_zk^≡2n)|/|F|. Lemma 3.13 bounds the second list independently of the number of masks. With codes of different lengths no single interleaving exists, so Plonky3 is left with a product. On the same schedule, the paper's lists come to 52.8 bits against 146.0, and its base-case term is **138.2 bits against Plonky3's 45.0**.

So the proven bits below come from the paper's theorem, cited, for the paper's protocol. They do not apply to `HidingWhirPcs` as implemented.

### What 2026/391 requires of `ell_zk` and the mask rate

**Zero-knowledge (Theorem 10.2, p.63).** It requires all of the following:
- char(F) ≠ 2 and ℓzk ≥ 2;
- each oracle's code t_i-query zero-knowledge;
- C_zk t_zk-query zero-knowledge;
- each out-of-domain zero-evader (ℓzk − r_i)-private.

Prop. 3.19 (p.30): RS with randomness r ≥ t is t-query perfectly zero-knowledge. Lemma 9.3 (p.51): r ≥ t_ood makes the zero-evader private. So ℓzk ≥ r_i + t_ood,i for every oracle, where r_i is at least that oracle's query count. Here that is 35–122 elements, not 3–4.

**Soundness.** The theorem lists its terms on p.63; they are evaluated below. ℓzk enters them twice:
- each sumcheck round pays a factor ℓzk (Theorem 6.2, p.37);
- C_zk's list grows as its rate rises.

The mask rate is free. The theorem requires only that C_zk be a code with a zero-knowledge encoding.

**Why 16 and 1/32.** No proof requires them. §2.7 (p.22) fixes C_zk only asymptotically. For the WHIR-like Theorem 2 it takes messages of size O(λ) and rate 1/log λ. For λ = 128 that is a message of order 128 and a rate near 1/7. Plonky3's benchmark cites §2.7 for 16 and 1/32 ([`whir/benches/zk_overhead.rs`](https://github.com/Plonky3/Plonky3/blob/0d803737b681774186cd283b1fd2d8e493655c82/whir/benches/zk_overhead.rs#L137-L141)), but neither number appears there. Plonky3's floor of `ell_zk` ≥ 3 is its own: the sumcheck round polynomials have degree 2.

### Theorem 10.2 with one mask code: proven bits

Best union bound after retuning, in bits (over sizes and rates; `results/paper.json`):

| Field | Profile | mask 1/2 | mask 1/4 | mask 1/8 | mask 1/16 | mask 1/32 | mask 1/64 |
|---|---|---:|---:|---:|---:|---:|---:|
| KoalaBear⁵ | 100 | 102.3 | 102.1 | 94.7 | 90.5 | 82.8 | 74.4 |
| KoalaBear⁵ | 128 | 110.3 | 106.1 | 105.5 | 92.9 | 88.5 | 72.3 |
| KoalaBear⁶ † | 100 | 104.9 | 104.7 | 103.7 | 103.2 | 102.3 | 102.3 |
| KoalaBear⁶ † | 128 | 130.8 | 130.2 | 130.4 | 123.9 | 119.5 | 103.3 |
| Goldilocks³ | 100 | 105.0 | 105.0 | 103.9 | 103.8 | 102.9 | 102.8 |
| Goldilocks³ | 128 | 130.9 | 131.0 | 130.9 | 129.2 | 125.4 | 109.3 |
| P191 † | 100 | 105.0 | 105.0 | 104.3 | 103.7 | 102.7 | 102.7 |
| P191 † | 128 | 130.9 | 130.9 | 130.9 | 128.5 | 124.4 | 108.3 |
| KoalaBear⁸ | 100 | 105.8 | 105.8 | 105.8 | 105.8 | 105.8 | 105.7 |
| KoalaBear⁸ | 128 | 134.4 | 134.4 | 132.9 | 132.7 | 132.5 | 132.4 |

**What changes the bound.**
- **As scheduled**, the bound is low: −186 to 126 bits. In 841 of 930 schedules the weakest term is a later code switch's single out-of-domain sample, which is squared against the interleaved lists.
- **Two or three out-of-domain samples per switch** clear that term by a wide margin. Four were needed in two schedules, and one sample still sufficed at some first switches.
- **What then binds** is a sumcheck round's list term, F − log₂ ℓzk − |Λ(C^≡2^(k−h+1))| − |Λ(C_zk^≡N)| (Theorem 6.2, p.37), once 24 bits of grinding are spent on it. Every schedule that misses its target misses on that term.
- **KoalaBear⁵.** At 154 bits it hits this wall: 110.3 is its best at the `128` profile.
- **The roughly 190-bit fields** clear 128 at mask rates 1/2–1/8. Goldilocks³ and P191 also clear it at 1/16.
- **Larger witnesses.** At 2^20 and 2^22 the schedule gains a fourth stage, and that stage's first sumcheck round binds. Only KoalaBear⁸ still reaches 128 there.

### Smallest proven proof and its gas

The smallest one-mask-code proof reaching the profile under Theorem 10.2. Each cell gives the estimated calldata, then the floor gas estimated by pricing every byte as non-zero:

| Field | Profile | 2^16 | 2^18 | 2^20 | 2^22 |
|---|---|---:|---:|---:|---:|
| KoalaBear⁵ | 100 | 278 KB, 11.1M (rate 1/4, mask 1/4) | 283 KB, 11.3M (rate 1/4, mask 1/4) | not reached | not reached |
| KoalaBear⁵ | 128 | not reached | not reached | not reached | not reached |
| KoalaBear⁶ † | 100 | 197 KB, 7.9M (rate 1/8, mask 1/32) | 214 KB, 8.6M (rate 1/16, mask 1/8) | 416 KB, 16.7M (rate 1/4, mask 1/4) | not reached |
| KoalaBear⁶ † | 128 | 344 KB, 13.8M (rate 1/4, mask 1/8) | 351 KB, 14.1M (rate 1/4, mask 1/8) | not reached | not reached |
| Goldilocks³ | 100 | 190 KB, 7.6M (rate 1/8, mask 1/64) | 205 KB, 8.2M (rate 1/8, mask 1/32) | 420 KB, 16.8M (rate 1/4, mask 1/4) | not reached |
| Goldilocks³ | 128 | 322 KB, 12.9M (rate 1/4, mask 1/16) | 359 KB, 14.4M (rate 1/4, mask 1/8) | not reached | not reached |
| P191 † | 100 | 205 KB, 8.2M (rate 1/16, mask 1/16) | 230 KB, 9.2M (rate 1/16, mask 1/8) | 451 KB, 18.1M (rate 1/4, mask 1/4) | not reached |
| P191 † | 128 | 358 KB, 14.3M (rate 1/4, mask 1/16) | 395 KB, 15.8M (rate 1/4, mask 1/8) | not reached | not reached |
| KoalaBear⁸ | 100 | 185 KB, 7.4M (rate 1/32, mask 1/64) | 194 KB, 7.8M (rate 1/32, mask 1/64) | 281 KB, 11.3M (rate 1/16, mask 1/32) | 318 KB, 12.8M (rate 1/8, mask 1/32) |
| KoalaBear⁸ | 128 | 240 KB, 9.6M (rate 1/32, mask 1/64) | 262 KB, 10.5M (rate 1/16, mask 1/64) | 458 KB, 18.3M (rate 1/4, mask 1/64) | 563 KB, 22.5M (rate 1/4, mask 1/8) |

**The fields.**
- **Goldilocks³** reaches 128 proven bits without KoalaBear⁵'s grinding wall. So do the two projected fields, KoalaBear⁶ and P191.
- **Their cost** is the largest proofs for 128 bits: 322–358 KB at 2^16. They need dense masks (1/8–1/16) and a rate of 1/4 to keep the sumcheck lists small.
- **KoalaBear⁸** is the cheapest at both profiles, and the only field that reaches 128 at 2^20–2^22. Its 247 bits pay for sparse masks (1/64) and a rate of 1/32.
- **P191** costs more than Goldilocks³ at equal bits. It has no smaller base field, so the first oracle's rows are opened as 24-byte elements where Goldilocks³ opens 8-byte ones. Each salt is also 24 bytes, where Goldilocks³'s is 16.

**Measured on Monad: the calldata floor of Plonky3's smallest hiding proofs.** These proofs have no proven bound. They are measured to check the gas model. 20 proofs each (`results/onchain.json`):

| Field | Size | Profile | Rate, masks | Calldata (bytes) | Charged gas | Spread | 21,000 + 40/byte |
|---|---|---|---|---:|---:|---:|---:|
| KoalaBear⁵ | 2^16 | 100 | 1/32, ell_zk 4, mask 1/64 | 153,808–158,256 | 6,153,580–6,329,880 | 176,300 | 6,351,240 |
| KoalaBear⁵ | 2^22 | 100 | 1/32, ell_zk 4, mask 1/64 | 226,132–231,796 | 9,037,900–9,262,750 | 224,850 | 9,292,840 |
| KoalaBear⁵ | 2^16 | 128 | 1/32, ell_zk 3, mask 1/64 | 202,680–207,544 | 8,102,010–8,296,150 | 194,140 | 8,322,760 |
| KoalaBear⁵ | 2^22 | 128 | 1/4, ell_zk 3, mask 1/64 | 336,668–341,692 | 13,447,700–13,647,250 | 199,550 | 13,688,680 |
| Goldilocks³ | 2^16 | 100 | 1/32, ell_zk 3, mask 1/64 | 162,928–167,792 | 6,517,780–6,712,220 | 194,440 | 6,732,680 |
| Goldilocks³ | 2^22 | 100 | 1/32, ell_zk 4, mask 1/64 | 233,776–238,768 | 9,344,230–9,542,230 | 198,000 | 9,571,720 |
| Goldilocks³ | 2^16 | 128 | 1/32, ell_zk 3, mask 1/64 | 210,312–215,272 | 8,408,220–8,606,120 | 197,900 | 8,631,880 |
| Goldilocks³ | 2^22 | 128 | 1/32, ell_zk 3, mask 1/64 | 299,224–304,120 | 11,955,820–12,148,510 | 192,690 | 12,185,800 |
| KoalaBear⁸ | 2^16 | 100 | 1/32, ell_zk 3, mask 1/64 | 181,564–184,892 | 7,259,980–7,392,830 | 132,850 | 7,416,680 |
| KoalaBear⁸ | 2^22 | 100 | 1/32, ell_zk 3, mask 1/64 | 259,144–262,344 | 10,352,860–10,479,360 | 126,500 | 10,514,760 |
| KoalaBear⁸ | 2^16 | 128 | 1/32, ell_zk 3, mask 1/64 | 232,584–238,472 | 9,294,570–9,529,220 | 234,650 | 9,559,880 |
| KoalaBear⁸ | 2^22 | 128 | 1/32, ell_zk 4, mask 1/64 | 330,980–336,132 | 13,217,390–13,422,960 | 205,570 | 13,466,280 |

**What the measurements show.**
- **The floor binds.** With a contract that stops at once, the floor binds in every transaction.
- **The all-non-zero price is an upper bound.** It sits 0.30–0.34% above the measured charge, because 0.42–0.47% of the bytes are zero.
- **Pruning moves the cost.** Proofs of one configuration differ by up to 6 KB, so the gas spread is 127k–235k.
- **Even these unproven proofs miss Quantum Pools.** They are at least 154 KB at 2^16, against ≤100 KB.

**What the floor leaves out.** A verifier's charge is the larger of two figures:
- the floor;
- standard calldata gas (4/16 per byte, about 40% of the floor) plus execution.

Execution of up to about 24 gas per proof byte therefore costs nothing extra ([experiment 01](../01-monad-cost-model/)). For a 190 KB proof that is about 4.6M. A hiding verifier must do more work than a plain one:
- check every mask opening;
- evaluate the mask code's encoding at every spot check, which can be batched across masks;
- run more sumcheck rounds.

Experiment 03's plain verifier at 2^16 already executes for 1.54M on a 37 KB proof. Whether the floor still binds is not known.

### Masked interleaved Reed–Solomon WHIR (ProveKit, `whir`, `zook`)

All pinned and read in place, not copied:
- [worldfnd/whir](https://github.com/worldfnd/whir) at [`d2b1652`](https://github.com/worldfnd/whir/tree/d2b16529d0a4fad4f53d088281e9062898d35f5b) (MIT/Apache-2.0);
- [worldfnd/provekit](https://github.com/worldfnd/provekit) at [`893f6d5`](https://github.com/worldfnd/provekit/tree/893f6d5866d52124e12c4a90a71c0f4d625f083b).

**`whir_zk`, the masked-polynomial design.**
- **The design.** The witness f is committed as f̂(x, y) = f(x) + y·msk(x), beside a random blinding polynomial g, and opened with plain WHIR on ρ·f̂ + g. ProveKit's design note (`playground/sage/fri-and-friends/Zero Knowledge for WHIR.md`) describes it, and `src/protocols/whir_zk` implements it.
- **Its zero-knowledge has no proof.** The note claims zero-knowledge "in the bounded query model" with no theorem and no proof.
- **How the masks are sized.** The blinding size is the smallest 2^ℓ above a leakage count, q_ub = k1·q(δ1) + k2·q(δ2) + (d+1)·μ + T1 + T2. The code calls this a "doc formula" (`whir_zk/mod.rs`, `compute_num_blinding_variables`). That rule is presumably the source of the "about 2,048 mask elements" figure. The figure itself was not found in any source, and it depends on the query counts.
- **Its soundness rests on plain WHIR's,** applied to ρ·f̂ + g. That argument is in the note, not in a paper.

**`zook`.**
- **What it implements.** Its modules cite 2026/391's Construction 9.7 (the zero-knowledge code switch), Lemma 6.5 (the zero-knowledge sumcheck) and Construction 7.2 (the base case). It asserts Theorem 10.2's conditions (`code_switch.rs`): ℓzk ≥ r ("Theorem 9.6") and ℓzk − r ≥ t_ood. So `zook` is the one-mask-code protocol analysed above, and its soundness is 2026/391's.
- **Where it departs.** It puts all masks in one shared Merkle tree. On the zero-knowledge of that, its own documentation says "Assumed: the shared-tree variant preserves the ZK bound", citing a "parameter derivation document" that was not found (`mask_proximity.rs`).

**ProveKit.**
- **The witness** is committed with `zook`.
- **Spartan's sumcheck** is masked by a separate WHIR commitment to a blinding polynomial g of 4·m₀ coefficients.
- **It is not fully zero-knowledge.** Its own documentation says a hiding commitment "is not full proof ZK — the alpha, public-input, and challenge evaluations are still sent in the clear" (`provekit/common/src/whir_r1cs.rs`).
- **Its field.** ProveKit proves over BN254's scalar field ([roadmap, 08](../../docs/roadmap.md)), which [charter decision 11](../../docs/charter.md#decisions) drops.

**So nothing smaller is proven.** The masked-polynomial design has no proof of zero-knowledge. The construction that has one is the one-mask-code protocol, whose sizes are estimated above. Its code exists in `zook`, which a follow-up could measure directly instead of estimating.

## Security

For the paper's protocol at the headline configurations. Plonky3's `HidingWhirPcs` has no complete proven figure (see above).

1. **Field.**
   - KoalaBear⁵: X^5 + X^2 − 1, |EF| ≈ 2^155; the terms use log₂|F| = 154.
   - KoalaBear⁸: Plonky3's binomial octic, 247.
   - Goldilocks³: X^3 − X − 1, 191.
   - KoalaBear⁶†: X^6 − X − 18, 185.
   - P191†: prime, 190.
2. **Error terms.** These are every round-by-round error of Theorem 10.2 (p.63), as `bounds.paper_terms` lists them:
   - each stage's sumcheck combination and rounds;
   - each code switch's out-of-domain, query and batching terms;
   - the base case's combination and spot checks.

   Goldilocks³ at 2^16, rate 1/8, mask 1/64, `100` profile has mask code RS[8192, 60 + 36] and per-oracle randomness 58, 29, 23. Its terms are listed below. The union bound is 102.0 bits. Every term clears the target by at least 4.9 bits, and grinding is spent on 13 of 23 terms.

   | Term | Bits before grinding | Grinding | Bits |
   |---|---:|---:|---:|
   | stage 0: sumcheck combination | 136.1 | 0 | 136.1 |
   | stage 0: sumcheck rounds 1–4 | 130.2–133.5 | 0 | 130.2–133.5 |
   | switch 0: out-of-domain (2 samples) | 248.2 | 0 | 248.2 |
   | switch 0: 58 queries | 82.3 | 24 | 106.3 |
   | switch 0: batching | 91.0 | 24 | 115.0 |
   | stage 1: sumcheck combination | 97.0 | 9 | 106.0 |
   | stage 1: sumcheck rounds 1–4 | 91.0–118.3 | 0–14 | 105.0–118.3 |
   | switch 1: out-of-domain (2 samples) | 235.5 | 0 | 235.5 |
   | switch 1: 29 queries | 82.7 | 23 | 105.7 |
   | switch 1: batching | 81.9 | 24 | 105.9 |
   | stage 2: sumcheck combination | 86.8 | 19 | 105.8 |
   | stage 2: sumcheck rounds 1–4 | 80.9–114.6 | 0–24 | 104.9–114.6 |
   | base: combination | 120.5 | 0 | 120.5 |
   | base: spot checks (23 source, 36 mask) | 87.1 | 24 | 111.1 |

   **Fiat–Shamir figure.** With 256-bit digests, a union bound of at least 100 or 128 bits gives at least 100.0 and 127.3 bits after compilation, as `docs/security.md` reads the BCS bound.
3. **Digests.** Keccak-256, 32 bytes, for every tree and the sponge.
4. **Grinding.** Up to 24 bits before each challenge whose terms need it: 13 of 23 terms in the example above. Some of these challenges, such as the sumcheck combination challenges, have no grinding step in Plonky3's hiding prover (see [judgement calls](#judgement-calls)). The client cost was not measured.
5. **Quantum soundness.** The bound is CMS19's t²·ε + t³/2^d, with constants taken as 1. Each term's z grinding bits count as z/2, per `docs/security.md` items 4–5 (`bounds.quantum_bits`). At the headline configurations this gives 44–47 quantum bits at the `100` profile and 58–60 at `128`, against a digest cap near 85.
6. **Zero-knowledge.**
   - **The mechanism** is 2026/391's honest-verifier zero-knowledge IOP: masked sumchecks, a zero-knowledge code switch and a masked base case. It is compiled with Fiat–Shamir over salted Merkle leaves.
   - **The IOP is perfectly zero-knowledge** for Reed–Solomon codes when every code's randomness covers its queries (Prop. 3.19, p.30). Theorem 10.2's error is then 0.
   - **The salt.** Each leaf carries a salt of the fewest base elements reaching 128 bits: 5 KoalaBear elements (155 bits), 2 Goldilocks elements (128) and 1 P191 element (191). BCS16 uses 2λ-bit salts, 256 bits here. Experiment 03 records this in [docs/claims.md](../../docs/claims.md).
   - **The randomness.** The prover draws its masks and salts from ChaCha12 (`StdRng`), keyed with 32 bytes from `/dev/urandom` for every proof.
7. **Canonical encodings.** Not tested: there is no verifier.
8. **Assumptions.**
   - Keccak-256 is modelled as a random oracle.
   - Reed–Solomon list decoding and MCA hold in the Johnson regime, as proven (DKT26) and as Plonky3 bounds them.
   - 2026/391's theorems are taken as stated, in a complete preprint ([charter decision 9](../../docs/charter.md#decisions)).

## Judgement calls

- **Exact rates.** Plonky3 analyses each code at the next power-of-two dimension. The paper's codes are Reed–Solomon codes of any dimension, so the paper analysis uses the exact message plus randomness. The tests reproduce Plonky3's figures at the dyadic dimension.
- **Grinding before any challenge.** Retuning credits up to 24 bits before every sumcheck combination, sumcheck round and batching challenge whose terms fall short (ethSTARK Theorem 6, [docs/claims.md](../../docs/claims.md)). A protocol built this way needs grinding steps that Plonky3's hiding prover does not have.
- **The union bound.** The figure is the union bound over all terms, as in experiment 03. Read strictly round by round, each schedule's weakest term is higher: by 0.3–2.9 bits for the measured fields' schedules that reach their profile.
- **Plonky3's schedule, adjusted.** Only out-of-domain samples, queries and grinding change. A schedule designed for the one-mask-code protocol, with other rates, folding or base-case queries, might do better, especially at 2^20–2^22. At those sizes the fourth stage's first sumcheck round, or the base case's 16 source queries, bind.
- **Projections.** KoalaBear⁶ and P191 reuse KoalaBear⁸'s and Goldilocks³'s schedules. A schedule built for 185 or 190 bits would choose its own query counts.
- **Mask count.** The interleaving width of C_zk at each round is counted conservatively, as every mask sent so far. Lemma 3.13 makes the list independent of it. The MCA term grows by log₂ of it, a few bits.

## Not measured

- **Execution gas.** No EVM verifier exists for either protocol, so all gas figures are calldata floors. Those of Plonky3's proofs are measured; those of the paper's protocol are estimated.
- **The paper's protocol.** Plonky3 does not implement it, and its sizes are estimates built on Plonky3's measured proofs. `zook` implements it, and was not run.
- **Prover time and grinding cost.** Not recorded. Plonky3's protocol has no proven bound, and the paper's misses Quantum Pools on size alone, so timing would not change the verdict.
- **Mutation and non-canonical checks.** These need a verifier.
- **Result records.** None are written. No candidate here has a verifier on Monad, so a record would not qualify, and the comparison table is unchanged.

## Reproduce

```bash
./run.sh                   # build, sweep, analyse, on-chain floor, tables
STEPS="analyse tables" ./run.sh
```

The sweep writes `results/raw/sweep.jsonl`, which is not committed. `analyse.py` reduces it to `results/plonky3.json` (Plonky3's protocol: measured calldata and Plonky3's reports) and `results/paper.json` (Theorem 10.2, retuning and size estimates). `onchain.py` writes `results/onchain.json`. `python3 -I scripts/analyse.py --tables` prints the tables above.
