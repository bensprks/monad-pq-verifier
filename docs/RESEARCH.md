# Architecture Research & Design Rationale

This document summarizes the benchmarking and audit experiments used to select the verifier architecture for Monad: experiments 01–11 (archived at git tag [`research-archive`](https://github.com/bensprks/monad-pq-verifier/tree/research-archive)), and experiment 12 (LeanZK, §6, archived at git tag [`research-archive-exp12`](https://github.com/bensprks/monad-pq-verifier/tree/research-archive-exp12/research/lean-zk)), which shrinks the selected stack's proofs and verification gas.

---

## 1. Selection Criteria

- **Transparent & post-quantum:** Hash-based commitments only; no trusted setup, no pairings, no elliptic curves (BN254/BN256 and BLS12-381 are excluded).
- **Full zero-knowledge:** Statistical or perfect hiding of the full witness.
- **Proven soundness only:** Published proofs in the Johnson / unique-decoding regime (`DKT26`, `BCHKS25`, `BCGM26`). Disproven capacity conjectures and ethSTARK heuristics are excluded.
- **Keccak-256 native:** Keccak-256 for Merkle commitments, Fiat–Shamir transcripts, and long-lived application state (avoiding algebraic-hash assumptions like Poseidon2 on notes and state trees).
- **Client-side proving:** ≤10 s in a browser (Web Workers + WASM SIMD) on an M3-class laptop, ≤4 GB RAM. Experiment 12 (§6) also swept a relaxed 15 s desktop WASM cap and measured 2.5–3.3 GiB peak WASM RAM for the gas-cheapest LeanZK configs (desktop-viable, but streaming/chunked LDE proving is still needed for mobile browsers).
- **Monad-native verification:** Works on Monad today (`MonadTen`), within the 30M tx gas cap, 128 KiB contract limit, and EIP-7623 calldata floor.

---

## 2. Monad Cost Model (Experiment 01)

Verified against `category-labs/monad` (`616b743`) and `anvil --network monad` (`MonadTen`):

| Parameter | Monad | Ethereum (Osaka) | Verifier Design Consequence |
|---|---:|---:|---|
| Calldata floor (EIP-7623) | **10 / 40 gas/byte** | 10 / 40 (EIP-7976 64/64 planned) | Proof size is first-order: 100 KB nonzero = **4.12M gas floor**; first ~2.46M execution is hidden under it. MIP-15 declined EIP-7976. |
| Billing model | **Charges `gas_limit`** | Charges `gas_used` | Verification gas must be tightly bounded across proofs so wallets don't waste 20–30% on padding. |
| Contract code limit | **128 KiB** (28.4M deploy) | 24 KiB | Deploy the entire verifier + precomputed domain tables in **one monolithic contract** (no 10,100-gas cold `DELEGATECALL`s). |
| Memory expansion | **words / 2**, 8 MiB cap (1 MiB = 16k gas) | Quadratic (1 MiB = 2.2M gas) | Flat memory scratchpads for Merkle multiproof deduplication and folding are nearly free. |
| Storage pages (MIP-8) | **8,100 cold / 100 warm** per 128-slot page | 2,100 / 100 per slot | Pack application state (e.g. 4-ary Keccak pool frontier + root ring buffer) into one contiguous 128-slot page. |
| Pairing precompiles | **5× repriced** (ecMul, ecPairing) | 1× | Groth16 / pairing wrappers are structurally penalized even before PQ concerns. |
| Per-tx gas cap | **30M** | 16.78M (EIP-7825) | Comfortable headroom for monolithic deploys and complex proofs. |

---

## 3. Alternatives Evaluated & Why Each Was Eliminated

> **Note:** The figures for the chosen design below are Experiment 10 estimates. The verifier as built measures 79–103 KB and 6.7–8.7M gas for the opening shape in the README's [Results](../README.md#results) (2^13 rows, 96 trace + 20 quotient columns). For experiment 10's two Keccak AIR designs, experiment 12 (§6) measured 132–180 KB and 8.9–12.5M gas with `HidingFriPcs`, and 87–115 KB and 5.9–8.0M gas with the LeanZK layout.

| Candidate | Experiment(s) | Measured / Audited Result | Verdict |
|---|---|---|---|
| **Plonky3 `HidingFriPcs` over `KoalaBear⁵` + Keccak-256** | 02, 04, 10 | **Chosen.** Full statistical ZK, proven Johnson-regime soundness, **105–117 KB / ~6.6–9.1M gas** at 100 proven bits and **137–152 KB / ~10.3–11.7M gas** at 128 proven bits (with fold grinding) on a narrow Keccak AIR; <1–8 s in browser. | **Selected** |
| **Plonky3 `HidingWhirPcs` (ePrint 2026/391)** | 03, 11 | Plain WHIR is fast/small on Monad (2.2–7.1M gas), *but* adding proven full ZK breaks the budget: Plonky3's implementation has no complete proven bound (`0–8` bits on `KoalaBear⁵`), smaller masks (`ell_zk = 3–4`, rate 1/2–1/4) make proofs **1.35–2.6× larger**, and even Theorem 10.2's tighter one-mask-code protocol lands at **≥240 KB (9.6M floor)** at `2^16` and **458–563 KB (18–22M floor)** at `2^21`. | **Dropped for v1** *(revisit if `leanPCS` solves compact ZK)* |
| **Binary fields & Flock (`GF(2^192)` + Monad LUTs)** | 02, 04, 07 | Flock proved 20 chained Keccak perms in 98 KB / 0.96 s without ZK, *but*: (1) `GF(2^192)` mul with Monad memory LUTs still costs **1,717 gas** (3,224 tower) because lookup opcodes—not memory—dominate; (2) Flock's linear-time verifier costs **12.1B gas** and needs >64 MiB RAM (>8 MiB cap); (3) **no proven ZK binary-field PCS exists** (`ePrint 2026/391` fails in char 2; Binius64 is 96-bit & non-succinct). | **Dropped for v1** *(CLMUL precompile candidate only if a succinct ZK binary PCS emerges)* |
| **SmallWood+ (ePrint 2026/2880)** | 06 | Longfellow-style verifier evaluates circuit wiring in `GF(2^128)` → **≥120M gas** wiring floor for 20 Keccak perms (≥43M for 1 SHA-256). No public code, no Solidity verifier, no QROM analysis. | **Killed** |
| **Large prime fields (`P191`, `BN254 Fr`)** | 02, 04, 11 | `MULMOD` multiplies for **21 gas** (33× cheaper than `KoalaBear⁵`), *but* sending one 24 B `P191` element at Monad's 40/B calldata floor costs **957 gas** (46× its multiply cost!), blowing up first-round leaf bytes vs 4 B `KoalaBear`. `BN254 Fr` is also dropped to avoid any association with the deprecated BN254 curve. | **Dropped** |
| **ProveKit (Noir → R1CS → Spartan-WHIR)** | 04, 11 | **39.1 s** in browser WASM, 46.9 MB gzipped download, 2.4–3.8 GB RAM, 455–589 KB BN254 proofs (18–23M floor), `mavros` C-VM is native-only, and **not full ZK** (`Az(r), Bz(r), Cz(r)` sent in the clear). | **Dropped** |
| **Upstream `spartan-whir` & `reilabs/keccacheck`** | 04 | `spartan-whir`: Poseidon2-only at `14d6da4`, caps at 119 bits, full-ZK blows up 8× to **884 KB**. `keccacheck`: **unsound** at `ec20ea4` (unmodified verifier accepted a forged proof), non-ZK, 1.25 MB inner proof. | **Dropped** |

---

## 4. Key Insights That Shaped the Chosen Stack

1. **Monad's calldata floor (40/B) and 128 KiB code limit matter far more than `MULMOD` or LUTs.** Counterintuitively, neither cheap 256-bit `MULMOD` nor cheap linear memory rescued large primes or binary fields—calldata bytes dominated. The real Monad wins are a **single monolithic Yul verifier** (no 24 KiB split), **binary internal Merkle trees** (10–15% cheaper than 4-ary inside proofs due to sibling bytes), **small final polynomials (`4–8`)**, **packed raw calldata**, and **tight gas variance**.
2. **`KoalaBear⁵` (`X^5 + X^2 - 1`) covers both 100-bit and 128-bit profiles with one verifier.** Experiment 10 showed that enabling Plonky3's fold-round grinding lets `KoalaBear⁵` reach both 100 and 128 proven bits in the Johnson regime—eliminating the need to jump to `KoalaBear⁸` (which costs 3.6× more per multiply and 18–26% more proof bytes).
3. **Wide AIRs kill FRI proof size; narrow AIRs + 4-ary Keccak application trees fix it.** Plonky3's stock 2,633-column `KeccakAir` hit 1.63 MB only because every FRI query opens every column. Moving application Merkle trees to **4-ary Keccak-256** (`4 × 32 B = 128 B ≤ 136 B` sponge rate → 1 permutation/node, cutting withdrawal hashes 3.4× to ~20 permutations) and using a **narrow Keccak AIR (~80–155 columns)** cuts hiding FRI by >10×.
4. **PCS-modular (`leanPCS`-ready) architecture.** Separating `IPcsVerifier` (opening verification) from `IStarkVerifier` (application constraints) lets multiple Monad applications share one verifier core today—and provides a clean upgrade lane if Ethereum/Monad standardize `leanPCS` (EIP-8288) or add a MIP-25 precompile later.

---

## 5. Explicit Security Model

| Property | Mechanism | Classical (Proven / Modeled) | Quantum (QROM) |
|---|---|---:|---:|
| **Proof Soundness (`HidingFriPcs`, `100` profile)** | Plonky3 `HidingFriPcs`, `KoalaBear⁵` (`\|F\| ≈ 2^155`), Johnson bound (`DKT26`/`BCHKS25`), Keccak-256 | ≥100 bits IOP (100.0 compiled) | ~50 bits (CMS19 Thm 8.6; `~2^50` sequential Keccak queries) |
| **Proof Soundness (`HidingFriPcs`, `128` profile)** | Same + fold-round grinding | ≥128 bits IOP (127.3 compiled) | ~64 bits (`~2^64` sequential Keccak queries) |
| **Proof Soundness (LeanZK, modeled `100`/`128` profiles)** | Plonky3 `p3-security` Johnson bound over proxy AIRs (unconstrained lookup stand-ins); outer `IStarkVerifier` must enforce `ood_pow_bits`, live LogUp constraints, and `Z_S` boundaries to inherit | Modeled ≥100 / ≥128 bits | Modeled ~50 / ~64 bits |
| **Zero-Knowledge (`HidingFriPcs`)** | 2× trace randomization, 5 random codewords, randomizer poly, 155-bit salted Keccak leaves, OS CSPRNG | Statistical HVZK + 256-bit preimage | **Post-quantum private** (statistical hiding; immune to "harvest now, decrypt later") |
| **Zero-Knowledge (LeanZK candidate, §6)** | Last `r_T = 2(Q + 2·ext)` trace rows random, `d` quotient chunks with telescoping masks (`r_q = 2(Q + ext)`), one randomizer `R` (`5 + Q + L + Q·Σ(a_r−1) ≤ n`), 155-bit salted Keccak leaves | **Candidate only** (not yet proved; formal joint-distribution HVZK simulator & external review pending) | Pending formal HVZK proof |
| **Long-Lived State** | Keccak-256 notes, nullifiers, and 4-ary Merkle trees | 128-bit collision / 256-bit preimage | ~85-bit collision / ~128-bit preimage |
| **Canonical Encodings** | Explicit `x < P` on every 4-byte field element, Merkle leaf, and PoW witness + exact `calldatasize()` check | Prevents transcript malleability | Same |

**Migration & safety model for immutable apps (e.g. Quantum Pools):** Because on-chain notes and nullifiers use plain Keccak-256, they are independent of the proving system. Immutable v1 pools can pair opt-in v2 migration with a per-epoch withdrawal cap and a one-way emergency `freezeToRecoveryOnly` circuit breaker (permanently disabling ZK withdrawals while leaving public depositor recovery open—zero admin steal capability).

---

## 6. Experiment 12: LeanZK

Experiment 10 found that Merkle digests are 62–69% of every hiding-FRI proof. Experiment 12 keeps Plonky3's FRI PCS, its proven soundness report and its Keccak-256 trees, and moves zero knowledge from `HidingFriPcs` into the STARK ([`LEANZK.md`](LEANZK.md)):

- the last `r_T` trace rows are random, instead of doubling the trace;
- `d` quotient chunks with telescoping masks, instead of `2·next_pow2(d)` chunks;
- one FRI mask `R` in the quotient tree, instead of `ext` random codewords per matrix and a separate randomizer tree;
- one salt per leaf.

LeanZK is kept out of `src/` as a documented research candidate until its formal HVZK simulator proof, external review, and end-to-end `IStarkVerifier` comparison are complete; `src/` on `main` ships the single canonical `HidingFriPcs` verifier (`21.9 KB`).

Archived Experiment 12 PCS verification comparison on `anvil --network monad` (`22,677 B` prototype verifier, 1 opening per config, seed 7; selected under a **projected** 15 s desktop WASM criterion). Each cell gives calldata and `gas_used`, with the change against `HidingFriPcs`:

| Design | Profile | `HidingFriPcs` | LeanZK |
|---|---|---:|---:|
| `keccak-air-reshaped` | 128 | 174.6 KB, 11.86M | **111.7 KB, 7.72M** (−35%) |
| `keccak-air-reshaped` | 100 | 131.9 KB, 8.88M | **86.6 KB, 5.87M** (−34%) |
| `zisk-narrow` | 128 | 179.6 KB, 12.53M | **115.2 KB, 8.04M** (−36%) |
| `zisk-narrow` | 100 | 149.6 KB, 10.22M | **88.4 KB, 6.08M** (−40%) |
| `state-floor` | 128 | 117.7 KB, 8.12M | **86.3 KB, 5.77M** (−29%) |
| `state-floor` | 100 | 89.5 KB, 6.15M | **64.7 KB, 4.29M** (−30%) |

On a cleaned-up `22,474 B` 32-byte prototype verifier, a 20-proof run of `keccak-air-reshaped` 100-bit LeanZK (`seeds 1..20`, `0%` headroom) measured `5.85M` max charged gas (`1.93%` charged-gas spread, `4.44M` max exec, `32/32` random calldata mutations rejected).

Key findings:

1. **The ZK layout, not FRI, was the overhead.** Under the modeled parameters, field and standard 32-byte Keccak-256, LeanZK proofs are 34–36% smaller at the smallest-proof frontier. PCS verification is 25–40% cheaper (33–40% on the two Keccak AIRs). Most of the saving comes from two steps:
   - dropping per-matrix random codewords and the separate randomizer tree: 17–24%;
   - not doubling the trace: another 12–20%.
2. **25-byte truncated digests were evaluated and rejected for production.** At the same FRI parameters they cut calldata by 13–17% but Monad gas by only 2–4%, while cutting classical collision resistance by `2^28×` (128 → 100 bits) and quantum BHT collision resistance from ~85 → ~67 bits on an offline, parallelizable attack ([`LEANZK.md` §5](LEANZK.md#5-truncated-25-byte-merkle-digests-evaluated-and-rejected-for-production)). Production keeps standard 32-byte Keccak-256.
3. **Execution sets Monad gas for these verifiers.** Execution is 76–85% of `gas_used`, and the EIP-7623 floor never binds.
   - Measured execution is 1.8–2.6× experiment 10's kernel count, which left out memory, control flow and transcript work. Experiment 10's absolute gas estimates (§3) were therefore low, but relative comparisons hold.
   - Smaller proofs, with large final polynomials and high rates, cost 9–28% more gas than the gas-cheapest picks.
4. **Prover budget & mobile RAM caveat.** The gas-cheapest LeanZK picks project 9.7–13.1 s on a 2.8× threaded desktop WASM runtime (extrapolated from EPYC V8 runs + projected grinding) and measure **2.45–3.29 GiB** of wasm32 memory (fits desktop wasm32's 4 GiB limit, but exceeds mobile browser per-tab RAM limits; chunked LDE proving is needed for phones).
5. **Open items.**
   - LeanZK's statistical ZK is not yet established: a complete formal HVZK simulator proof over the joint transcript distribution (including `q(x_k) → T(g·x_k)`, `r_q ≥ Q + ext`, `5 + Q + L + Q·Σ(a_r − 1) ≤ n`, and `α ∉ F_p`) and external review are pending.
   - The STARK-side changes (random rows, `Z_S`, masked quotient chunks, `ood_pow_bits` grinding, relocating `when_last_row()` off the `r_T + 1` skipped rows, and live LogUp constraints) belong to the outer `IStarkVerifier` and application AIR, not yet in this repo.
   - Sizes and prover costs come from proxy AIRs of each design's shape (Experiment 12's raw scripts/data are archived permanently at git tag [`research-archive-exp12`](https://github.com/bensprks/monad-pq-verifier/tree/research-archive-exp12/research/lean-zk)).

---

## 8. Experiment 14: GKR-Proved Keccak

Can GKR, made zero-knowledge the Libra way, prove Keccak-f more cheaply than the narrow AIR on FRI? Two uses are considered: (i) one proof of a withdrawal's 20 Keccak-f permutations, and (ii) batched or recursive aggregation. This was an audit first, with no prover built.

- **Measured:** execution gas of GKR verifier kernels on this repo's `KoalaBear5` and `KeccakSponge`.
- **Estimated:** proof size and Monad gas, from operation counts priced with those kernels. The committed part uses experiment 12's proof-size model, calibrated to its measured anchors.

Scripts and data are at git tag [`research-archive-exp14`](https://github.com/bensprks/monad-pq-verifier/tree/research-archive-exp14/research/gkr-keccak).

**Verdict.**

- **(i) Eliminated for the on-chain verifier.**
  - A verifier that commits only the inputs and runs GKR through all 24 rounds is estimated at 27–36M gas without zero knowledge, and 39–48M with Libra masking. That is 2.5–8× the measured AIR for the same layout and profile, and near or over the 30M tx cap.
  - The best hybrid commits every round's state and proves only the rounds by GKR. Without ZK it saves at most 8–13% against the measured `HidingFriPcs` AIR. With Libra masking it ties or loses to that AIR at 100 bits, and saves at most 7% at 128 bits. It costs more than the LeanZK-layout AIR in every case.
  - Every figure leaves out costs that would favor the AIR, and no simulator proof covers the ZK composition.
- **(ii) A server-side prover technique, not a verifier change.** GKR suits the hash-heavy inner layers of an aggregator. The on-chain final proof stays a FRI proof.

### 8.1 What exists (sources)

| Source | Commit / version | What it is | Relevance |
|---|---|---|---|
| [`leanEthereum/leanVM`](https://github.com/leanEthereum/leanVM) | `ca09ce8` (2026-12-07) | Keccak GKR prover (`crates/stable_prover/keccak_gkr`, `crates/experimental_prover/keccak_gkr`), verifier (`crates/verifier/src/keccak.rs`) and spec (`doc/leanvm/body/c-keccak-gkr.tex`). The spec says it is based on Hashcaster 2 and packs permutations in groups of 16 by a reverse multiplication-friendly embedding. The field has been 128-bit since `cad2da9` (#751). PCS: WHIR/Ligerito over binary fields in the Johnson list-decoding regime. The introduction says leanVM is "not (yet) zk". | Binary field only: in characteristic 2, θ, ρ and π are linear. leanVM's earlier KoalaBear-era GKR proved Poseidon (`94ce7d5`, #81), not Keccak. |
| [`leanEthereum/leanVM-b`](https://github.com/leanEthereum/leanVM-b) | `b7f5ba6` (2026-09-12) | Its README says development moved to leanVM, which "now uses binary fields by default". | Superseded. |
| [`leanEthereum/leanPCS`](https://github.com/leanEthereum/leanPCS) | `3843207` (2026-11-23) | Draft EIP "leanPCS": transactions declare multilinear PCS claims that a recursive STARK aggregates. It requires EIP-8141 and EIP-8288, with gas priced using a `MULFIELD` opcode over GF(2^128). Version 1 is to be ZK-WHIR at rate 1/2, which the draft says is "not specified here yet". The README warns that the work is unfinished. | An Ethereum proposal; none of these EIPs or opcodes exist on Monad. |
| `leanEthereum/multilinear-toolkit`, `fiat-shamir`, `leanSig`, `leanvm-riscv` | `b7ceae6`, `493be07`, `c08a3ba`, `26a7b60` | Sumcheck library, transcript, signatures, an empty RISC-V workspace. | No Keccak GKR. |
| [`levs57/hashcaster2`](https://github.com/levs57/hashcaster2) | `f52c8ef` (2026-07-05) | Full 24-round Keccak GKR over GF(2^128). The README says commitments are not yet integrated, and gives about 220k permutations/s on the author's 32-core x86. | Prover only; no PCS, no ZK. |
| Plonky3 (pinned) | `0d80373` | `gkr/`: batched product-tree GKR. `multi-stark/src/fractional_gkr`: LogUp-GKR. `sumcheck/src/zk`: HVZK sumcheck (Construction 6.3 of ePrint 2026/391) with witness-free simulators. `whir/src/pcs/zk`: HVZK-WHIR. | No Keccak GKR. HVZK-WHIR's config notes that its mask budget does not cover the source-geometry or MCA/list terms (see §3 for the measured ZK-WHIR sizes). |
| [Stwo](https://github.com/starkware-libs/stwo) | `d5a6afa` | `crates/examples/src/xor/gkr_lookups/mle_eval.rs`: a multilinear-evaluation-at-a-point argument run as AIR constraints (ePrint [2023/1284](https://eprint.iacr.org/2023/1284) §5.1). | Turns GKR's multilinear input claims into univariate STARK constraints (§8.2). |
| [`reilabs/keccacheck`](https://github.com/reilabs/keccacheck) | `ec20ea4` | GKR-based Keccak prover (experiment 04). Its verifier accepted a proof it should reject. | Not counted as sound; details are not published here. |
| Libra, ePrint [2019/317](https://eprint.iacr.org/2019/317); Chiesa–Forbes–Spooner, [arXiv 1704.02086](https://arxiv.org/abs/1704.02086) | — | ZK-GKR with low-degree masks `Ṽ + Z·R` and a mask polynomial `g`; ZK sumcheck. | The masking costed in §8.2. |
| ePrint [2026/391](https://eprint.iacr.org/2026/391) (Chiesa, Fenzi, Weissenberg) | rev. 2026-11-16 | HVZK IOPPs for constrained interleaved codes: ZK sumcheck and ZK code switching. | Abstract only. |
| ePrint [2026/683](https://eprint.iacr.org/2026/683), VEIL (Dalal, Hemo, Rabinovich, Rothblum) | rev. 2026-04-13 | A ZK compiler for hash-based multilinear proof systems. The abstract gives 3% prover, 22% verifier and 12% proof-size overhead at a 2^29 trace, with a 31-bit prime proof of concept. | Abstract only. The abstract calls it "plausibly post-quantum". |
| ePrint [2026/2880](https://eprint.iacr.org/2026/2880), SmallWood+ | 2026-11-16 | Hiding multilinear extensions and ZK ring switching. The abstract gives 18 KB / 63 KB for 1 / 100 Keccak permutations. | Eliminated in §3 on wiring-evaluation gas. |
| ePrint [2025/118](https://eprint.iacr.org/2025/118) (Khovratovich, Rothblum, Soukhanov); ePrint [2026/1838](https://eprint.iacr.org/2026/1838) (Fenzi) | rev. 2025-12-11; 2026-09-09 | Fiat–Shamir attacks on GKR plus a multilinear PCS when the prover chooses the circuit, extended to generated R1CS. 2026/1838's mitigation: derive the first challenge from the generated statement. | Abstracts only (§8.3). |

Every ePrint row above is based on its abstract page only. The 2026/391, VEIL and SmallWood+ bodies still need a full read.

### 8.2 Deal-breakers

1. **A multilinear PCS with proven ZK and Keccak-256 Merkle trees.**
   - None is available at a usable size with a complete proven bound:
     - Plonky3's HVZK-WHIR budget is incomplete, and experiment 11 measured ≥240 KB for proven full ZK (§3);
     - leanVM's PCS is not ZK;
     - leanPCS version 1 is unspecified;
     - VEIL and 2026/391 were read only as abstracts.
   - **A GKR-Keccak verifier does not need one.** The Stwo-style evaluation argument proves the GKR's input claims as AIR constraints over the existing `HidingFriPcs` trace: an eq column and a running-sum column per evaluation point, in one extra tree. Estimated cost: about 0.9M gas.
   - The ZK of that composition has no proof: Libra masks, a `HidingFriPcs` trace and the evaluation argument together. As with LeanZK (§6), this fails the ZK criterion today.
2. **GKR layers on the EVM.**
   - Over `KoalaBear⁵`, Keccak's XOR becomes a product of ±1 values. Each round is then three layers:
     - column parities (a product of 5);
     - θ (degree 3);
     - χ (degree 3).
   - Measured kernels on this repo's libraries:
     - a `KoalaBear⁵` multiply costs 725 gas, a base-field multiply 266 and an add 116;
     - one sumcheck round of degree `d` costs 1,473 + 1,246·`d` gas: `d` coefficients from calldata, Keccak-256 transcript, Horner evaluation.
   - That gives 72 layers for 24 rounds, with sumcheck round degrees 6/4/4. Each round of GKR depth costs (estimate):
     - 4.46 KB;
     - 0.36M gas of sumchecks;
     - 0.53–0.78M gas to evaluate the wiring weights at each layer's point. ρ has 24 distinct rotation lags, and each rotated-eq factor takes a projected 12–24 multiplications.
   - Fusing θ and χ into one degree-9 layer is 1–11% worse.
   - Evaluating the weights over all 1,600 positions, as leanVM's verifier does, raises pure GKR's GKR part to about 137M gas.
   - Libra masking `Ṽ + Z·R` makes every factor degree 2 per variable. The round degrees become 11/7/7, which adds 74–75% to GKR bytes and 41–61% to GKR gas, before the commitment and openings of `g`.
   - leanVM's own layer, run in GF(2^128), is only 16.7 KB for 20 permutations. With a projected 763-gas EVM GF(2^128) multiply (scaled from experiment 02), its GKR part alone is 7.7–11.4M gas, or 32M with materialized weights. It has no ZK, and no proven-ZK binary-field PCS exists to pair it with (§3).
3. **Why committing fewer states does not pay.** Most of an FRI query's cost is fixed: Merkle paths, folding and DEEP quotients. With `HidingFriPcs` at 100 bits, committing 1.16 states per permutation instead of 24 still costs an estimated 5.3–5.6M gas, against 6.15M measured for `state-floor`.

### 8.3 Results (20 Keccak-f permutations, one proof)

Each cell gives calldata and charged gas. Measured rows are experiment 12's picks, selected under a **projected, relaxed 15 s** desktop WASM cap. Estimate ranges span:

- 12–24 multiplications per rotation lag;
- both anchors' measured/model calibration ratios (execution 1.9–2.4× the kernel model; calldata within 2%).

All rows use the 3-layer design.

| Design | Label | `HidingFriPcs` 100 | `HidingFriPcs` 128 | LeanZK 100 | LeanZK 128 |
|---|---|---:|---:|---:|---:|
| `keccak-air-reshaped` AIR | measured | 131.9 KB, 8.88M | 174.6 KB, 11.86M | 86.6 KB, 5.87M | 111.7 KB, 7.72M |
| `state-floor` (lower bound, not an AIR) | measured | 89.5 KB, 6.15M | 117.7 KB, 8.12M | 64.7 KB, 4.29M | 86.3 KB, 5.77M |
| Pure GKR (inputs committed), no ZK | estimate | 196 KB, 28.5–34.6M | 222 KB, 30.2–36.4M | 175 KB, 27.2–33.2M | 196 KB, 28.5–34.7M |
| Pure GKR, Libra masking degrees | estimate | 276 KB, 40.5–46.6M | 302 KB, 42.2–48.5M | 255 KB, 39.2–45.2M | 275 KB, 40.5–46.7M |
| Hybrid, GKR depth 3 (8 states committed), no ZK | estimate | 117 KB, 9.1–10.2M | 147 KB, 11.0–12.2M | 93 KB, 7.6–8.6M | 116 KB, 9.1–10.2M |
| Hybrid, GKR depth 1 (24 states committed), no ZK | estimate | 111 KB, 8.2–8.8M | 142 KB, 10.3–11.2M | 85 KB, 6.2–6.7M | 109 KB, 7.7–8.5M |
| Hybrid, GKR depth 1, Libra masking degrees | estimate | 115 KB, 8.9–9.5M | 147 KB, 11.0–11.8M | 90 KB, 6.8–7.3M | 113 KB, 8.4–9.1M |

Not counted in the estimates, all of which would raise them:

- the commitment and openings of Libra's mask polynomial;
- padding 20 instances to 32 and 25 lanes to 32;
- the constraints that build the eq columns.

Even with weight evaluation free, pure GKR's sumchecks and calldata (10.4M) plus its committed part (4.0–7.4M) exceed every measured AIR. Fiat–Shamir: the published attacks need a prover-chosen or program-generated circuit. Here Keccak-f is fixed by the verifier. A GKR-Keccak verifier would still absorb the circuit identity, inputs and outputs before the first challenge, the mitigation 2026/1838 proves.

### 8.4 Against the selection criteria (§1)

| Criterion | GKR-Keccak over `KoalaBear⁵` + `HidingFriPcs` (best hybrid) | leanVM Keccak GKR (GF(2^128)) |
|---|---|---|
| Transparent, post-quantum | Yes | Yes |
| Proven soundness | Sumcheck/GKR: proven (Schwartz–Zippel over `\|F\| ≈ 2^155`); FRI part inherits §5 | Proven, Johnson list-decoding regime (per its spec) |
| Full statistical ZK | **No:** the composition (Libra masks, `HidingFriPcs`, evaluation argument) has no simulator proof | **No:** "not (yet) zk" |
| Keccak-256 commitments only | Yes | Yes |
| Browser ≤10 s | Not measured (no prover built) | Not measured in a browser |
| Monad gas, incl. calldata | Estimate 8.9–9.5M (100) / 11.0–11.8M (128) with masking degrees vs 8.88M / 11.86M measured AIR; above LeanZK's 5.87M / 7.72M | Projection: GKR part 7.7–11.4M, plus a ZK GF(2^128) PCS that does not exist |

**(ii) Aggregation.** In a recursive aggregator, verifying the inner proofs' Keccak Merkle paths dominates the work, and GKR-Keccak (leanVM's binary design) is built for that. If each user's inner proof is zero-knowledge, the aggregation proof needs no ZK of its own. On-chain, one final proof is verified and its gas is shared across the batch. GKR changes the aggregator's throughput, not the Monad verifier. leanVM's on-chain path, the leanPCS draft, depends on EIP-8141, EIP-8288 and `MULFIELD`, none of which Monad has. Per-user aggregated gas was not estimated here.

**Open items.**

- Read the bodies of 2026/391 (revised 2026-11-16), VEIL and SmallWood+.
- The depth-1 hybrid commits about 38,700 cells per permutation at degree 2 (plus the evaluation columns), against 63,192 at degree 3, so it might prove faster. That is unmeasured. It matters only if browser proving becomes the binding limit **and** the ZK composition gets a proof.
