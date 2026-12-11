# Architecture Research & Design Rationale

This document summarizes the benchmarking and audit experiments used to select the verifier architecture for Monad: experiments 01–11 ([`research-archive`](https://github.com/bensprks/monad-pq-zk/tree/research-archive)), experiment 12 (LeanZK, §6, [`research-archive-exp12`](https://github.com/bensprks/monad-pq-zk/tree/research-archive-exp12/research/lean-zk)), experiment 13 (§7, [`research-archive-exp13`](https://github.com/bensprks/monad-pq-zk/tree/research-archive-exp13/research/exp13-keccak-air)), experiment 14 (§8, [`research-archive-exp14`](https://github.com/bensprks/monad-pq-zk/tree/research-archive-exp14/research/gkr-keccak)), experiment 15 (§9, [`research-archive-exp15`](https://github.com/bensprks/monad-pq-zk/tree/research-archive-exp15/research/exp15-browser-ram)), and experiments 16–25 (§§10–18, archived at tags `research-archive-exp16` through `research-archive-exp25`).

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
3. **Wide AIRs kill FRI proof size; narrow AIRs + 4-ary Keccak application trees fix it.** Plonky3's stock 2,633-column `KeccakAir` hit 1.63 MB only because every FRI query opens every column. Moving application Merkle trees to **4-ary Keccak-256** (`4 × 32 B = 128 B ≤ 136 B` sponge rate → 1 permutation/node, cutting withdrawal hashes 3.4× to ~20 permutations) and using a **narrow Keccak AIR**—Experiment 10's proxies assumed ~80–155 columns, while Experiment 13 (§7) built real 16-row narrow Keccak AIRs at **371–441 columns**—cuts hiding FRI proof size by **~7–12×** relative to the 1.63 MB baseline (**~2.3–2.9×** against `wide` `KeccakAir` on the same 20-permutation 4-ary workload) and brings verification well under Monad's 30M gas cap.
4. **PCS-modular (`leanPCS`-ready) architecture.** Separating `IPcsVerifier` (opening verification) from `IStarkVerifier` (application constraints) lets multiple Monad applications share one verifier core today—and provides a clean upgrade lane if Ethereum/Monad standardize `leanPCS` (EIP-8288) or add a MIP-25 precompile later.

---

## 5. Explicit Security Model

| Property | Mechanism | Classical (Proven / Modeled) | Quantum (QROM) |
|---|---|---:|---:|
| **Proof Soundness (`HidingFriPcs`, `100` profile)** | Plonky3 `HidingFriPcs`, `KoalaBear⁵` (`\|F\| ≈ 2^155`), Johnson bound (`DKT26`/`BCHKS25`), Keccak-256 | ≥100 bits IOP (100.0 compiled) | ~49–50 bits ([CMS19, Thm 8.6 & §8.5.1](https://eprint.iacr.org/2019/834.pdf)) |
| **Proof Soundness (`HidingFriPcs`, `128` profile)** | Same + fold-round grinding | ≥128 bits IOP (128.0 compiled; 131.5 uncapped RBR in `Rescue24Withdraw128Verifier`) | **64.46 bits concrete CMS19 floor** (`6·t²·ε_rbr + 24·t³/2²⁵⁶ ≤ 1`, Keccak BHT cap `83.74` bits) |
| **Proof Soundness (Rescue-24 withdrawal, `100` / `128`)** | Pinned 73-column AIR and Johnson-regime FRI bound, standard 32-byte Keccak-256 commitments and transcript | `100.98` bits (`Rescue24Withdraw100Verifier`) / **`128.0` bits** (`131.5` RBR, `Rescue24Withdraw128Verifier`) | `49.2` bits / **`64.46` bits** concrete CMS19 §8.5.1 floor |
| **Proof Soundness (LeanZK, modeled `100`/`128` profiles)** | Plonky3 `p3-security` Johnson bound over proxy AIRs (unconstrained lookup stand-ins); outer `IStarkVerifier` must enforce `ood_pow_bits`, live LogUp constraints, and `Z_S` boundaries to inherit | Modeled ≥100 / ≥128 bits | Modeled ~50 / ~64 bits |
| **Zero-Knowledge (`HidingFriPcs`, `SALT_ELEMS = 8`)** | 2× trace randomization, 5 random codewords, randomizer poly, **248-bit (32 B) salted Keccak leaves**, OS CSPRNG | Statistical HVZK (classical ROM; compiled salted-Merkle/FS proof still an open pre-audit item, §13) + 256-bit preimage | Salt-only QROM bound `q·√(N_leaves·P⁻⁸) ≈ q·2⁻¹¹²·⁸` (`< 2⁻⁴⁸` at `2⁶⁴` quantum queries; upgraded from `SALT_ELEMS = 5` / `~2⁶⁶·³` in Experiment 26, §19) |
| **Zero-Knowledge (LeanZK candidate, §6)** | Last `r_T = 2(Q + 2·ext)` trace rows random (`≥ 2(Q + ext)` required), `d` quotient chunks with telescoping masks (`r_q = 2(Q + ext) ≥ Q + ext`), one full-degree randomizer `R` (`α ∉ F_p`), 155-bit salted Keccak leaves | **Candidate only** (draft ROM proof archived at [`LEANZK_HVZK.md`](https://github.com/bensprks/monad-pq-zk/blob/research-archive-leanzk-docs/docs/LEANZK_HVZK.md); external cryptographic review pending) | Same 155-bit salt QROM caveat as `HidingFriPcs`; external review pending |
| **Long-Lived State (Keccak design)** | Keccak-256 notes, nullifiers, and 4-ary Merkle trees | 128-bit generic collision / 256-bit generic preimage | ~85-bit generic collision / ~128-bit generic preimage |
| **Long-Lived State (Rescue-24 withdrawal)** | Domain-separated Rescue-24 notes, nullifiers, and binary Merkle trees | The 8-lane digest gives a generic collision estimate of about 124 bits. The application assumes the Rescue-24 hash is secure. | The proof-system QROM estimate does not establish the security of the application hash or the privacy of the whole pool. |
| **Canonical Encodings** | Explicit `x < P` on every 4-byte field element, Merkle leaf, and PoW witness + exact `calldatasize()` check | Prevents transcript malleability | Same |

**Migration & safety model for immutable apps (e.g. Quantum Pools):** In the Keccak design, the on-chain note format is independent of the proving system. The Rescue-24 profile uses a distinct note format and tree. Immutable v1 pools can pair opt-in v2 migration with a per-epoch withdrawal cap and a one-way emergency `freezeToRecoveryOnly` circuit breaker (permanently disabling ZK withdrawals while leaving public depositor recovery open—zero admin steal capability).

---

## 6. Experiment 12: LeanZK

Experiment 10 found that Merkle digests are 62–69% of every hiding-FRI proof. Experiment 12 keeps Plonky3's FRI PCS, its proven soundness report and its Keccak-256 trees, and moves zero knowledge from `HidingFriPcs` into the STARK (full write-up archived at [`LEANZK.md`](https://github.com/bensprks/monad-pq-zk/blob/research-archive-leanzk-docs/docs/LEANZK.md)):

- the last `r_T` trace rows are random, instead of doubling the trace;
- `d` quotient chunks with telescoping masks, instead of `2·next_pow2(d)` chunks;
- one FRI mask `R` in the quotient tree, instead of `ext` random codewords per matrix and a separate randomizer tree;
- one salt per leaf.

LeanZK is kept out of `src/` as a documented research candidate until its draft HVZK proof (archived at [`LEANZK_HVZK.md`](https://github.com/bensprks/monad-pq-zk/blob/research-archive-leanzk-docs/docs/LEANZK_HVZK.md)), external review, and end-to-end `IStarkVerifier` comparison are complete; `src/` on `main` ships the single canonical `HidingFriPcs` verifier (`33.2 KB`).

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
2. **25-byte truncated digests were evaluated and rejected for production.** At the same FRI parameters they cut calldata by 13–17% but Monad gas by only 2–4%, while cutting classical collision resistance by `2^28×` (128 → 100 bits) and quantum BHT collision resistance from ~85 → ~67 bits on an offline, parallelizable attack (archived [`LEANZK.md` §5](https://github.com/bensprks/monad-pq-zk/blob/research-archive-leanzk-docs/docs/LEANZK.md#5-truncated-25-byte-merkle-digests-evaluated-and-rejected-for-production)). Production keeps standard 32-byte Keccak-256.
3. **Execution sets Monad gas for these verifiers.** Execution is 76–85% of `gas_used`, and the EIP-7623 floor never binds.
   - Measured execution is 1.8–2.6× experiment 10's kernel count, which left out memory, control flow and transcript work. Experiment 10's absolute gas estimates (§3) were therefore low, but relative comparisons hold.
   - Smaller proofs, with large final polynomials and high rates, cost 9–28% more gas than the gas-cheapest picks.
4. **Prover budget & mobile RAM caveat.** The gas-cheapest LeanZK picks project 9.7–13.1 s on a 2.8× threaded desktop WASM runtime (extrapolated from EPYC V8 runs + projected grinding) and measure **2.45–3.29 GiB** of wasm32 memory (fits desktop wasm32's 4 GiB limit, but exceeds mobile browser per-tab RAM limits; chunked LDE proving is needed for phones).
5. **Open items.**
   - LeanZK's statistical ZK draft (archived at [`LEANZK_HVZK.md`](https://github.com/bensprks/monad-pq-zk/blob/research-archive-leanzk-docs/docs/LEANZK_HVZK.md), proving conditions `r_T ≥ 2(Q + ext)`, `r_q ≥ Q + ext`, and `α ∉ F_p` in the programmable ROM) awaits external cryptographic review.
   - The STARK-side changes (random rows, `Z_S`, masked quotient chunks, `ood_pow_bits` grinding, relocating `when_last_row()` off the `r_T + 1` skipped rows, and live LogUp constraints) belong to the outer `IStarkVerifier` and application AIR, not yet in this repo.
   - Sizes and prover costs come from proxy AIRs of each design's shape (Experiment 12's raw scripts/data are archived permanently at git tag [`research-archive-exp12`](https://github.com/bensprks/monad-pq-zk/tree/research-archive-exp12/research/lean-zk)).

---

## 7. Experiment 13: Real Narrow Keccak AIRs, LogUp vs Lookup-Free

Experiments 10 and 12 sized Keccak AIRs from proxies with each design's shape. Experiment 13 builds real ones: three AIRs for 20 Keccak-f[1600] permutations over KoalaBear at the pinned Plonky3 revision, proved under `HidingFriPcs` (KoalaBear⁵, 32-byte Keccak-256 trees), with the PCS openings verified by `HidingFriVerifier` on `anvil --network monad`. AIR code, scripts and machine-readable results are on branch [`research/exp13-keccak-air`](https://github.com/bensprks/monad-pq-zk/tree/research/exp13-keccak-air/research/exp13-keccak-air).

| Design | Arithmetization | Columns (main + aux) | Rows used / committed | Constraints (degree) | Committed trees |
|---|---|---:|---:|---:|---:|
| `logup-bus` | Narrow, 16 rows per round; lanes move between rows as 3-limb messages on one LogUp bus (11 interactions per row) | 371 + 25 | 7,680 / 8,192 | 594 (4) | 4 |
| `register-file` | The same rows, columns and bitwise constraints, lookup-free: the 25 lanes and 5 column parities ride along every row in a 90-column register file | 441 + 0 | 7,680 / 8,192 | 770 (4) | 3 |
| `wide` | Upstream `p3-keccak-air`, one row per round | 2,633 + 0 | 480 / 512 | 3,182 (3) | 3 |

All three read only the current and next row (2 rotations) and commit 8 quotient chunks. The trees are randomizer, main, LogUp (bus only) and quotient. All three pass the same checks:

- committed inputs and outputs match the reference permutation, `tiny-keccak` and the Keccak team's known answers;
- every constraint holds;
- single-cell mutations and a spliced permutation are rejected. In `logup-bus` the spliced permutation satisfies every row constraint, and only the bus rejects it.

**Hypothesis tested:** dropping LogUp removes one input tree for ~20–30% less gas, ~15–20 KB fewer bytes, ~30% less prover RAM and time, and no cryptographic trade-off.

The sweep proved each design at 180 FRI settings (540 proofs in all):

- log blowup 3–7, fold arity 2–8, final polynomial 2–8;
- queries from `p3-security`'s proven Johnson-regime bound at 100 and 128 bits;
- grinding presets `g26` (query 26, OOD/batch/lookup 24, fold 20 bits) and `g20` (20/20/16).

The picks below are re-proved with real grinding. PCS gas is the maximum over 5 independent openings (`wide`: one opening, without the cap), and all 32 calldata mutations are rejected at every narrow pick.

| Design | Profile | Pick | FRI (blowup, arity, final, queries, grinding) | STARK proof | PCS calldata | PCS gas | Native 4-core | wasm32 1-thread | Browser (projected) | Peak memory |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| `logup-bus` | 100 | gas-cheapest | 2⁷, 8, 8, 22, `g26` | 147.0 KB | 145.3 KB | 12.25M | 10.6 s | does not fit | – | 5.00 GiB |
| `register-file` | 100 | gas-cheapest | 2⁷, 8, 8, 22, `g26` | 139.1 KB | 137.4 KB | 12.33M | 10.1 s | does not fit | – | 5.14 GiB |
| `logup-bus` | 100 | within 10 s | 2⁶, 8, 8, 27, `g20` | 168.7 KB | 166.3 KB | 14.24M | 4.4 s | 26.3 s / 29.5 s | 9.5 s / 10.7 s † | 2.51 GiB |
| `register-file` | 100 | within 10 s | 2⁶, 8, 8, 27, `g20` | 159.7 KB | 155.5 KB | 14.23M | 4.3 s | 26.4 s | 9.5 s | 2.58 GiB |
| `wide` | 100 | gas-cheapest | 2⁷, 8, 8, 22, `g26` | 397.5 KB | 395.2 KB | 44.51M ‡ | 3.2 s | 13.2 s | 8.3 s | 1.40 GiB |
| `logup-bus` | 128 | gas-cheapest | 2⁷, 8, 8, 30, `g26` | 189.2 KB | 187.5 KB | 15.76M | 9.8 s | does not fit | – | 5.00 GiB |
| `register-file` | 128 | gas-cheapest | 2⁷, 8, 8, 30, `g26` | 176.8 KB | 178.4 KB | 15.73M | 8.8 s | does not fit | – | 5.14 GiB |
| `logup-bus` | 128 | within 10 s | 2⁶, 8, 8, 38, `g20` | 223.9 KB | 214.3 KB | 18.93M | 4.4 s | 26.3 s | 9.5 s | 2.51 GiB |
| `register-file` | 128 | within 10 s | 2⁶, 8, 8, 38, `g20` | 212.3 KB | 207.8 KB | 18.85M | 4.3 s | 26.3 s | 9.5 s | 2.58 GiB |
| `wide` | 128 | gas-cheapest | 2⁷, 8, 8, 30, `g26` | 502.5 KB | 498.7 KB | 55.35M ‡ | 2.4 s | 12.1 s | 7.9 s | 1.40 GiB |

Notes on the table:

- "Within 10 s" is the gas-cheapest setting whose projected browser time meets the 10 s desktop target. It is chosen among the timed per-rate picks, which are the gas-cheapest settings at each log blowup that fit wasm32.
- ‡ marks gas over Monad's 30M per-transaction cap, measured on `anvil` without the cap.
- Times are medians of 3 runs. Every log-blowup-6 pick was timed 1–3 more times after all other steps had finished. Their wasm32 times reproduced within 2%, except for two `logup-bus` picks at 100 bits. Their wasm32 runs took either ~26.2 s or 27–32 s:
  - `g26`: 32.2, 27.1 and 28.5 s first (median 28.5 s, projected 14.4 s †), then 26.2 s (13.6 s †).
  - `g20`: 26.2–26.3 s first (9.5 s), then 29.5, 29.5 and 26.2 s (median 29.5 s, projected 10.7 s †), with no other experiment's container running.
  - Over all 20 log-blowup-6 wasm32 runs, `logup-bus` took 26.2–32.2 s and `register-file` 26.2–27.0 s.
- STARK proof sizes vary by about ±1% with the random query positions, because Plonky3 deduplicates Merkle siblings across queries.
- Measured: every column except "Browser (projected)".

Key findings:

1. **Dropping LogUp does not cut gas.** Across the 180 FRI settings proved for both narrow designs, `register-file` PCS gas is 0.98–1.02× `logup-bus`'s (median 1.000), and at the picks the two are within 0.7%. The LogUp tree is not free. At the 100-bit pick, removing it from the bus layout saves 1.01M gas (8.3%) and 14.8 KB of calldata; at 128 bits it saves 1.35M (8.6%). But the register file's 70 extra main columns (+19%) cost the same back.
2. **Bytes drop 4%, not 15–20 KB.** Across the grid, `register-file` proofs are 0.92–1.01× the bus's (median 0.96). At the gas-cheapest picks that is −7.8 KB at 100 bits and −12.4 KB at 128.
3. **Prover time drops only at low blowup, and memory does not drop.** 16 settings were timed for both designs (log blowup 3–6) and 4 more natively at blowup 7.
   - `register-file` wasm32 time is 0.88× the bus's at log blowup 3, 0.93× at 4, 0.95–0.98× at 5 and 0.92–1.01× at 6.
   - With light grinding (`g20`), native time is 0.75–0.78× at blowup 3, 0.97× at 6 and 1.00× at 7. `g26` native times vary with the random grinding (0.77–1.38×).
   - The likely cause: the bus's per-row LogUp work (aux trace and its commitment) weighs most at low blowup, and the register file's 19% more columns offset it as the LDE grows.
   - Peak memory is 1.00–1.03× (the register file higher).
   - At the blowups the picks use (6–7), prover cost is the same. The one difference is that the register file's wasm32 times were steadier at blowup 6 (see the table notes).
4. **No cryptographic trade-off either way.** Both designs reach the same proven bits with the same query counts.
   - LogUp's fingerprint term `ε ≤ N(W+2)/|EF|` (11 interactions per row, 7-field messages, 2¹³ rows) gives 133.4 bits before grinding and never binds at 100 or 128 bits.
   - The register file drops that term, the lookup challenge and its grinding, and the LogUp/batch-STARK path from the outer verifier.
   - In `logup-bus` the bus is the only thing linking rounds, so a LogUp verifier bug would be a Keccak soundness bug.
5. **Constraint evaluation on chain slightly favours the bus (projection).**
   - Operation counts at the out-of-domain point, in KoalaBear⁵: 12.8k for `logup-bus` (594 constraints plus the LogUp side), 13.3k for `register-file` (770 constraints), 39.0k for `wide`.
   - Gas per operation was measured against `KoalaBear5.sol` (mul 776–1,018, add 151–393, constant mul 178–420). On top of PCS gas that gives 3.9–7.0M for the bus, 4.3–7.5M for the register file and 13.3–22.8M for `wide`.
   - Code size: a table-driven evaluator (7 B per operation plus a ~2 KB interpreter) fits beside the 21.4 KiB PCS verifier within 128 KiB for both narrow designs (111 and 115 KiB). Straight-line code (17 B per operation, 213–222 KiB) does not, and `wide` fits in neither form.
6. **`wide` is out on Monad.** Its PCS opening alone needs 44.5M gas at 100 bits and 55.4M at 128 at its cheapest setting. That is over the 30M cap at every point of the sweep, and still 43.1M and 53.4M with LeanZK. On top of that comes 13–23M of constraint evaluation.
7. **Real narrow AIRs cost more than the proxies predicted.**
   - Experiment 12's `keccak-air-reshaped` proxy (63k cells and 2 aux columns per permutation) measured 131.9 KB and 8.88M gas (100 bits, `HidingFriPcs`, at its 15 s pick).
   - These 16-row layouts commit 142k–169k main cells per permutation, 2.3–2.7× the proxy, because round flags, chi helpers and routing columns repeat on all 16 rows.
   - They measure 137–145 KB of calldata and 12.3M gas at their cheapest, and 156–166 KB and 14.2M within 10 s.
   - A 16-row schedule needs 371–441 columns, not §4's "~80–155".
8. **The gas-cheapest picks do not fit in a browser.**
   - At log blowup 7 one LDE buffer is ~3.2 GB. wasm32 refuses that allocation (over its 2 GiB per-allocation limit), and peak memory is 5.0–5.1 GiB natively.
   - At blowup 6 (2.5–2.6 GiB) only the `g20` grinding preset projects under 10 s, at 9.5 s, and only just: one `logup-bus` pick projected 10.7 s † when re-timed. `g26` projects 13.0–14.4 s †.
   - Staying in the browser costs about +2.0M gas at 100 bits and +3.1–3.2M at 128 over the gas-cheapest picks.
9. **LeanZK (reference, shape proxy) saves 13–14% here, not the 33–40% Experiment 12 measured on its Keccak proxies.**
   - At the gas-cheapest `HidingFriPcs` settings: 10.57M (bus) and 10.69M (register file) at 100 bits, 13.46M and 13.62M at 128.
   - These AIRs are wide enough that `HidingFriPcs`' per-matrix random codewords matter less.
   - Both narrow designs already have 512 spare rows for LeanZK's random rows, `r_T ≥ 2(Q + 5)`: 54–86 rows for the picks' 22–38 queries, or 64–96 with Experiment 12's 2(Q + 10). Their height does not change, while `wide` (32 spare rows) doubles to 2¹⁰.

**Recommendation:** adopt the lookup-free `register-file` layout as the canonical Keccak-f arithmetization, but for simplicity and review surface, not for gas.

- It matches the LogUp bus on PCS gas (±2%) and gives 4% smaller proofs.
- At the picks' blowups it matches the bus on prover time, with steadier wasm32 times. At lower blowups it proves up to 12% faster in wasm32. Its peak memory is 0–3% higher.
- It keeps the outer `IStarkVerifier` on the uni-STARK path for Keccak: no permutation trace, lookup challenge, LogUp grinding or soundness term to implement and review.
- It costs 0.4–0.5M more projected constraint-evaluation gas, about 2–3% of total verification.
- The hypothesis's gas and byte savings are not there. Its ~30% prover saving appears only at low blowup (22–25% natively at blowup 3), not at the gas-cheapest picks.
- `wide` is not viable on Monad.
- Browser provers need log blowup ≤ 6 and light grinding: 14.2M PCS gas at 100 bits and 18.9M at 128, plus 4.3–7.5M projected for constraint evaluation. These sit at the edge of the 10 s target (9.5 s projected).
- LeanZK (−13–14%) is the larger remaining lever once its HVZK proof is done.

Byte-table LogUp (8-bit XOR/AND lookups) was not built. It would add a 2¹⁶-row preprocessed table (taller than the trace), ~1,000 lookups per round and their aux columns to a bus that already does not beat the register file. A two-row fold of `p3-keccak-air` (1,280 columns) was not built either, because it keeps `wide`'s ~3,200 constraints for on-chain evaluation.

Method notes:

- **Measured:** proofs, sizes, PCS gas and mutation rejection; native and wasm32 time and memory.
- **PCS gas** is `HidingFriVerifier` at `main` `00809fb` (21,927 B runtime), billed as Monad charges it (`gas_limit`).
- **Projected:** browser time, and on-chain constraint-evaluation gas and code size.
- **Timing setup:** one proof at a time under the host's shared timing lock (median of 3), in a container limited to 4 CPUs and 8 GiB.
  - The container is pinned to 4 dedicated cores with `taskset` inside it, because rootless podman on the host has no cpuset controller.
  - These limits mimic a 4-core, 8 GiB machine's core count and RAM, not its per-core speed or a phone's per-tab limits.
  - Build-slot work was allowed on cores 0–7 during timing: builds, `anvil` gas runs, this experiment's sweep workers, and other experiments' untimed jobs. Those cores sit on the other CCD, with their own L3, so they share only DRAM and Infinity Fabric bandwidth with the timing cores. The 9 timed runs known to overlap one such job (another experiment's memory profile) are within 0.6% of their repetitions.
- **Native runs:** 4 threads, real grinding.
- **wasm32 runs:** the `+simd128` build under Node 22's V8 (Chromium's engine), on one thread, without grinding.
- **Browser projection, made as in Experiment 12:** wasm32 time plus grinding at Experiment 03's measured 1-thread Chromium Keccak rate (10.3 MH/s), divided by 2.8 (Experiment 03's worst measured multi-thread speedup). † marks projections over the 10 s desktop target.
- No mobile device was measured.

## 8. Experiment 14: GKR-Proved Keccak

Can GKR, made zero-knowledge the Libra way, prove Keccak-f more cheaply than the narrow AIR on FRI? Two uses are considered: (i) one proof of a withdrawal's 20 Keccak-f permutations, and (ii) batched or recursive aggregation. This was an audit first, with no prover built.

- **Measured:** execution gas of GKR verifier kernels on this repo's `KoalaBear5` and `KeccakSponge`.
- **Estimated:** proof size and Monad gas, from operation counts priced with those kernels. The committed part uses experiment 12's proof-size model, calibrated to its measured anchors.

Scripts and data are at git tag [`research-archive-exp14`](https://github.com/bensprks/monad-pq-zk/tree/research-archive-exp14/research/gkr-keccak).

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

## 9. Experiment 15: Streaming Prover Memory and Live Grinding

Experiment 12's gas-cheapest picks measured 2.45–3.29 GiB of wasm32 memory, and their browser times were projections from single-thread runs and an assumed grinding rate (§6). Experiment 15 adds a streaming commitment path to Plonky3's FRI PCS, measures proving and grinding in real browsers, and ships a static benchmark page for named devices. Code, page and raw results are on branch [`research/exp15-browser-ram`](https://github.com/bensprks/monad-pq-zk/tree/research/exp15-browser-ram/research/exp15-browser-ram).

**The streaming prover.** It keeps each committed polynomial's coefficients instead of its low-degree extension (LDE):

- it recomputes the LDE in coset blocks and hashes each block into its salted Keccak-256 subtree as it goes;
- it regenerates salts from the ChaCha12 keystream instead of storing them;
- it keeps Merkle digest layers from level 6 up, and recomputes lower ones for openings;
- it forms the batched FRI input block by block. Plonky3's own `prove_fri` then runs unchanged.

**Proofs are byte-identical to the stock prover's.** Differential tests cover both ZK layouts (`HidingFriPcs` and LeanZK) across shapes, FRI arities, cap heights, block sizes and keep levels. Across all 597 benchmark runs (native, V8 and three browsers, both provers, every streaming setting), every run of a given statement and seed produced the same proof bytes, and every browser proof matched the native one.

**Measured** on 4 cores and 8 GB of an AMD EPYC 4584PX, the CPU model of Experiment 12's runs. The limits mimic a machine's core count and RAM, not its per-core speed or a phone's per-tab memory cap. Times are medians of 3 runs (6 where Chromium ran a pick in two suites); memory is the wasm instance's linear memory, identical in all three browsers. Browsers are headless Chromium 159, Firefox 159 and WebKit (Playwright's WPE build: a desktop-Linux JavaScriptCore proxy, not iOS Safari), 4 threads. `†`: over the 10 s desktop target (it applies to real grinding; 1-bit grinding is Experiment 12's measured setting, not a deployable one). Experiment 12's six cheapest LeanZK picks:

| Pick (LeanZK) | Memory: stock → streaming | Chromium, 1-bit grinding: stock → streaming | Streaming, real grinding: Chromium | Firefox | WebKit (proxy) | Exp12 (projected) |
|---|---:|---:|---:|---:|---:|---:|
| `keccak-air-reshaped/100` | 2.43 GiB → 269 MiB | 8.8 s → 5.3 s | 11.5 s† | 12.7 s† | 16.7 s† | 9.1 s |
| `keccak-air-reshaped/128` | 2.43 GiB → 269 MiB | 8.7 s → 5.4 s | 10.2 s† | 11.2 s† | 14.8 s† | 10.9 s |
| `state-floor/100` | 3.24 GiB → 461 MiB | 11.8 s → 6.9 s | 12.5 s† | 13.7 s† | 17.5 s† | 12.3 s |
| `state-floor/128` | 3.24 GiB → 461 MiB | 11.8 s → 6.9 s | 13.6 s† | 14.9 s† | 19.2 s† | 12.3 s |
| `zisk-narrow/100` | 2.68 GiB → 273 MiB | 9.4 s → 5.7 s | 12.8 s† | 14.0 s† | 18.5 s† | 10.2 s |
| `zisk-narrow/128` | 2.68 GiB → 273 MiB | 9.3 s → 5.7 s | 9.1 s | 10.0 s† | 13.2 s† | 12.0 s |

Key findings:

1. **Memory: 7–10× less in the browser.** The six picks reach 269–461 MiB instead of 2.43–3.24 GiB. Natively, over all 24 of Experiment 12's browser picks, peak RSS falls from 2.12–3.94 GiB to 117–458 MiB (7–27×). A heap profile shows where: through both commitments the streaming prover holds 36–65 MiB (the stock prover 1.44–2.56 GiB), and the FRI phase takes it to 245–434 MiB.
2. **Time: streaming is faster, not slower.** Recomputing an LDE block costs less than allocating and rereading gigabytes. At 1-bit grinding it is 38–41% faster in Chromium, 31–35% in Firefox, 23–28% in WebKit, 3–13% natively; in V8 on one thread, 19–25%.
3. **Desktop browsers on 4 cores miss 10 s, because of grinding.** With real grinding, Chromium takes 9.1–13.6 s (five of six picks miss), Firefox 10.0–14.9 s (all miss), WebKit 13.2–19.2 s. With 1-bit grinding all three finish in 5.3–9.2 s. Over all 24 of Experiment 12's browser picks, Chromium meets 10 s for 16 (7.6–16.3 s); Experiment 12's `avg_15s` picks, which spend more gas and grind less, take 7.6–11.9 s and 10 of 12 meet it. Experiment 12's six cheapest `HidingFriPcs` picks need 186–273 MiB and take 7.8–16.3 s in Chromium (five of six under 10 s), 8.8–17.8 s in Firefox and 10.9–23.5 s in WebKit. Experiment 12 projected 9.1–12.3 s for an average device; these are measurements on one desktop CPU, not a device projection.
4. **Grinding, measured.** Keccak-256 grinding runs at 4.7 (Chromium), 4.4 (Firefox), 3.1 (WebKit) and 5.0 (V8) MH/s on one wasm thread, and at 18.0, 16.4 and 12.0 MH/s on four browser threads, against 18.4 and 73.1 MH/s natively. Experiment 12 assumed 10.3 MH/s on one thread and 67.3 MH/s on eight (Apple M3 Max, Experiment 03); on this CPU wasm reaches less than half the one-thread figure, so each pick's expected 55–105 M grinding hashes take 3.0–5.8 s in Chromium. Device rates come from the benchmark page. Natively the measured per-proof grinding matches its expectation (0.8–1.7 s against 0.75–1.4 s; one random draw per proof).
5. **Threaded wasm needs allocation-free hot loops.** Every wasm allocation takes the allocator's global lock, so per-row allocation serialises the Web Workers. In an earlier build whose proxy AIR allocated per row (and which counted every allocation), the 4-thread quotient phase took 1.4–6.4 s against under 0.7 s on one thread; allocation-free, it takes 0.04–0.19 s. Plonky3's Merkle builder likewise copies every row of a matrix-plus-salts pair (`HorizontalPair`, as the stock hiding MMCS commits) into a fresh vector: 12.6 M allocations by the end of one trace commitment, against 59 k once the streaming prover hands it dense `[row | salts]` blocks. The FRI round trees, which Plonky3's own `prove_fri` builds, still take the allocating path.
6. **Open items.**
   - Mobile: no claim yet. The benchmark page runs both provers and grinding on a named device and records its proof digests against the native ones; runs on a MacBook Air, an iPhone 17 and a recent Galaxy are pending.
   - Grinding dominates the remaining browser time: a SIMD Keccak-256 batch for the grinding search in wasm, and a re-sweep of grinding bits against queries using the measured rates and times (`results/grind.csv` and `results/prove.csv` on the branch).
   - The FRI phase sets the remaining memory floor: the batched FRI input is an extension-field vector of LDE height (about 80–160 MiB for these picks), committed by Plonky3's `prove_fri` as the first fold round. Streaming that round too would bring the peak near the commitments' 36–65 MiB.
   - Dense salted leaves for Plonky3's `MerkleTreeHidingMmcs` upstream would remove its per-row allocation.

---

## 10. Experiment 16: Lattice-Based Polynomial Commitments

Audit-first evaluation of five lattice PCSs (Module-SIS binding) against a 20-Keccak-f withdrawal target (`≤ 55–65 KB`, `≤ 3.5–4.5M` Monad gas, statistical ZK, `≤ 10 s` browser, Keccak-256 Fiat–Shamir). Kernels were measured as real transactions on `anvil --network monad`; proof sizes come from the papers and Akita's schedule catalog (`LayerZero-Labs/akita@8512fec`). Artifacts: [`research-archive-exp16`](https://github.com/bensprks/monad-pq-zk/tree/research-archive-exp16/research/exp16-lattice-pcs).

**Verdict: kill gate #1 (`> 5M` gas or `> 75 KB`) eliminates all five schemes.** No prover was built.

| Scheme | Paper | ZK | Reported PCS size | Lower-bound counts, measured kernels (charge) | Estimate (KB, gate ×1 / ×2) | Verdict |
|---|---|---|---:|---:|---:|---|
| **Akita fp32** | ePrint 2026/1983 | None | 57.7–67.9 KB | **11.0M** | 84.6 KB, 34.6M / 65.8M | **Killed** (gas, bytes, no ZK) |
| **Akita fp128** | ePrint 2026/1983 | None | 61.7–73.9 KB | **27.9M** | 90.6 KB, 57.1M / 110.6M | **Killed** (gas, bytes, no ZK) |
| **Hachi** | ePrint 2026/156 | None | 55.1 KB (est., `2^30`) | **24.6M** | 70.5 KB, 88.1M / 173.2M | **Killed** (gas, no ZK) |
| **Greyhound** | ePrint 2024/1293 | Sketch | 46 KB (`2^26`) | **112.2M** | 63.5 KB, 428M / 854M | **Killed** (gas) |
| **Jindo** | ePrint 2026/044 | Comp. (M-LWE) | 315–1,207 KB | **13.2M** (floor) | 1,224 KB, 50.3M | **Killed** (bytes & gas) |
| **Serval** | ePrint 2025/1903 | None | 259–436 KB | **11.0M** (floor) | 2,034 KB, 83.4M | **Killed** (bytes & gas) |

Key findings:
1. **Regenerating public matrices on EVM dominates:** expanding with Keccak-256 and scanning costs **101–110 gas/coeff** (measured, hand-unrolled Yul); Akita scans ≥ 65,536 (fp32) or 262,144 (fp128) coefficients directly.
2. **Keccak PIOP without GKR wiring:** an AIR zerocheck over Experiment 13's `register-file` layout avoids §8's 27–48M GKR wiring cost, adding `8.6–15.5 KB` and `0.16–0.33M` gas (128-bit prime) or `0.62–3.38M` (`F_{q^4}`, 444 gas/mul measured).
3. **ZK & QROM gaps:** Akita, Hachi, and Serval are binding-only; Jindo is computationally hiding (M-LWE); none has a QROM Fiat–Shamir soundness analysis.

---

## 11. Experiment 17: All Lattice Routes on Monad & KRF

Follow-up evaluating every lattice construction—including a new EVM verifier technique, **Kronecker Random-Prime Fingerprints (KRF)**—for a 20-Keccak-f withdrawal. Kernels and end-to-end KRF row verification were measured on `anvil --network monad`; KRF's counting lemmas are formally verified in Lean 4 (`v4.37.0-rc2`, Mathlib `0c200c9`, no `sorry`). Artifacts: [`research-archive-exp17`](https://github.com/bensprks/monad-pq-zk/tree/research-archive-exp17/research/exp17-lattice-monad).

**Verdict: no lattice route clears the bar.** KRF cuts Experiment 16's matrix scan gas ~8×, so gas is no longer the sole killer—**proof size, statistical ZK, and QROM soundness** independently eliminate every route.

- **KRF lever (measured):** stores public matrices in contract-code ROM (`EXTCODECOPY`: 49.5k gas for 256 KiB) and checks lifted integer ring relations modulo a transcript-derived Proth prime certified by one `MODEXP` (4,784 gas) at **12.9 gas/coeff** (1,069 gas per `d = 64` ring element; end-to-end prototype `18.3k + 3.8k/elem`, 66/66 differential cases pass). Reusable outside this repo (e.g. on-chain Falcon verification), but does not shrink proofs or add ZK/QROM soundness.
- **Route verdicts:**

| Route | Best size | Best charge | Statistical ZK | Verdict |
|---|---|---|---|---|
| **A: Akita/Hachi PCS + KRF** | 64.7–86.9 KB, no ZK (est.) | 5.1–8.7M at counts (est., down from 11.0–32.6M) | None | **Eliminated** (bytes, no ZK, no QROM) |
| **B: LaBRADOR binary R1CS** | ~49 KB, no ZK (lit.) | ≥ 268M (fresh `256 × n` JL projection; est.) | Comp. only | **Eliminated** |
| **C: Polylog / hierarchical Ajtai** | ≥ 112 KB (vSIS); 501 KB (std M-SIS, CMNW24) | ≥ 4.6M floor | No | **Eliminated** (HyperWolf `2025/922` was withdrawn) |
| **D: Folding / IVC** | 76–118 KB, no ZK (Nightstream) | ≥ 3.1M floor | No | **Eliminated** (single statement) |
| **E: Native lattice pool** | 135–277 KB (est.); 143.7 KB pub. | ≥ 5.9M floor | Comp. only | **Eliminated** (Ajtai node ≥ 1,392–1,728 bits → 56k–111k witness bits; breaks Keccak state) |
| **F: Stat. ZK + QROM (binds A–E)** | +3–6× for regularity-regime stat. hiding (est.) | — | Achievable at 3–6× size | **Independent elimination:** DFM20 leaves 20.8 QROM bits at 3 rounds before M-SIS extraction loss (vacuous) |

---

## 12. Experiment 18: Blind Wrap (Browser ZK → Untrusted Relayer)

Evaluates a two-layer architecture: the browser produces a fast low-blowup statistically ZK Layer-1 proof `π1` (`register-file` 20-Keccak-f), and an untrusted relayer (or self-wrap) proves "I verified a valid `π1` for public statement `x`" in a non-ZK Layer-2 proof optimized for Monad gas (`B = 1` or batched). Full proofs (`BLIND_WRAP.md`), measurements, and models: [`research-archive-exp18`](https://github.com/bensprks/monad-pq-zk/tree/research-archive-exp18/research/exp18-blind-wrap).

**Verdict:**
- **Keccak-only recursion fails:** verifying `π1` takes **3,108–9,048 Keccak-f permutations** (measured in Plonky3), so Layer 2 stays at `2^29.7` cells, KoalaBear's 2-adicity 24 caps its rate at `2^-3`, and on-chain Keccak constraint evaluation alone costs `4.09–7.63M` → **285 KB and 17.4–20.9M gas** at `B = 1` (est.).
- **Ephemeral Poseidon2 penultimate layer passes at 100 bits (`B = 1`), misses at 128 bits:** Poseidon2 never touches on-chain state or long-term privacy (Theorem 1, our unreviewed post-processing proof: on-chain proof inherits `π1`'s statistical ZK regardless of relayer behavior), but soundness rests on Poseidon2 at verification time.

| Design (100-bit, Layer 1 `b3 g20`, est. anchored on measured kernels & WHIR openings) | Final PCS | Proof (`B = 1`) | Gas (`B = 1`) | Per-user (`B = 10`) |
|---|---|---:|---:|---:|
| **Keccak-only blind wrap** | FRI (`ρ = 2^-3`, 49q) | 285 KB | 17.4–20.9M | 1.7–2.1M |
| **Poseidon2 penultimate + compression (FRI)** | FRI (`ρ = 2^-10`, 15q, pow 28) | **59.8 KB** | **3.53–4.24M** | **0.36–0.43M** |
| **Poseidon2 penultimate + compression (WHIR)** | WHIR (`k = 20`, `log 1/ρ = 8`, pow 30) | **53.4 KB** | **3.78–4.49M** | ~0.4M |

- **Browser Layer 1 (measured Chromium 4 workers + calibrated against real AIR):** `1.3–2.0 s` and `190–354 MiB` at log blowup 1–3 (`π1` = `278–670 KB`).
- **Relayer cost (projected from measured native runs):** `~1.5–2 min` on a 16-core server (`~6 min` on 4-core desktop self-wrap).
- **128-bit gap:** Poseidon2 wrap lands at `79–88 KB` and `4.64–5.35M` gas, and 4 Keccak-256 layers compose to `~126` bits (2-bit shortfall).
- **Primary fit:** Strong future path for **legacy/fixed-circuit apps** like Community Passport (DKIM SHA-256 + RSA-2048), where the app cannot choose an algebraic hash; parked until needed.

---

## 13. Experiment 19: Capacity-Regime Codes, VEIL, ZK-WHIR & WebGPU Grinding

Audits whether proven proximity gaps beyond Johnson (folded RS, multiplicity codes, DKT26), published ZK compilers (VEIL, ZK-WHIR `2026/391`), or heavier grinding can break the PCS floor on `KoalaBear⁵` two-adic domains. Full proofs (`CAPACITY_PROXIMITY.md`), Lean 4 formalization (ArkLib `30b8a9bbe53b`), and WebGPU grinder: [`research-archive-exp19`](https://github.com/bensprks/monad-pq-zk/tree/research-archive-exp19/research/exp19-capacity-codes).

**Verdict: no proven code or ZK layer breaks the 441-column Keccak PCS floor.** Keep `HidingFriPcs` on `main` and LeanZK as the research cost-reduction track.

1. **Capacity-regime codes lose on gas:** We machine-checked in Lean 4 that two-adic FRS and univariate multiplicity codes are subspace designs achieving MCA up to capacity (`exp19_frsCode_cyclic_mcaError_le`). However, every query must read whole `s`-element symbols, so proven FRS (`s ≥ 16`) costs **9–15× MORE Monad gas** (`72–97M` on `register-file`) than RS at Johnson (`5.1–7.8M` PCS est.).
2. **RS beyond Johnson on two-adic domains:** DKT26 first-order radius buys ≤ 6% gas; subfield lower bounds (`subfield_epsCa_lower_bound`) rule out RS capacity near `1 − ρ`. Even conjectured RS capacity still leaves `3.79M` PCS + `4.03M` Keccak constraints.
3. **ZK-layer audit:**
   - **VEIL (ePrint 2026/683):** Rejected. Unique-decoding binding costs **2.9–3.1× Johnson PCS gas** (`14.9M / 319 KB` at 100b, est.), its full-ZK check projects to `≥ 10^8` gas on-chain, and our audit of its Lean formalization identified a modelling gap (details withheld here pending disclosure).
   - **ZK-WHIR (2026/391 Thm 10.2):** Rejected (`KoalaBear⁵` infeasible at `2^22`; `318–563 KB` on `KoalaBear⁸`).
   - **`HidingFriPcs`:** IOP-level HVZK is proved on paper (HAK24 Thm 8); writing and reviewing its compiled salted-Merkle/Fiat–Shamir proof remains an open pre-audit item.
4. **Grinding:** Witness `< P` caps reliable PoW at ~28–29 bits (`14%` restart rate at 30 bits). A WebGPU Keccak-256 grinder (`grinding/index.html`) passed 256/256 correctness self-tests on SwiftShader; real GPU device rates remain unmeasured.

---

## 14. Experiment 20: Statement Shrink & All-Poseidon2 Withdrawal

Evaluates shrinking the 20-Keccak-f withdrawal statement (down to 2 Keccak-f, split trees, or an all-Poseidon2 statement) plus batched `L0 → L1` deposits and heavier grinding. All measurements on `anvil --network monad` and 4-thread Chromium (`wasm32 + simd128`). Artifacts: [`research-archive-exp20`](https://github.com/bensprks/monad-pq-zk/tree/research-archive-exp20/research/exp20-statement-shrink).

**Compression-mode security fix:** An initial draft defined `C(a, b) = permute(a || b)[0..8]` (0-bit security, trivially invertible via `permute⁻¹(D || R)`). Caught before anything entered `main`/`src/` and fixed across all code, AIRs, and benchmarks to Poseidon2's published **truncated feed-forward compression** `C(a, b) = (permute(a || b)[0..8] + a) mod P` (ePrint 2023/323 §5.2; ideal-permutation optimality proved in Andreeva et al., USENIX Security 2026; `+200` gas/compression, `+0` AIR columns, verified with an explicit `permute⁻¹` non-invertibility test).

**Verdict:**
1. **Keccak-in-circuit cannot hit the target even at 2 permutations:** The hash hiding notes (`P`, `NH`, `C'`) must run in-circuit. Dropping 20 Keccak-f → 2 Keccak-f cuts cells 8× but gas only ~20% (`150 KB / 11.90M` → `101 KB / 9.55M` at 100b, measured stand-in openings + `4.03M` measured-op constraint eval), because the 441-column AIR width and 770 constraints are height-independent.
2. **All-Poseidon2 (64-row path AIR, 173 cols, 189 deg-3 constraints, table-driven `64.3 KB` verifier) meets the 100-bit target TODAY on `HidingFriPcs` (measured):**

| Profile (`HidingFriPcs`, `g24`, arity 4, final 32) | Proof (meas.) | Charged Gas (meas.) | Straight-line LB | Chromium 4t (meas., pre-FF) | RAM |
|---|---:|---:|---:|---:|---:|
| **100-bit (`b12 q13`)** | **49.5 KB** | **4.00M** | 3.38–3.57M | **8.5–9.8 s** | **56 MiB** |
| **128-bit (`b12 q18`)** | **65.7 KB** | **4.70M** | 4.19–4.30M | 7.6–10.4 s (1/3 †) | 56 MiB |
| **100-bit w/ hidden L0 branch (`b12 q13`)** | 53.7 KB | **4.88M** (+0.88M) | — | — | — |

*(All configs rejected 8/8 bit flips, 16/16 or 336/336 public-input increments, and 64/64 `x + p` encodings.)*

3. **Batched `L0 → L1` deposits (measured, feed-forward `Poseidon2KB16` = `49.4k`/comp):**
   - Single depth-32 insert: **1.62M** long-lived (`20.8 KB` runtime) vs `65–78k` for 4-ary Keccak.
   - Batched `B = 32`: `4.55M` compaction → **192.1k** long-lived / **217.1k** fresh per deposit (`23.4 KB` runtime).
   - Batched `B = 64`: `7.71M` compaction → **170.5k** long-lived / **191.4k** fresh per deposit (`23.4 KB` runtime).
   - Dropping the hidden L0 withdrawal branch saves `0.88M` on every withdrawal (deposits become withdrawable at compaction, with permissionless early compaction as fallback).
4. **Athena Consortium hash report (v1.0.1, 30 Nov 2026):** Rates **Rescue** and **BLAKE2** **Encouraged**, and **Poseidon / Poseidon2** **Adequate** (citing 2026 KoalaBear round-skipping/reduced-round results, no full-round break).

---

## 15. Experiment 22: LeanZK over STIR (Model Audit)

Preliminary model audit of Plonky3 `p3-stir` (`TwoAdicStirPcs`, rev `0d803737`) paired with LeanZK. Artifacts: [`research-archive-exp22`](https://github.com/bensprks/monad-pq-zk/tree/research-archive-exp22/research/exp22-leanzk-stir).

**Verdict: parked — loses to FRI on Monad gas and is infeasible at 128 bits in `p3-stir`.**
- `p3-stir`'s single OOD sample (`s = 1`) under Johnson caps `log₂ d ≤ 14 − 2·log₂(1/ρ)` over `KoalaBear⁵`, making 128-bit schedules infeasible for `2^13+`-row AIRs.
- Model estimates put STIR at **1.6–1.9× FRI's PCS gas** on floor shapes (`11.42M` vs `9.70M` on `register-file` at 100b; `5.83M` vs `3.67M` on `100 × 2^14`) because materializing the virtual oracle on each `k`-point fiber costs ~60–90k gas/query vs ~12k for FRI, while round-0 still reads all wide columns.

---

## 16. Experiment 23: Encouraged Hashes — Rescue-Prime (`t = 16`, Feed-Forward)

Benchmarks Athena's KoalaBear **Rescue-Prime** (`t = 16, α = 3, α⁻¹ = 1420470955, 8` rounds, `RESCUE(p,16,8)`, test vector verified) on the full 36-compression withdrawal statement (`NH`, `C'`, `P`, `L`, 32 tree levels, 30-bit value-conservation range checks) using `k = 2` meet-in-the-middle degree-3 rounds per row (`2^8` rows, **78 columns** incl. 8 feed-forward carry columns, **156 constraints**) and a custom `UniStarkVerifier` constraint evaluator (`107.1 KB` runtime). BLAKE2 was not run. Artifacts: [`research-archive-exp23`](https://github.com/bensprks/monad-pq-zk/tree/research-archive-exp23/research/exp23-encouraged-hashes).

**Security note:** Same `permute(a || b)[0..8]` → feed-forward `Tr_8(π(a || b) + (a || b))` fix applied and re-measured (`+8` carry cols, `+86–107k` withdrawal gas). However, Athena's **"Encouraged"** rating applies to Rescue-Prime in **sponge mode** (`c = 8`), so `t = 16` feed-forward mode requires independent algebraic cryptanalysis before production use (addressed in Experiment 25, §18).

**Measured on `anvil --network monad` (3 proofs each, `g24`, arity 4, final 32; 8/8 flips, 26/26 `pi+1`, 64/64 `x+p` rejected):**

| Config (`2^8 × 78`, `107.1 KB` runtime) | Proof Bytes | `charged_gas_max` | PCS / STARK Exec | Chromium 4t (pre-FF 70-col) |
|---|---:|---:|---:|---:|
| **100-bit (`b12 q13`)** | **50,890 B** | **3.29M** | 1.83M / 0.61M | **9.66 s** med., 148 MiB |
| **100-bit (`b11 q14`)** | 52,070 B | 3.38M | 1.90M / 0.61M | — |
| **128-bit (`b12 q18`)** | **67,670 B** | **4.03M** | 2.31M / 0.62M | 11.30–11.36 s † |

- **Unhinted on-chain deposit bottleneck (measured):** Reference Yul `x^(1/3)` addition chain costs **268.2k gas/compression** → `8.62M` single insert, `24.24M` `B = 32` compaction (`808k/deposit`), and `41.19M` `B = 64` compaction (**exceeds 30M tx cap**). Solved in Experiment 24 (§17).

---

## 17. Experiment 24: Optimizing Rescue-Prime On-Chain Deposit Gas

Solves Experiment 23's 268k on-chain Rescue deposit bottleneck with three trustless techniques (all using feed-forward compression `Tr_8(π(a || b) + (a || b))` with `permute⁻¹` non-invertibility regression tests). Artifacts: [`research-archive-exp24`](https://github.com/bensprks/monad-pq-zk/tree/research-archive-exp24/research/exp24-rescue-deposits).

1. **Idea 1 (`RescueHinted`):** Since `gcd(3, P − 1) = 1`, `y ↦ y^3 mod P` is a bijection. Caller supplies the 128 unique inverse-S-box outputs (`512 B`/comp); Yul checks branchless SWAR `< P`, exact framing, and `y^3 == state mod P` (zero trust). Beats meet-in-the-middle round hints (`165.6k` vs `173.5k` charged).
2. **Idea 2 (`RescueHintedSwar`):** Fuses Idea 1 with column-major **3-lane 85-bit SWAR MDS** (`16 · (P − 1)^2 + 2(P − 1) < 2^66 < 2^85`, zero cross-lane carry) and an 8-row final matvec. Passes 7/7 Foundry suites and **536/536 structured mutations**.

**Measured on `anvil --network monad` (`gas_limit` billing, `floor_binds = false`):**

| Metric | Exp 23 Baseline | Idea 1 (`RescueHinted`) | **Idea 2 (`RescueHintedSwar`)** | Exp 20 Poseidon2 FF |
|---|---:|---:|---:|---:|
| Compression exec / charged gas | 268.2k / 268.2k | 157.4k / 165.6k | **61.1k / 69.3k (−74%, 3.9×)** | 49.4k / 49.4k |
| Single depth-32 insert (LL / fresh) | 8.62M / 8.63M | 5.34M / 5.36M | **2.26M / 2.28M** | 1.62M / 1.63M |
| `B = 32` compaction / amort. LL | 24.24M / 807.5k | 15.01M / 516.3k | **6.34M / 245.7k** | 4.55M / 192.1k |
| `B = 64` compaction / amort. LL | 41.19M ‡ / 693.6k | 25.49M / 445.7k | **10.76M / 215.6k** | 7.71M / 170.5k |
| Pool runtime (`L0Pool32` / `64`) | 77.9 KB | 10.8 KB | **16.9 KB** | 23.4 KB |

3. **Idea 3 — STARK-proved batch compaction (projected, with Idea 2 fallback):** Reusing `HidingFriPcs` (`UniStarkVerifier`) + on-chain Keccak L0 check + post-commit `KoalaBear⁵` RLC projects **143.6k → 72.1k/deposit** (100b) and **176.2k → 76.6k/deposit** (128b) for `B = 32..256` (`3–13 s` native 4-core).

---

## 18. Experiment 25: Athena `RESCUE(p, 24, 8)` True Capacity-8 Sponge (v1 Candidate)

Eliminates Experiment 23/24's feed-forward mode caveat by benchmarking Athena's **100% unmodified `RESCUE(p, 24, 8)` true capacity-8 sponge** (`t = 24, r = 16, c = 8, α = 3, 8` rounds, `TEST_VECTORS[24]` verified):

```text
compress24(left, right, domain_tag) =
    permute_24(unpack8(left) || unpack8(right) || [domain_tag, 0, 0, 0, 0, 0, 0, 0])[0..8]
```

with `DOMAIN_LEAF = 1`, `DOMAIN_NODE = 2`, `DOMAIN_NH = 3`, `DOMAIN_PK = 4` (`~2^124` collision, `~2^248` preimage, rated **Encouraged** by Athena v1.0.1 with zero mode gap and zero AIR feed-forward carry columns). Artifacts: [`research-archive-exp25`](https://github.com/bensprks/monad-pq-zk/tree/research-archive-exp25/research/exp25-rescue24-sponge).

- **Deposits (`Rescue24HintedSwar`, measured):** `768 B` inverse-S-box hints/comp + 3-lane 85-bit SWAR `24 × 24` MDS (`24 · (P − 1)^2 + (P − 1) < 2^66.6 < 2^85`). 6/6 Foundry tests pass (Athena `t = 24` vector, `P − 1` boundary, `permute_24⁻¹` capacity-IV non-invertibility + domain separation, depth-32 insert & `B = 32` compaction, 100% mutation rejection):
  - **121.8k** charged (`109.6k` exec) per compression; **3.94M** single depth-32 insert (`24.8 KB`);
  - `B = 32`: **11.07M** (36.9% cap) → **393.3k** amortized LL (`418.3k` fresh), `26.5 KB` pool;
  - `B = 64`: **18.79M** (62.6% cap) → **341.1k** amortized LL (`362.0k` fresh), `26.5 KB` pool.
- **Withdrawals (`Rescue24WithdrawAir`, `k = 1`, `2^9 × 70` cols, 152 deg-≤3 constraints, measured):** Custom packed-constant wide-layout evaluator shrinks verifier bytecode to **77,080 B** (58.8% of 128 KiB cap — 30 KB smaller than Rescue-16). Real Plonky3 `HidingFriPcs` proofs (`g24`/`g20`, arity 4, final 32, 3 proofs each; 8/8 flips, 26/26 `pi+1`, 64/64 `x+p` rejected):

| Config (`2^9 × 70`, `77.1 KB` runtime) | Proven Bits | LDE | Proof Bytes | `charged_gas_max` (spread) | PCS / STARK Exec | Native 1t (`g24`) | Browser 4t (proj.) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **`R24_100B11V`** (`b11 q14`) | **100.98** | `2^21` | **59,740 B** | **3.77M** (0.51%) | 2.00M / 0.77M | 9.46 s | ~9.7–10.0 s |
| **`R24_100B10V`** (`b10 q16`) | **103.98** | `2^20` | **63,652 B** | **4.00M** (0.58%) | 2.17M / 0.77M | 7.35 s | ~5.5–7.0 s |
| **`R24_128B11V`** (`b11 q20`) | **128.00** | `2^21` | **80,884 B** | **4.69M** (0.89%) | 2.60M / 0.78M | 9.92 s | ~11.0–11.5 s |
| **`R24_128B10V`** (`b10 q22`) | **128.00** | `2^20` | **84,796 B** | **4.93M** (0.19%) | 2.76M / 0.78M | 4.53 s | ~6.5–8.0 s |

**Head-to-head summary (measured on Monad, long-lived, `B = 64` batched deposits):**

| Metric | **Athena `RESCUE(p, 24, 8)` Sponge (§18)** | Rescue `t = 16` FF (§§16–17) | Poseidon2 `t = 16` FF (§14) |
|---|---|---|---|
| Athena rating / mode | **"Encouraged" (unmodified sponge)** | "Encouraged" sponge (*FF unreviewed*) | "Adequate" (published FF) |
| 100-bit withdrawal | **59.7 KB / 3.77M** (`b11 q14`) | 50.9 KB / 3.29M | 49.5 KB / 4.00M |
| `B = 64` deposit (amort. LL) | **341.1k** (`18.79M` tx) | 215.6k (`10.76M` tx) | 170.5k (`7.71M` tx) |
| **100-bit pair total (`B = 64`)** | **4.11M** *(beats Poseidon2!)* | 3.51M | 4.17M |
| **128-bit pair total (`B = 64`)** | **5.03M** (`b11 q20`) | 4.25M | 4.87M |
| Verifier / Pool bytecode | **77.1 KB / 26.5 KB** | 107.1 KB / 16.9 KB | 64.3 KB / 23.4 KB |

**Selection:** Adopt unmodified Athena **`RESCUE(p, 24, 8)` true capacity-8 sponge** + **`Rescue24HintedSwar` batched `L0 → L1` deposits** on canonical **`HidingFriPcs` / `UniStarkVerifier`** (100% Keccak-256 PCS & Fiat–Shamir, proven Johnson bounds, statistical ZK) as the v1 privacy-pool reference architecture, with a V1→V2 shielded rollover path.

*v1 production hardening (shipped in `src/`):* `Rescue24WithdrawVerifier` extends the Experiment 25 AIR from `70` → **`73` columns** (`164` constraints) with full 60-bit integer value conservation (3 simultaneous 30-bit accumulators + bit-carry chain, symbolically verified in `test/Rescue24.halmos.t.sol`) and **`32` public inputs** (binding the 160-bit recipient address as `6 × 27-bit` limbs). Measured on `anvil --network monad`, `Rescue24Withdraw100Verifier` (`83,535 B` runtime) verifies `59.6–60.6 KB` proofs at **`3.80M` max charged gas** (`0.66%` spread).

---

## 19. Experiment 26: BEEP (2026/2930), Affine Combiners (2026/2863), 248-bit Leaf Salt & Concrete QROM Soundness

Evaluates whether pairing `v0.2.0` (`HidingFriPcs` over `KoalaBear⁵` + 32-byte Keccak-256) with **BEEP** (Bloemen–Garreta, ePrint [2026/2930](https://eprint.iacr.org/2026/2930)), **Affine Combiners** (Chiesa–Weissenberg–Yogev–Zheng, ePrint [2026/2863](https://eprint.iacr.org/2026/2863)), and **248-bit leaf salts (`SALT_ELEMS = 8`)** beats stock `v0.2.0` at **≥128 proven classical bits and a strict ≥64.0-bit concrete QROM floor** on `Rescue24WithdrawAir` (`2⁹ × 73`, 36 sponges, 8 quotient chunks, 206 batched functions) and the `quantum-pools` 2-tree shape (`2⁹ × 74`, 64 sponges, 208 batched functions).

### 19.1 Primary-Source Theorem & Concrete-Constant Audit

1. **Concrete QROM Soundness Floor ([CMS19](https://eprint.iacr.org/2019/834), Theorem 8.6 & §8.5.1):**
   For a BCS-compiled IOP with round-by-round algebraic error `ε_rbr` and `λ`-bit random oracle (`λ = 256` for 32-byte Keccak-256), CMS19 §8.5.1 proves `ω*_D(G_BCS, t) ≤ 6·(t²·ε_rbr + 4·t³/2^256)` (with PoW grinding `2^(-b)` multiplying `ε_i`, so Grover halves `b → b/2` alongside the quadratic IOP loss). Requiring each term `≤ 1` yields the concrete QROM floor:
   $$\lambda_{\mathrm{QROM}} = \min\!\left(\frac{-\log_2(\varepsilon_{\mathrm{rbr}}) - \log_2 6}{2},\; \frac{256 - \log_2 24}{3}\right) = \min\!\left(\frac{\text{RBR} - 2.585}{2},\; 83.74\right)\text{ bits.}$$
   Clearing **≥ 64.0 concrete QROM bits** therefore requires uncapped **`RBR ≥ 130.59` bits** on every round (`prover/src/stark_gen.rs::qrom_soundness_bits`).
2. **248-bit Leaf Salt (`SALT_ELEMS = 8`) Fixes the QROM Salt HVZK Gap:**
   At `SALT_ELEMS = 5` (`P⁵ ≈ 2^154.94`) and `b = 11` (`N_leaves ≈ 2^22.3` across input + FRI trees), the salt-only QROM HVZK distinguishing bound `q · √(N_leaves · P⁻⁵) ≈ q · 2⁻⁶⁶·³` is already `~0.20` at `q = 2⁶⁴` quantum queries. Increasing `SALT_ELEMS` from `5 → 8` (`P⁸ ≈ 2^247.91`, 32 B/leaf) lifts this bound to **`q · 2⁻¹¹²·⁸`** (`< 2⁻⁴⁸` at `q = 2⁶⁴`) for `+1,008–1,104 B` (`+18k–45k` gas) and keeps 100% stock Plonky3 `MerkleTreeHidingMmcs` compatibility. *(Note: the compiled salted-Merkle/Fiat–Shamir HVZK proof remains an open pre-audit item, §13.)*
3. **ePrint 2026/2863 (Affine Combiners — Concrete, Non-Asymptotic):**
   Theorem 4.10 (eq. (4.13)) gives an explicit finite MCA bound with 1-coordinate agreement loss (`s = 1`) for any `(m, D, B)` satisfying interpolation inequality (4.5) and `B² > n(d + 1)`:
   $$\varepsilon_{\mathrm{aff}} \le \frac{\lfloor n(B-d-1)/(B^2-n(d+1)) \rfloor \max(q, \binom{n}{2}) + D^2 + 4 d^2 M^2 D^3 (n/(A-B))^2}{q^2},$$
   extended to equal input degrees (`+ℓ₀/q`, Theorem 5.1) and `2^r`-way interleaved folding (`r·ε_eq`, degree `+r`, loss `r`, Theorem 5.2). Because full-set MCA implies weighted agreement with loss `s/n_j` per round (`∑ s/n_j < 2/n_final`), `2026/2863` compiles cleanly to FRI with non-compounding degree growth (`+1` for arity 2, `+2` for arity 4 → `final_len = 67` vs `64`, `+60 B`). Over `KoalaBear⁵` (`q >> binom(n,2)`), `ε_aff ≈ ℓ/q` reaches **`143–147` bits** per batch/fold step with zero OOD/batch/commit grinding. **Subtle low-rate limitation found:** interpolation inequality (4.5) requires `m ≤ 3·d·√ρ`, which at small final-round degree `d = 32` (`b = 11`) forces `A/n ≥ 1.25·√ρ` (worse query rate than stock `v0.2.0` `m = 3`), and at `d = 64` allows `1.12·√ρ` (`5.30` bits/query vs stock `v0.2.0`'s `5.28` bits/query — **zero queries saved**).
4. **ePrint 2026/2930 (BEEP — Concrete, Lean 4 Verified) & ePrint 2026/3053 (DEEP Revisited):**
   Scalar BEEP (Theorem 3.4, `worldfnd/BEEP`) gives DEEP error `(M·L)³·((ℓ-1)/q)^m / (t(t-1))` and folding error `(⌊δn⌋ + 1)/q` (`134–138`b on `KoalaBear⁵`, zero agreement loss, zero degree growth); Affine BEEP (Theorem 5.3) gives DEEP error `(q²L)³·((ℓ+1)/q)^m / (t(t-1)(t-N))` and folding error `< 2/q` (`153.9`b on `KoalaBear⁵`, `122.95`b on `KoalaBear⁴`, requiring `q ≥ (δn+2)(δn+1)/2`). **Hard FRI mismatch:** BEEP requires enforcing `m = 4–5` DEEP evaluations on every folded codeword; WHIR/Ligerito/BaseFold piggyback these onto their running sumcheck, whereas FRI (`HidingFriPcs`) must add `m` DEEP quotients per query per fold round (`+200–450k` EVM gas + `+320–600 B`). Moreover, BEEP's general `b`-fold (Theorem 6.8) scales as `(|Z|)_{b+1}·L'^{b+1}` (vacuous for batching `B = 206` functions), while `2026/3053` Theorem 3.1 needs `t₁ + t₂ ≥ 5` OOD evaluations of all `206` functions (`~20 KB` extra calldata). Over `KoalaBear⁴` (`|F| ≈ 2^123.95`), neither BEEP nor Affine reaches `RBR ≥ 130.59`b without `>280M` grinding hashes across ALI (`109.3`b), DEEP (`103.5`b), batch (`115`b), and commit (`122.95`b).

### 19.2 Head-to-Head Results & Verdict

Two stock-`v0.2.0` parameter findings changed the baseline dramatically:
1. On `2⁹ × 73` (`8` quotient chunks) over `KoalaBear⁵`, `deep0 = 133.5–134.0` bits with **`ood_pow = 0`** (eliminating `v0.2.0`'s unneeded `2²⁴` OOD grind).
2. Using `log_final_poly_len = 6` (`f = 64`, 2 arity-4 FRI rounds `(2, 2)` instead of 3 rounds `(2, 2, 1)`) drops an entire FRI Merkle opening round (~7.5 KB and ~400k gas saved).

All Monad gas figures below are measured on `anvil --network monad` (3 proofs each, `gas_limit` billing, `32/32` byte flips, `32/32` `PI+1`, `32/32` `x+p`, and `16/16` non-canonical 248-bit leaf salts rejected); browser figures are medians of 3 runs in 4-thread headless Chromium (`wasm32 + simd128`, byte-identical to native). Affine/BEEP EVM execution deltas are **estimates** from measured `KoalaBear⁵` kernel costs (`725` gas/mul × `16` muls/query for query-dependent affine batch weights `W_u(x)`).

| Candidate (`Rescue24WithdrawAir` `2⁹ × 73` & `quantum-pools` `2⁹ × 74`) | Label | Classical / CMS19 QROM | QROM Salt HVZK | Proof (B) | Monad Charged Gas (spread) | Browser 4t (`73c` / `74c`) | Peak WASM RAM |
|---|---|---:|---:|---:|---:|---:|---:|
| **`v0.2.0` `100`b** (`b11 q14 f32`, `s=5`, `pow 24/24/20/24`) | measured | 100.98b / 49.20b | 66.3b | 47,834 | 2.77M (0.51%) | 3.96 s / — | 132 MiB |
| **`v0.2.0` `100`b + `SALT=8`** (`Rescue24Withdraw100Verifier`) | measured | 100.98b / 49.20b | 112.8b | 48,834 | 2.78M (0.30%) | 3.83 s / — | 138 MiB |
| **Adopted: `v0.2.0` + `SALT=8` `128`b (`b11 q21 f64`, `pow 0/24/18/21`)** (`Rescue24Withdraw128Verifier`, `85.4 KB` runtime) | **measured** | **128.0b / 64.46b** (`131.5` RBR) | **112.8b** | **59,468** | **3.32M (0.50%)** | **3.57 s / 2.70 s** | **138 MiB** |
| **Adopted fast-browser: `v0.2.0` + `SALT=8` `128`b (`b10 q23 f64`, `pow 0/22/16/21`)** | measured (PCS+browser) | **128.0b / 64.46b** (`131.5` RBR) | **113.3b** | **61,500** | **~3.42M** *(PCS `1.71M` + STARK `0.70M`)* | **1.23 s / 1.22 s** | **75 MiB** |
| **Exp 26: Pure `2026/2863` Affine + `SALT=8`** (`b11 q21 f67`, `pow 0/0/0/21`) | estimate + browser proxy | 128.0b / 64.4b | 112.8b | ~59,528 (+60 B) | ~3.53M (**+210k worse**) | ~2.41 s / — | 132 MiB |
| **Exp 26: `2026/2863` Batch + BEEP-FRI (`2026/2930`) + `SALT=8`** (`b11 q20 f64`, `pow 0/0/0/22`) | estimate | 128.0b / 64.4b | 112.8b | ~57,684 (-1.8 KB) | ~3.64M (**+320k worse**) | ~2.4 s / — | 132 MiB |

**Verdict (Clean Subset Adopted):**
- **Drop BEEP (`2026/2930`) and Affine Combiners (`2026/2863`) for `KoalaBear⁵` FRI:** Both lose on Monad gas (`+210k` to `+320k`) and break stock Plonky3 `HidingFriPcs` compatibility while saving `< 1 s` on an already sub-3.6 s (or 1.22 s at `b = 10`) browser proof. (Both remain strong candidates if a future v2 switches to a sumcheck-based PCS like WHIR/Ligerito over a 128-bit field.)
- **Adopt `SALT_ELEMS = 8` (248-bit leaf salt, `CONFIG_DOMAIN` v3) + `Rescue24Withdraw128Verifier`:** Delivers **128 proven classical bits**, **64.46 concrete CMS19 QROM bits**, and a **`> 2^112` QROM salt HVZK bound** on 100% stock Plonky3 `HidingFriPcs`, at **59.5 KB / 3.32M Monad gas / 2.70–3.57 s browser** (`b = 11`) or **61.5 KB / ~3.42M gas / 1.22–1.23 s / 75 MiB RAM** (`b = 10`).
