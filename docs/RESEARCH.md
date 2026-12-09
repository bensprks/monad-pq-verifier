# Architecture Research & Design Rationale

This document summarizes the benchmarking and audit experiments used to select the verifier architecture for Monad: experiments 01–11 (archived at git tag [`research-archive`](https://github.com/bensprks/monad-pq-verifier/tree/research-archive)), experiment 12 (LeanZK, §6, archived at [`research-archive-exp12`](https://github.com/bensprks/monad-pq-verifier/tree/research-archive-exp12/research/lean-zk)), experiment 13 (§7, [`research-archive-exp13`](https://github.com/bensprks/monad-pq-verifier/tree/research-archive-exp13/research/exp13-keccak-air)), experiment 14 (§8, [`research-archive-exp14`](https://github.com/bensprks/monad-pq-verifier/tree/research-archive-exp14/research/gkr-keccak)), and experiment 15 (§9, [`research-archive-exp15`](https://github.com/bensprks/monad-pq-verifier/tree/research-archive-exp15/research/exp15-browser-ram)).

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
| **Proof Soundness (`HidingFriPcs`, `100` profile)** | Plonky3 `HidingFriPcs`, `KoalaBear⁵` (`\|F\| ≈ 2^155`), Johnson bound (`DKT26`/`BCHKS25`), Keccak-256 | ≥100 bits IOP (100.0 compiled) | ~50 bits (CMS19 Thm 8.6; `~2^50` sequential Keccak queries) |
| **Proof Soundness (`HidingFriPcs`, `128` profile)** | Same + fold-round grinding | ≥128 bits IOP (127.3 compiled) | ~64 bits (`~2^64` sequential Keccak queries) |
| **Proof Soundness (LeanZK, modeled `100`/`128` profiles)** | Plonky3 `p3-security` Johnson bound over proxy AIRs (unconstrained lookup stand-ins); outer `IStarkVerifier` must enforce `ood_pow_bits`, live LogUp constraints, and `Z_S` boundaries to inherit | Modeled ≥100 / ≥128 bits | Modeled ~50 / ~64 bits |
| **Zero-Knowledge (`HidingFriPcs`)** | 2× trace randomization, 5 random codewords, randomizer poly, 155-bit salted Keccak leaves, OS CSPRNG | Statistical HVZK (classical ROM) + 256-bit preimage | Salt-only QROM bound grows as `q·√(N_in·2⁻¹⁵⁵)` (vacuous near `2⁶⁶` quantum queries; see [`LEANZK_HVZK.md` §11.3](LEANZK_HVZK.md) for enlarging input salts to 9 elements / 279 bits or crediting mask entropy) |
| **Zero-Knowledge (LeanZK candidate, §6)** | Last `r_T = 2(Q + 2·ext)` trace rows random (`≥ 2(Q + ext)` required), `d` quotient chunks with telescoping masks (`r_q = 2(Q + ext) ≥ Q + ext`), one full-degree randomizer `R` (`α ∉ F_p`), 155-bit salted Keccak leaves | **Candidate only** (draft ROM proof in [`LEANZK_HVZK.md`](LEANZK_HVZK.md); external cryptographic review pending) | Same 155-bit salt QROM caveat as `HidingFriPcs`; external review pending |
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

LeanZK is kept out of `src/` as a documented research candidate until its draft HVZK proof ([`LEANZK_HVZK.md`](LEANZK_HVZK.md)), external review, and end-to-end `IStarkVerifier` comparison are complete; `src/` on `main` ships the single canonical `HidingFriPcs` verifier (`33.2 KB`).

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
   - LeanZK's statistical ZK draft ([`LEANZK_HVZK.md`](LEANZK_HVZK.md), proving conditions `r_T ≥ 2(Q + ext)`, `r_q ≥ Q + ext`, and `α ∉ F_p` in the programmable ROM) awaits external cryptographic review.
   - The STARK-side changes (random rows, `Z_S`, masked quotient chunks, `ood_pow_bits` grinding, relocating `when_last_row()` off the `r_T + 1` skipped rows, and live LogUp constraints) belong to the outer `IStarkVerifier` and application AIR, not yet in this repo.
   - Sizes and prover costs come from proxy AIRs of each design's shape (Experiment 12's raw scripts/data are archived permanently at git tag [`research-archive-exp12`](https://github.com/bensprks/monad-pq-verifier/tree/research-archive-exp12/research/lean-zk)).

---

## 7. Experiment 13: Real Narrow Keccak AIRs, LogUp vs Lookup-Free

Experiments 10 and 12 sized Keccak AIRs from proxies with each design's shape. Experiment 13 builds real ones: three AIRs for 20 Keccak-f[1600] permutations over KoalaBear at the pinned Plonky3 revision, proved under `HidingFriPcs` (KoalaBear⁵, 32-byte Keccak-256 trees), with the PCS openings verified by `HidingFriVerifier` on `anvil --network monad`. AIR code, scripts and machine-readable results are on branch [`research/exp13-keccak-air`](https://github.com/bensprks/monad-pq-verifier/tree/research/exp13-keccak-air/research/exp13-keccak-air).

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

## 9. Experiment 15: Streaming Prover Memory and Live Grinding

Experiment 12's gas-cheapest picks measured 2.45–3.29 GiB of wasm32 memory, and their browser times were projections from single-thread runs and an assumed grinding rate (§6). Experiment 15 adds a streaming commitment path to Plonky3's FRI PCS, measures proving and grinding in real browsers, and ships a static benchmark page for named devices. Code, page and raw results are on branch [`research/exp15-browser-ram`](https://github.com/bensprks/monad-pq-verifier/tree/research/exp15-browser-ram/research/exp15-browser-ram).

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

## 14. Experiment 20: Statement Shrink

What is the smallest withdrawal statement that keeps the application's soundness and long-term privacy, and does any such statement meet the target: a proof of 55–65 KB, 3.5–4.5M Monad gas (verification including calldata, `gas_limit` billing), complete statistical zero knowledge, a desktop browser prover within 10 s and 500 MiB, proven soundness at 100 and 128 bits, and Keccak-256 for Fiat–Shamir and long-lived application state?

Today's statement is 20 Keccak-f[1600] permutations: the note `P = K(n‖s)`, the leaf `L = K(value‖label‖P)`, 16 nodes of a 4-ary Keccak-256 tree of depth 16, the nullifier `NH = K(n)` and the change note `C' = K(value'‖label‖P')`. It is arithmetized as Experiment 13's lookup-free `register-file` AIR (§7): 441 columns × 2^13 rows (7,680 used), 770 constraints of degree 4.

Scripts, data and the machine-readable shapes (`shapes.json`) are on branch [`research/exp20-statement-shrink`](https://github.com/bensprks/monad-pq-verifier/tree/research/exp20-statement-shrink/research/exp20-statement-shrink).

Labels: **proven** (cited literature), **proven here** (our argument, unreviewed), **measured**, **estimated** (a model calibrated on measurements), **conjectured** (never counted towards a result). Unless a cell says otherwise, table entries are estimated.

**Verdict.**

- **No statement that evaluates Keccak-f in the circuit meets the target with any Keccak AIR built so far.** Shrinking the statement from 20 permutations to 2 cuts trace cells 8–10× but verification gas by only 16–23%.
  - With `HidingFriPcs` at 100 bits, it goes from 150 KB and 11.90M gas to 101 KB and 9.55M (measured openings plus estimated constraint evaluation, §14.8).
  - With LeanZK, from 9.70M to 8.19M (estimated).
  - The Keccak AIR, not the permutation count, sets the cost. At 100 bits with LeanZK, its 441 opened columns cost 55 KB and 2.8M gas, and evaluating its 770 constraints at the out-of-domain point costs 4.0M gas (from measured op counts and op gas). Neither depends on the trace height.
- **The hash that keeps withdrawals private in the long run must be evaluated inside the proof** (proven here, §14.3). So "Keccak for notes and nullifiers" keeps at least 2 Keccak-f permutations, and their AIR, in every such statement. Only the membership tree can move to another hash.
- **To approach the target while keeping Keccak-hidden notes**, three pieces would be needed together:
  - a new Keccak AIR built for verifier cost: ≤ 150–200 columns and ≤ ~1M gas of constraint evaluation for 2 permutations in ≤ 2^12–2^13 rows. That is 2–3× narrower and ~4× cheaper to evaluate than Experiment 13's, and no such AIR exists;
  - LeanZK, whose zero-knowledge proof is unreviewed (§6);
  - a non-Keccak membership tree.
  - Together they would land at ~55–75 KB and ~4.3–5.7M gas at 100 bits (estimated), at best touching the target. At 128 bits the same design is ~74–97 KB and ~5.3–6.8M gas.
- **Dropping Keccak from the circuit meets the target at 100 bits with today's `HidingFriPcs` (measured), and misses it by 1–10% at 128 bits.** An all-Poseidon2 statement puts notes, nullifier and tree under Poseidon2-KoalaBear. Its membership core was built as a 64-row AIR, proved, and verified on `anvil --network monad` by a generated verifier that fits in one contract (§14.8):
  - **100 bits:** 49.5 KB and 4.00M gas (re-measured with feed-forward compression, §14.8). The prover takes 8.5–9.8 s and 56 MiB in Chromium (measured on the same trace shape prior to the +8-add feed-forward fix).
  - **128 bits:** 65.7 KB and 4.70M gas, with the prover at the 10 s limit (7.6–10.4 s over 3 seeds). With more headroom: 68.6 KB and 4.94M at ≤ 5.3 s.
  - **Heavier grinding at 128 bits (§14.9)** reaches 62.3 KB and 4.56M at query PoW 28 (measured). It needs a grinder 3.5–7.5× faster than the CPU one in Chromium to stay within 10 s. WebGPU could supply that, but its rates are unmeasured.
  - **With a two-element PoW witness** (a small protocol change), query PoW 32 at b13 gives 58.6 KB and 4.31M (measured stand-in), inside on bytes and gas. But its prover already takes 10.3 s in Chromium before grinding.
  - The note, nullifier and change-note rows are not built. They fit in the same 64 rows and add an estimated ~0.5 KB and ≤ 0.1M gas.
  - **Departures:**
    - application state (notes, nullifiers, tree root) is Poseidon2, not Keccak-256; Fiat–Shamir and the proof's Merkle trees stay Keccak-256;
    - long-term privacy rests on Poseidon2's one-wayness. The Athena Consortium rates Poseidon2 Adequate, below Rescue and BLAKE2 (§14.10);
    - a deposit's tree insert costs 1.62M gas with our reference Yul, against 65–78k for today's Keccak tree (measured). Batched compaction brings it to 170–217k per deposit (measured, §14.9), with deposits withdrawable once compacted. A hidden L0 branch that removes the wait costs every withdrawal ~0.9M (measured).
  - This is the open decision in §14.10.

### 14.1 Method

- **Query counts.** Plonky3's `p3-security` at the pinned revision (Johnson-regime list decoding) with the uni-STARK's grinding sites (OOD, batching, commit, query). The solver reproduces all 540 query counts of Experiment 13 exactly. LeanZK is charged one extra constraint degree for `Z_S`, as in §7.
- **PCS gas and proof bytes.** The fitted `HidingFriVerifier` execution-gas model (§4; held-out error < 2%), generalised to several matrices per tree, plus calldata billed as `21,000 + max(4·tokens + execution, 10·tokens)` at 3.98 tokens per byte.
  - Calibration against the four measured `UniStarkVerifier` openings at 2^13 rows (26 queries): PCS execution within 2–3%, proof bytes within 1.5–4%, charged gas 2.5–4.5% low.
  - Outside that range the model is less reliable. On the measured 2^6-row test openings (blowup 4, 8 queries, 6–10 matrices) it is 14–17% low on PCS execution, 0–10% low on proof bytes and 11–13% low on charged gas. The all-Poseidon2 statement lies there, so it is measured end to end (§14.8). Every measured miss so far is an underestimate, so it can only widen the gap for the statements that miss the target.
  - LeanZK is modelled as the same verifier without trace doubling, random codewords or the random tree, with the quotient chunks and `R` in one tree. LeanZK is not in `src/`, so these are projections.
- **STARK-side gas.** 50k + 2.6k per query, fitted on the measured `UniStarkVerifier` rows, plus constraint evaluation.
  - Constraint evaluation is priced from the AIR's operation counts (Experiment 13's counter, structural CSE) at **measured** `KoalaBear5` op gas (main, isolated loops, via-IR): extension × extension multiply 675, extension × base constant 190, add 62, subtract 53.
  - On top of those: a fold of 737 per constraint, and 737 per coefficient for periodic columns evaluated by Horner as the generator does.
- **Browser prover.** Commit, FRI and grinding coefficients fitted on Experiment 15's Chromium (4 threads, streaming prover) phase timings, with per-cell commit cost falling with width to match Experiment 13's measured wasm32 time of the 441-column AIR (±30%).
  - Constraint evaluation in the prover follows Experiment 13's wasm32 timings. Grinding runs at 18.0 MH/s (measured, §9).
  - At 2^6 rows and blowup 2^13–2^14 the model is 1.8–2.3× optimistic (§14.8).
  - Picks are the cheapest charged gas at ≤ 10 s projected and ≤ 500 MiB, over log blowup 1–18 (trace plus blowup ≤ 2^24), fold arity 4 and 8, final polynomial 4–64, and four grinding presets (query/side/commit PoW bits 16/16/0, 20/20/16, 24/24/20, 26/24/20).
  - Server-side picks without the time cap are in the data.

### 14.2 Where the gas goes

Today's statement on Experiment 13's AIR, re-priced on the current verifier (`HidingFriVerifier` after #24), cheapest pick within the projected 10 s:

| Layout | Bits | FRI | Proof | Charged gas | of which constraint evaluation |
|---|---:|---|---:|---:|---:|
| `HidingFriPcs` | 100 | b6, arity 8, q26, g24 | 146.8 KB | 11.74M | 4.03M |
| `HidingFriPcs` | 128 | b6, arity 8, q36, g24 | 191.8 KB | 14.04M | 4.03M |
| LeanZK | 100 | b8, arity 8, q21, g20 | 108.9 KB | 9.70M | 4.08M |
| LeanZK | 128 | b8, arity 8, q29, g20 | 140.9 KB | 11.24M | 4.08M |

Constraint evaluation of the `register-file` AIR (op counts **measured** by Experiment 13's counter, op gas **measured**):

| Item | Count | Gas | Share |
|---|---:|---:|---:|
| extension × extension multiply | 3,544 | 2.39M | 59% |
| extension × base constant | 2,139 | 0.41M | 10% |
| add / subtract | 7,661 | 0.47M | 12% |
| fold `acc·α + c` | 770 | 0.57M | 14% |
| 16 periodic selectors (Horner, 16 coefficients each) | 256 | 0.19M | 5% |
| **total** | | **4.03M** | |

The generated verifier for this AIR would not fit in one contract as straight-line code: Experiment 13 projected ~227 KB, or ~95 KB as a table-driven evaluator, against the 128 KiB limit.

Where today's statement spends it (LeanZK, at the picks above):

| Part | 100 bits | 128 bits |
|---|---:|---:|
| 441 columns: opened values at `ζ` and `gζ`, row openings | 54.6 KB, 2.78M | 68.6 KB, 3.40M |
| constraint evaluation | 4.03M | 4.03M |
| queries, FRI rounds, fixed (with one column) | 54.3 KB, 2.88M | 72.3 KB, 3.81M |

Unit costs (estimated from the model):

- each column opened at two points costs 40 B of claims, 4 B per query and ~1.2k + 112 gas per query;
- each query costs 1.8–2.9 KB and 68–111k gas of Merkle paths and FRI folding at 2^18–2^20 LDE rows;
- constraint evaluation is a fixed cost per AIR, independent of the number of rows.

The statement size enters only through the trace height. That height sets the Merkle depth and the number of FRI rounds, and the prover budget then caps the blowup and with it the query count.

### 14.3 Which hashes must stay in the circuit

**Proven here (unreviewed).**

1. **The membership tree carries no secret.** Its leaves are public at deposit (the contract computes `L` from `value`, `label` and the depositor's `P`). Privacy of a withdrawal therefore rests on the proof's zero knowledge and on the hiding of `P`, `NH` and `C'`, not on the tree hash.
2. **The tree hash is needed for soundness only.** It must be collision resistant against leaves the attacker chooses through deposits. An attacker controls `P` freely, so tree inputs are effectively arbitrary 256-bit values and the generic collision bound applies: 2^128 classical for 256-bit digests.
3. **The note hash must be evaluated in the circuit.** The deposit publishes `P`; the withdrawal publishes `NH` and `C'`. The withdrawal circuit must recompute all three from the secrets (`n`, `s`, `value'`, `P'`) to bind them to the spent note. Whichever hash hides those secrets is therefore evaluated in the circuit. Choosing Keccak for long-term privacy puts Keccak in the circuit; the tree hash, which hides nothing, is the only one that can be swapped out.
4. **Minimum in-circuit Keccak.** With Keccak for notes and nullifiers, the circuit needs:
   - `P‖NH` from one Keccak[c=512] permutation (lanes 0–3 are exactly Keccak-256(n‖s); lanes 4–7 are the nullifier);
   - `C'`.

   That is 2 Keccak-f (1 without change). The tree leaf can be computed by the contract under the tree's own hash from `value`, `label` and the public `P`, so `L` leaves the circuit.

Nullifier soundness needs no collision resistance (proven here): `NH` is a deterministic function of the spent note, so a second spend reveals the same `NH`. A collision only lets someone block another note, which needs a second preimage of a specific honest `NH`.

### 14.4 Fewer permutations, Keccak-256 kept (direction 4)

- **The 4-ary tree is already optimal for Keccak-256.** Its node input is 4 × 32 B = 128 B, within the 136 B rate. A binary tree needs 32 permutations for 2^32 leaves; an 8-ary tree needs 2 permutations per node, so 22 in all.
- **Merging `P` and `NH` saves 1 permutation (20 → 19).** The departure is that `NH` becomes the second half of a 512-bit Keccak[c=512] squeeze rather than Keccak-256 of `n`. Generic security is unchanged: 256-bit preimage, 128-bit collision.
- **Dynamic depth (`⌈log₄ M⌉` for `M` deposits) has no effect at scale.** The trace drops below 2^13 rows only at ≤ 10 permutations, i.e. pools of ≤ 4,096 deposits.
- **Revealing a public subtree root shrinks the anonymity set to the subtree.** It is a privacy relaxation, and storing every subtree root grows with the number of subtrees. Hiding which subtree with a lookup against a public list costs the verifier ~3k gas per entry (estimated).

All of these leave 2^13 rows on Experiment 13's AIR, so verification cost does not change.

### 14.5 Split-hash membership tree (direction 2)

The **dual-root design** keeps the canonical Keccak-256 tree updated at every deposit (long-lived application state, migration and fallback path). Alongside it, the contract maintains a shadow tree under a cheaper hash, and withdrawals prove membership against the shadow root. In-circuit Keccak drops to 2 permutations (§14.3).

- **Soundness.** Withdrawal soundness then also assumes the shadow hash's collision resistance for as long as the pool is live.
- **Kill switch.** A public collision for the shadow hash can switch withdrawals back to the Keccak path, through an on-chain collision bounty. This catches only public breaks: an attacker who finds a collision privately would use it.
- **Departure.** The shadow root is long-lived state that is not Keccak-256.

Tree-hash candidates:

| Hash | Security basis | Collision level | In-circuit cost per node | Verifier constraint cost | Deposit hashing cost (estimated) |
|---|---|---:|---|---:|---:|
| Keccak-256, 4-ary, depth 16 (today) | FIPS 202. Best collision attacks reach 6 of 24 rounds (2^123.5 on SHAKE128, Guo–Liu–Song–Tu, Asiacrypt 2022; 2^232 on SHAKE256, Zhang–Hou–Liu, Crypto 2024) | 128 | 1 Keccak-f: 384 rows × 441 columns | the Keccak AIR | < 0.1k gas/level (opcode); 65–78k per insert with storage (measured, §14.8) |
| TurboSHAKE128 (Keccak-p[1600,12], c = 256), 5-ary, depth 14 | RFC 9861: 128-bit claim for ≥ 256-bit output, NIST PQ level 2. Same 6-round attacks, so a 50% margin against Keccak-256's 75% | 128 | ½ Keccak-f, same AIR | the Keccak AIR | ~15–25k gas/node in Yul, ~0.2–0.35M per deposit |
| Poseidon2-KoalaBear-16, binary, 8-element (248-bit) digests | Algebraic, cryptanalysis only (reference) | ~124 | 1 row × 173 columns (measured AIR) | +~0.5–0.7M gas | 49.4k gas per compression, 1.62M per deposit (measured, reference Yul, §14.8) |
| Ring-SIS / SWIFFT | Worst-case lattice reduction (asymptotic; Lyubashevsky–Micciancio–Peikert–Rosen, FSE 2008). Concrete SWIFFT(64, 16, 257): collisions in ~2^106 time and 2^102 space (generalized birthday, per the paper) | < 128 for SWIFFT; KoalaBear-native parameters need the lattice estimator | ~4–8k cells (bit decomposition of 2 × 64 × 31 bits) | ≥ ~2.8M gas (a dense n² linear map per node row) | ≥ ~2.5M gas per deposit (matrix via `EXTCODECOPY`, ~16 KB) |
| Monolith | Not defined over KoalaBear in Plonky3 (Mersenne31, Goldilocks only) | — | (reference only) | — | — |

Results with Experiment 13's AIR (cheapest within 10 s; LeanZK and `HidingFriPcs`, 100 / 128 bits):

| Statement | Rows | LeanZK 100 | LeanZK 128 | `HidingFriPcs` 100 | `HidingFriPcs` 128 |
|---|---:|---:|---:|---:|---:|
| 20 Keccak-f (today; also 19 with the merge) | 2^13 | 108.9 KB, 9.70M | 140.9 KB, 11.24M | 146.8 KB, 11.74M | 191.8 KB, 14.04M |
| 2 Keccak-f + 15 TurboSHAKE128 nodes (dual root: shadow leaf, 5-ary path of depth 14) | 2^12 | 91.3 KB, 8.94M | 118.0 KB, 10.33M | 127.9 KB, 10.74M | 168.8 KB, 12.79M |
| 2 Keccak-f + Poseidon2 tree in the same trace | 2^10 | 77.0 KB, 8.87M | 98.6 KB, 9.91M | 99.3 KB, 10.02M | 129.5 KB, 11.54M |
| 2 Keccak-f only (no tree; lower bound) | 2^10 | 77.0 KB, 8.19M | 98.6 KB, 9.23M | 99.3 KB, 9.34M | 129.5 KB, 10.86M |
| All-Poseidon2 (the built AIR's shape: 173 columns, 189 constraints) | 2^6 | 33.8 KB, 2.65M | 44.7 KB, 3.20M | 45.9 KB, 3.20M | 62.0 KB, 4.07M |
| All-Poseidon2, **measured** with a deployable verifier, prover ≤ 10 s in Chromium (§14.8) | 2^6 | — | — | **49.5 KB, 4.00M** | **65.7 KB, 4.70M** |

The model's all-Poseidon2 picks (blowup 2^13–2^14) take 11–22 s in Chromium. The measured row is the cheapest configuration within 10 s.

With today's AIR, the split tree saves 8–9% of gas and 12–16% of bytes: not worth a departure on its own.

### 14.6 Membership without in-circuit hashing (direction 3)

None of the options is viable without weakening privacy or the invariants:

- **Post-quantum accumulators.** The lattice accumulator with zero-knowledge membership of Libert–Ling–Nguyen–Wang (Eurocrypt 2016) is a Merkle tree under an SIS hash, proved with a Stern-type argument. It is the Ring-SIS row of §14.5 with a costlier proof system.
- **Committed-set lookups.** A LogUp lookup into the set of leaves costs the prover O(pool size): 2^20–2^32 rows, far beyond a browser. The table commitment would have to be recomputed on every deposit, an LDE plus Merkle tree that cannot run on-chain.
- **Sublinear lookups.** Caulk, cq and the like need KZG or homomorphic commitments, which rely on pairings: not post-quantum, and excluded by invariant 2.
- **Server assistance.** A server that supplies the path removes no in-circuit work. A server that proves for the user learns the user's note.

### 14.7 Re-layout: width, height and degree (direction 1)

The floor of the PCS, calldata and STARK overhead with a negligible constraint polynomial (degree 4), cheapest within 10 s. Constraint evaluation adds to these one for one:

| LeanZK | 100 columns | 200 columns | 441 columns |
|---|---:|---:|---:|
| 2^10 rows | 42.4 KB, 2.29M / 54.3 KB, 2.87M | 52.0 KB, 2.80M / 68.6 KB, 3.60M | 77.0 KB, 4.16M / 98.6 KB, 5.20M |
| 2^12 rows | 50.7 KB, 2.81M / 65.1 KB, 3.56M | 61.5 KB, 3.37M / 81.1 KB, 4.36M | 91.3 KB, 4.91M / 118.0 KB, 6.31M |
| 2^14 rows | 70.6 KB, 3.67M / 93.0 KB, 4.78M | 82.7 KB, 4.37M / 110.0 KB, 5.75M | 117.6 KB, 6.14M / 157.4 KB, 8.09M |

| `HidingFriPcs` | 100 columns | 200 columns | 441 columns |
|---|---:|---:|---:|
| 2^10 rows | 62.0 KB, 3.30M / 80.8 KB, 4.27M | 72.4 KB, 3.84M / 93.6 KB, 4.92M | 99.3 KB, 5.31M / 129.5 KB, 6.83M |
| 2^12 rows | 81.6 KB, 4.24M / 105.4 KB, 5.46M | 93.6 KB, 4.86M / 120.2 KB, 6.20M | 127.3 KB, 6.57M / 165.3 KB, 8.44M |
| 2^14 rows | 103.9 KB, 5.51M / 137.7 KB, 7.30M | 122.1 KB, 6.43M / 163.6 KB, 8.59M | 157.8 KB, 8.21M / 209.8 KB, 10.84M |

(Each cell is 100 bits / 128 bits.)

What a Keccak AIR would need, read off these floors:

- **At 100 bits with LeanZK**, ≤ 4.5M gas and ≤ 65 KB require either:
  - ≤ 2^12 rows, ≤ 200 columns and ≤ ~1.1M gas of constraint evaluation; or
  - 2^13 rows, ~100–150 columns (61–67 KB) and ≤ ~1.0–1.3M gas.
- **At 128 bits with LeanZK**, ≤ 65 KB needs ~100 columns at ≤ 2^12 rows, or ≤ 150 columns at 2^10 rows. Those leave 0.9–1.6M gas for constraints.
- **With `HidingFriPcs`** (today's `src/`):
  - at 100 bits, ≤ 2^10 rows and ~100 columns, leaving ~1.2M gas for constraints;
  - at 128 bits, every cell above exceeds 65 KB, so the statement must be smaller than 2^10 rows. The all-Poseidon2 statement, at 2^6 rows, measures 64.2–68.6 KB (§14.8).

Why Experiment 13's AIR is far from this:

- **Width (estimated from the AIR's structure).** Without a lookup, Keccak's π permutation and θ's column parities make the state ride along every row: 25 lanes × 3 limbs plus 5 parities, 90 columns. The 320-bit work area and the 24 round flags bring it to 441.
- **Verifier cost of bit work.** Each committed bit costs the verifier ~1.4k gas for booleanity and its fold, and each bit operation (xor, and-not) 1–3k gas.
- **Row-type heterogeneity.** The 16 row types each carry their own logic and wiring: ρ offsets differ per lane, so rotations are per-type recompositions, about 1,650 base-constant terms per round. The constraint polynomial therefore contains about one full round of bit work, whatever the trace height.
- **Using a smaller statement's room.** With 2 permutations, the prover's headroom allows ~64–128 rows per round. That could cut the work area to ~40–80 bits per row, but the 90 register columns remain, and selectors for 64–128 row types need closed-form evaluation rather than Horner: Horner would cost P × 737 gas per periodic column, ~3M at P = 64.
- **Design estimate (not built).** ~150–200 columns and ~1–1.5M gas of constraint evaluation for 2 permutations in 2^12–2^13 rows. Plus a Poseidon2 tree region (~0.25M if one round per row), that gives ~55–75 KB and ~4.3–5.7M at 100 bits with LeanZK, and ~74–97 KB and ~5.3–6.8M at 128 bits.

Hypotheses:

| Hypothesis | Result |
|---|---|
| 2 permutations make the trace ~10× smaller | **True for cells, misleading for cost.** Rows fall from 7,680 to 768 (10×, exact), committed cells 8×; verification gas falls 16–23% and bytes 29–32% (estimated), because width and constraint evaluation stay. With `HidingFriPcs`, measured openings give −20% gas and −32% bytes at 100 bits (§14.8). |
| A SWIFFT tree needs ~35–60× fewer cells than 18 Keccak permutations | **Plausible for cells:** 18 Keccak-f are 3.05M cells in Experiment 13's AIR; a Ring-SIS tree is ~64–128k (24–48×, estimated). **False as a route to the target:** SWIFFT's published parameters give ~2^106 collisions, and its dense linear map costs the verifier ≥ ~2.8M gas. |
| Monolith is ~150× smaller than Keccak | **Not applicable:** Monolith is defined over Mersenne31 and Goldilocks, not KoalaBear. One Monolith permutation per row against 169k cells per Keccak-f in Experiment 13 would be ≥ 100× (estimated); reference only. |
| The split design lands at ~65–80 KB and ~4.5–5.5M gas | **False with any built AIR:** 77–91 KB and 8.9M (LeanZK, 100 bits). It holds only with the unbuilt verifier-optimized Keccak AIR above (~55–75 KB, ~4.3–5.7M, estimated). |

### 14.8 Measurements

**Setup.**

- **Verifiers.** Generated by the repository's `UniStarkVerifier` generator (Plonky3 `0d803737`) and run with `scripts/bench_stark.py` on `anvil --network monad`.
  - Charged gas is under `gas_limit` billing, the maximum over 3 independent proofs (spread ≤ 1.1%).
  - Every configuration rejected all its mutations: 8 random byte flips and 64 `x + p` re-encodings, plus 16 public-value increments for the Poseidon2 verifiers.
- **Provers.** Experiment 15's streaming prover with real grinding, timed on 4 cores and 8 GB of the AMD EPYC 4584PX used in §9: natively, and in headless Chromium 159 with 4 threads (wasm32 + simd128).
  - Times are medians of 3 runs per seed (6 natively for the Keccak stand-ins). The grinding draw depends on the seed, so the Poseidon2 configurations near 10 s ran with 3 seeds.
  - Memory is native peak RSS and the wasm instance's peak linear memory.
  - `†`: over the 10 s desktop target.

**Keccak statements.** A verifier for Experiment 13's AIR does not fit in one contract (§14.2), so the openings are measured with a stand-in AIR of the same width and degree: 441 columns, degree 4, 2 constraints, at each statement's height. The full statement's gas adds the `register-file` constraint evaluation, 4.03M (measured op counts × measured op gas). It is therefore estimated from measured parts.

| Statement | Rows | Bits | FRI (g24) | Proof (measured) | Charged, stand-in (measured) | PCS execution (measured) | Statement, + 4.03M | Model (§14.5) |
|---|---:|---:|---|---:|---:|---:|---:|---:|
| 20 Keccak-f (today) | 2^13 | 100 | b6, arity 8, q26 | 150.0 KB | 7.87M | 5.31M | 11.90M | 146.8 KB, 11.74M |
| | | 128 | b6, arity 8, q36 | 198.5 KB | 10.17M | 6.83M | 14.20M | 191.8 KB, 14.04M |
| 2 Keccak-f + 15 TurboSHAKE128 nodes | 2^12 | 100 | b7, arity 8, q22 | 131.5 KB | 6.91M | 4.64M | 10.94M | 127.9 KB, 10.74M |
| | | 128 | b7, arity 8, q31 | 173.0 KB | 8.92M | 5.96M | 12.95M | 168.8 KB, 12.79M |
| 2 Keccak-f only | 2^10 | 100 | b9, arity 8, q17 | 101.3 KB | 5.52M | 3.73M | 9.55M | 99.3 KB, 9.34M |
| | | 128 | b9, arity 8, q24 | 133.3 KB | 6.98M | 4.71M | 11.01M | 129.5 KB, 10.86M |

g24: query, side and commit PoW bits 24/24/20. The model is 2–3.5% low on proof bytes and 1–2% low on statement gas, so §14.2's and §14.5's Keccak rows stand.

The stand-in's provers, one seed (measured):

| Statement | Bits | `HidingFriPcs`: native | Chromium | Chromium memory | LeanZK: native | Chromium | Chromium memory |
|---|---:|---:|---:|---:|---:|---:|---:|
| 20 Keccak-f | 100 | 5.3 s | 11.4 s † | 234 MiB | 5.5 s | 8.2 s | 157 MiB |
| | 128 | 5.2 s | 10.9 s † | 234 MiB | 5.5 s | 8.2 s | 157 MiB |
| 2 Keccak-f + 15 TurboSHAKE128 | 100 | 4.3 s | 8.0 s | 129 MiB | 6.7 s | 7.7 s | 142 MiB |
| | 128 | 3.9 s | 6.8 s | 129 MiB | 4.2 s | 7.5 s | 91 MiB |
| 2 Keccak-f only | 100 | 5.3 s | 9.0 s | 82 MiB | 5.0 s | 10.0 s | 88 MiB |
| | 128 | 5.4 s | 9.7 s | 82 MiB | 4.0 s | 6.1 s | 88 MiB |

The stand-in has 2 constraints, so these times leave out the `register-file` AIR's quotient evaluation, which the model adds from Experiment 13's wasm32 timings. They are lower bounds for the full statements. Even so, today's statement with `HidingFriPcs` misses 10 s at the model's pick.

**All-Poseidon2 statement.**

- **The AIR.** `Poseidon2PathAir` is the membership core of the all-Poseidon2 statement.
  - Each of its 64 rows is one Poseidon2-KoalaBear-16 2-to-1 feed-forward compression (`digest = (perm(left‖right)[0..8] + left) mod P`, Grassi et al., ePrint 2023/323 §5.2; Andreeva et al., USENIX Security 2026 PA mode; Plonky3's constants) of the previous row's digest with a sibling, ordered by a direction bit. Public values are the leaf and the root.
  - 173 columns: 16 inputs, the S-box outputs of 8 full rounds × 16 and of 20 partial rounds, 8 sibling elements and the bit. 189 constraints of degree 3.
  - Its trace is checked against Plonky3's permutation.
  - **Feed-forward fix.** An earlier draft of this experiment defined compression as truncated permutation `perm(left‖right)[0..8]` with no capacity and no feed-forward (0-bit security: trivially invertible in O(1) via `perm⁻¹(D‖R)`). Caught in review before anything entered `main` or `src/`, it was replaced everywhere in Experiment 20 with feed-forward compression `C(a, b) = (perm(a‖b)[0..8] + a) mod P`, with explicit non-invertibility regression tests in Python and Foundry. Because each row already holds both `left` (`COL_IN + j`) and `perm(left‖right)[j]`, feed-forward adds 0 columns, 0 constraints, 0 degree, and 8 extension-field additions (+1.8k STARK-side execution gas).
- **The full statement fits in the same 64 rows.** It has 36 permutations: `P`, `NH`, the leaf, 32 tree levels and `C'`. The other row types differ only in their input wiring, so selectors keep the degree at 3. Those rows are not built; they add an estimated ~0.5 KB and ≤ 0.1M gas.
- **Constraint evaluation.**
  - **The generator's straight-line evaluator does not fit.** It compiles to 464 KB of runtime code, 3.5× the 128 KiB limit. It was measured on an anvil with the code-size limit lifted. That relaxation applies to the measurement only: such a verifier cannot be deployed, so its gas is a lower bound.
  - **The deployable verifier uses a table-driven evaluator.**
    - The constraint DAG has 2,769 nodes: 369 extension multiplies, 180 base-constant multiplies, and 1,849 adds and subtracts (with feed-forward; 2,761 nodes / 1,841 adds and subtracts prior).
    - It is scheduled by depth and operation type into 464 runs over 598 reused memory slots, with `KoalaBear5`'s operation bodies inlined into four Yul loops.
    - Its tables take 17.9 KB, and the runtime is 64.3 KB (64,303 B).
  - **The deployable evaluator costs 0.40M gas more than straight-line code at every configuration** (measured). That is ~170 gas of decoding and memory traffic per operation, about as much as the average operation itself (165 gas).
  - **Variants cost more** (measured). One Yul function call per operation adds another 0.08M. The same interpreter written in Solidity adds 0.28M.

`HidingFriPcs`, arity 4, final polynomial 32, g24 (measured; prover ranges are over 3 seeds):

| Bits | FRI | Proof | Charged gas | Straight-line lower bound | Native prover | Chromium prover | Chromium memory |
|---:|---|---:|---:|---:|---:|---:|---:|
| 100 | b14, q11 | 48.3 KB | 3.79M | 3.38M | 10.1 s (1 seed) | 21.8 s † (1 seed) | 149 MiB |
| 100 | b13, q12 | 49.5 KB | 3.89M | 3.49M | 5.1–5.8 s | 11.0–14.5 s † | 87 MiB |
| **100** | **b12, q13** | **49.5 KB** | **4.00M** | — | 3.3–3.6 s | **8.5–9.8 s** | 56 MiB |
| 100 | b11, q14 | 51.8 KB | 4.10M | — | 1.4–1.7 s | 3.3–4.6 s | 40 MiB |
| 128 | b13, q17 | 64.2 KB | 4.60M | 4.19M | 5.5–5.7 s | 12.8–13.4 s † | 87 MiB |
| **128** | **b12, q18** | **65.7 KB** | **4.70M** | — | 3.1–3.7 s | **7.6–10.4 s** (1 seed †) | 56 MiB |
| 128 | b11, q20 | 68.6 KB | 4.94M | — | 1.6–1.9 s | 4.0–5.3 s | 40 MiB |

Native peak memory is 20–129 MiB. The two bolded picks (`b12 q13` and `b12 q18`) were re-measured on `anvil --network monad` after the feed-forward fix (+1.8k STARK-side execution gas, +44 B runtime; `b12 q13` proof/gas shift from 50.1 KB / 3.97M to 49.5 KB / 4.00M is within normal query-draw Merkle deduplication variance). Non-bolded verifier rows and Chromium/native prover times are from the pre-fix run on the identical trace shape (173 columns, 189 constraints, degree 3).

- **Model check.** The model projected 45.9 KB and 3.20M at 100 bits (b14) and 62.0 KB and 4.07M at 128 bits (b13). That is 3–5.5% below the straight-line measurements, and it leaves out the deployable evaluator's 0.40M.
- **The model's browser times were 1.8–2.3× too optimistic** at 2^6 rows. It projected 9.4 s at b14 and 6.2 s at b13, against 21.8 s and 11.0–14.5 s measured. So the configurations within 10 s sit one or two blowup steps lower, and at b12 they cost 0.1–0.2M more gas.
- **Against the target.**
  - **100 bits:** b12 meets every measured criterion: 49.5 KB, 4.00M gas, 8.5–9.8 s and 56 MiB. b11 gives more prover headroom at 51.8 KB and 4.10M.
  - **128 bits:** b12 is 1% over on bytes (65.7 KB) and 4% over on gas (4.70M), and its prover crosses 10 s on 1 of 3 seeds. b11 proves in ≤ 5.3 s at 68.6 KB and 4.94M, 6% and 10% over.
  - **What would close the 128-bit gap:**
    - an evaluator at the straight-line cost would bring b12 to ~4.30M (estimated);
    - LeanZK would bring it to ~46 KB and ~3.7M, and 100 bits to ~36 KB and ~3.2M (projected: the model, corrected by the measured error and the evaluator's 0.40M). LeanZK's provers at those configurations take 7.0 s and 8.9 s in Chromium (measured, one seed). LeanZK has no Solidity verifier, and its zero-knowledge proof is unreviewed (§6).

**Deposit cost.** A deposit inserts its leaf into the tree. Charged gas per insert on `anvil --network monad` (measured, 64 inserts):

| Tree | Charged gas per insert | Runtime |
|---|---:|---:|
| Keccak-256, 4-ary, depth 16 (today) | 65k into a long-lived tree (storage already non-zero), 78k into a fresh one (medians) | 0.9 KB |
| Poseidon2-KoalaBear-16, binary, depth 32, 8-element digests (reference Yul, feed-forward) | 1.62M; 49.4k per compression | 20.8 KB |

An estimate from the permutation's operation count had put it at 10–15k per permutation and 0.3–0.5M per deposit; the reference implementation costs 3–5× that. It keeps the 16-element state in memory, with literal round constants and the external matrix as additions. A faster EVM Poseidon2 might pack lanes as `KoalaBear5` does, or use a 4-ary tree under Poseidon2-24. That is not attempted here.

### 14.9 Addendum: batched deposits and heavier grinding

An outside review proposed two changes to the all-Poseidon2 statement:
- batch deposits, so that no deposit pays for a Poseidon2 tree insert;
- grind harder at 128 bits, so that fewer queries are needed.

Both were measured with §14.8's setup.

**Batched deposits: the proposal.** A write-ahead buffer sits in front of the tree.

- **Deposit.** Append the entry to a flat buffer (L0) of 32 or 64 slots and update a rolling Keccak-256 digest. No Poseidon2 on chain.
- **Compaction.** When the buffer is full, anyone inserts it into the tree (L1) in one call, computing the shared upper path once.
- **Withdrawal.** A private flag picks the branch: membership in L1, or equality with one of the ≤ 32 L0 entries given as public inputs. A fresh depositor need not wait for compaction.

Batched insertion has precedent in Tornado Cash's [`tornado-trees`](https://github.com/tornadocash/tornado-trees) contracts, which record deposit and withdrawal events for anonymity mining.
- They queue each event as `keccak256(instance, hash, blockNumber)`.
- They insert the events 256 at a time (`CHUNK_SIZE = 2**8`) into a Poseidon tree.
- A Groth16 proof checks each insert against a SHA-256 digest of the batch (`TornadoTrees.sol`, `BatchTreeUpdate.circom`).

The [pools](https://github.com/tornadocash/tornado-core) themselves insert every deposit on chain into a MiMC tree and accept any of the last 30 roots (`MerkleTreeWithHistory.sol`, `ROOT_HISTORY_SIZE = 30`). Groth16 is excluded here (invariant 2).

**Batched deposits: the measured contract.** `L0Pool32` and `L0Pool64` have 23.4 KB of runtime each.
- **Deposit** takes the note (8 elements) and its value and label (2 elements), checks them canonical and stores the chain head `c_i = K(c_{i−1} ‖ note ‖ value ‖ label)` in slot `i` of the current epoch's B slots. It emits the entry in an event. The contract keeps H = 8 epochs in a ring.
- **Compaction** works as follows. It takes the epoch's B entries as calldata and recomputes the chain against the stored head. It hashes the B leaves (Poseidon2, domain-tagged) and reduces them to a subtree root in B − 1 compressions. It inserts that root at level log₂ B of the depth-32 tree, which takes 32 − log₂ B more compressions. Finally it pushes the new root into a 32-entry history.
- One compaction is checked against Python's Poseidon2.

Charged gas on `anvil --network monad` (measured; "long-lived" means storage is already non-zero):

| | B = 32 | B = 64 |
|---|---:|---:|
| Deposit (L0 append), median | 50.0k long-lived, 67.0k fresh | 50.0k, 67.0k |
| Compaction, one call | 4.55M long-lived, 4.57–5.02M fresh | 7.71M, 7.73–8.17M |
| Poseidon2 compressions per compaction | 90 (32 + 31 + 27) | 153 (64 + 63 + 26) |
| **Per deposit, compaction share included** | **192k** long-lived, 217k fresh | **170k**, 191k |

For comparison (§14.8): today's Keccak tree costs 65–78k per insert, and a single Poseidon2 insert costs 1.62M.

- **Batching cuts the Poseidon2 deposit cost 7.5–9.5×**, from 1.62M to 170–217k per deposit (measured). Like for like, that is still 2.5–3× today's Keccak insert.
- **The proposal's 50–90k compaction share is not reached with the reference Yul.**
  - The measured share is 120–149k: about two compressions per deposit (its leaf and a subtree node) at ~50k each, plus the shared path.
  - Larger batches approach ~100k, or ~150k per deposit with the append (estimated).
  - 50–90k needs a compression at ~25–45k gas, 1.1–2× faster than the reference (§14.8).
- **TurboSHAKE128, not built.** At §14.5's 15–25k per node, a 5-ary tree that batches 25 deposits hashes 43 nodes per batch. That is ~26–43k per deposit, or ~76–93k with the append (estimated). TurboSHAKE keeps a Keccak AIR in the circuit (§14.5).
- **A batch-insert proof instead of on-chain hashing, not built.** Its verifier would cost ~4–5M per batch, like this section's statements (estimated). It wins only for batches of hundreds of deposits, and needs a server-side prover: Tornado's design with a STARK in place of Groth16.

**The withdrawal's L0 branch.**

- **Snapshot binding.**
  - The withdrawer names an epoch `e` and a prefix of `k` entries, and supplies the entries.
  - The contract recomputes their Keccak chain and compares it with the stored head of epoch `e`. Standalone, this check costs 40k charged gas for k = 1, 81k for k = 32 and 140k for k = 64 (measured; the calldata floor binds for 32 and 64).
  - The entries then become the proof's public values.
  - Snapshots stay valid for H = 8 epochs and roots for 32 compactions, so a proof survives new deposits and compactions within that window. At B = 32 that is up to 1,024 deposits, against Tornado's 30.
- **The circuit.** `Poseidon2PathL0Air` extends the path AIR with a hidden flag, 32 one-hot selector columns and 320 public values (32 entries × 10 elements).
  - The flag and the selectors are boolean.
  - In the first row, the selectors sum to the flag, and the selected entry equals the leaf preimage.
  - In the last row, the root check applies only when the flag is 0.
  - Totals: 206 columns (+33), 234 constraints (+45, degree 3), 336 public values, the same 64 rows. The query counts are unchanged.

Measured with deployable verifiers (82.1 KB runtime; 100-bit `b12 q13` re-measured after the feed-forward fix at 82,109 B runtime; 128-bit rows from the pre-fix run at 82,059 B). Every mutation was rejected, including increments of each of the 336 public values:

| Bits | FRI | Proof | Calldata | Charged gas | Cost of the L0 branch |
|---:|---|---:|---:|---:|---:|
| 100 | b12, q13, g24 | 53.7 KB | 64.7 KB | 4.88M | +4.2 KB, **+0.88M** |
| 128 | b12, q18, g24 | 68.7 KB | 79.7 KB | 5.61M | +3.1 KB, **+0.91M** |
| 128 | b13, q16, query and side PoW 26 | 64.1 KB | 76.5 KB | 5.38M | +2.5 KB, **+0.91M** |

- **Where the 0.9M goes** (measured split):
  - +0.67M on the STARK side: 320 more public values to read and absorb into the transcript, and 45 more constraints, ~1,070 more evaluator operations;
  - +0.11–0.13M in the PCS, for 33 more opened columns;
  - ~0.11M of calldata, for the entries as a 10 KB `uint32[]`.
- **What could reduce it** (estimated):
  - An application that passes the entries packed (2 KB) and builds the array in memory saves most of the calldata part. The ~0.8M of execution remains.
  - Fewer slots scale the cost down roughly linearly, at ~28k per slot.
- **Privacy.**
  - The flag stays hidden only if every withdrawal has the same public inputs. So every withdrawal must carry a snapshot, chosen by a rule that does not depend on the flag, for example the newest one at proving time. The anonymity set is then L1 ∪ the snapshot's entries.
  - Right after compaction the new L0 holds no entries. The compacted entries are in L1, so the set does not shrink.
  - An entry in an older epoch that is still pending must either wait or reveal its epoch by naming that snapshot.
  - As in any pool, a withdrawal soon after a deposit can be linked to it by timing.
  - Both branches spend the same nullifier, so a note cannot be spent through both.
- **Who pays for compaction.** Compaction is permissionless and costs 4.55M (B = 32) or 7.71M (B = 64) per call, both inside the 30M transaction cap. A per-deposit fee equal to the 120–149k share can fund a bounty for the compactor.
- **Censorship resistance.** The batch is the chain's ordered entries, so a compactor cannot drop or reorder a deposit. Deposits stop only if all H = 8 epochs are pending, that is, if no one compacts at all.
- **Assessment.**
  - Batching removes most of the deposit-gas objection to a non-Keccak tree: 170–217k per deposit against 1.62M (measured). It does not change the departure from Keccak-256 application state.
  - **The L0 branch costs every withdrawal ~0.9M gas** (measured), because the flag must stay hidden. That alone moves 100 bits from 4.00M to 4.88M, outside the target.
  - The cheaper variant drops the branch (estimated):
    - deposits become withdrawable at compaction, and the anonymity set is L1, as in today's pools;
    - a depositor who will not wait compacts the pending entries early, at ~1.7–2.0M for 1–4 entries. That is k leaves plus at most k + 32 path compressions at ~50k each; the measured endpoints are 1.62M for one insert and 4.55M for 32.

**Heavier grinding at 128 bits.**

- **Why extra grinding saves few queries.** In the Johnson regime a query is worth ~5.5–6.5 bits at blowup 2^11–2^13 (proven: p3-security's bound, computed by `qsolve`). One PoW bit replaces one bit of the query term, so dropping a query takes ~6 PoW bits, less any slack in the current count.
  - Up to 28 bits, one query drops in each of three configurations: b11 from q20 to q19 at query PoW 26, b12 from q18 to q17 at 28, and b13 from q17 to q16 at query and side PoW 26.
- **Quantum accounting.** Classical soundness stays ≥ 128 bits. In the QROM, Grover search halves grinding bits just as CMS19's bound halves query bits. So the profile stays at ~64 QROM bits (§5) whichever mix supplies the 128 classical bits. Grinding buys no quantum security.

| FRI | PoW query / side / commit | Proof | Charged gas | Change from g24 | Expected grinding hashes (90th percentile) |
|---|---|---:|---:|---:|---:|
| b11, q20 (§14.8) | 24 / 24 / 20 | 68.6 KB | 4.94M | | 51M (91M) |
| b11, q19 | 26 / 24 / 20 | 64.1 KB | 4.77M | −4.5 KB, −0.17M | 102M (195M) |
| b12, q18 (§14.8) | 24 / 24 / 20 | 65.7 KB | 4.70M | | 51M (91M) |
| b12, q17 | 28 / 24 / 20 | 62.3 KB | 4.56M | −3.3 KB, −0.14M | 303M (654M) |
| b13, q17 (§14.8) | 24 / 24 / 20 | 64.2 KB | 4.60M | | 51M (91M) |
| **b13, q16** | **26 / 26 / 20** | **61.6 KB** | **4.47M** | −2.7 KB, −0.13M | 202M (358M) |
| b11, q18, two-element witness | 30 / 26 / 20 | 62.0 KB | 4.64M | −6.7 KB, −0.30M | 1.21G (2.6G) |
| **b13, q15, two-element witness** | **32 / 26 / 20** | **58.6 KB** | **4.31M** | −5.6 KB, −0.28M | 4.43G (10.1G) |

Proof sizes and gas are measured: 3 proofs each, spread ≤ 0.9%, every mutation rejected. The last two rows are measured cost stand-ins plus an estimate:
- the stand-in has the same FRI shape with query PoW 24, because the verifier's PoW check costs the same at any bit count;
- the two-element witness adds 4 bytes and < 0.2k gas (estimated).

The hash counts are expected values over the per-proof draw (estimated).

Prover times, measured on §14.8's machine (Chromium 159, 4 threads; native, 4 threads). Real grinding is shown over 3 seeds, medians of 3 runs each. "Off" runs with all PoW bits at 0, for timing only. The needed rate is the grinding rate at which the expected (90th-percentile) hash count fits in 10 s minus the Chromium time with grinding off:

| FRI | PoW | Chromium, off | Chromium, real grinding | Chromium memory | Native, off / real | Rate needed for 10 s in Chromium |
|---|---|---:|---:|---:|---:|---:|
| b11, q19 | 26 / 24 / 20 | 2.6 s | 4.7–13.1 s (2 of 3 seeds †) | 40 MiB | 1.2 s / 1.7–3.8 s | 14 (26) MH/s |
| b12, q17 | 28 / 24 / 20 | 5.2 s | 38.7–48.7 s † | 56 MiB | 2.4 s / 10.9–13.2 s | 63 (135) MH/s |
| b13, q16 | 26 / 26 / 20 | 10.3 s † | 13.7–42.9 s † | 87 MiB | 4.9 s / 5.7–12.9 s | none: over 10 s with grinding off |
| b12, q18 (§14.8) | 24 / 24 / 20 | 5.2 s | 7.6–10.4 s (1 of 3 seeds †) | 56 MiB | 2.4 s / 3.1–3.7 s | 11 (19) MH/s |

- **The grinding rates are confirmed.** Keccak-256 grinding runs at 18.0 MH/s in Chromium and 73.1 MH/s natively on 4 threads (§9; native re-measured here). Every seed's Chromium grinding time is ~4.0× its native one.
  - The search returns the smallest passing witness, so a proof's hash count is fixed by its seed.
  - b12 q17's three seeds drew 2.0–2.6× the expected count: an unlucky sample, not a slower grinder.
- **The CPU grinder in Chromium does not reliably fit any of the three.** At 18.0 MH/s:
  - b11 q19's expected time fits (8.3 s), but its 90th percentile is 13.4 s (estimated from the hash distribution), and 2 of 3 seeds missed;
  - b12 q17 takes 39–49 s.
- **b12 q17 (62.3 KB and 4.56M: inside on bytes, 1.3% over on gas) needs a 63 MH/s grinder on average and 135 MH/s for 9 proofs in 10.** That is 3.5–7.5× this CPU's wasm rate.
  - The proposal's WebGPU figure of 500–2,000 MH/s would grind 2^28 in 0.13–0.54 s on average.
  - Those GPU rates are unmeasured: Experiment 19's WebGPU page has not run on a named device. This row is therefore a projection.
- **b13 q16 (61.6 KB and 4.47M, inside on bytes and gas) misses 10 s with grinding off** (10.3 s in Chromium). No grinder brings it inside on this CPU. It would need a faster non-grinding prover (§9's FRI phase) or a faster device.
- **Memory stays far below 500 MiB** (40–87 MiB).
- **The PoW witness today, as pinned.**
  - The pinned Plonky3 (`0d803737`, 2026-10-26) includes upstream `8abbf90f` (2026-10-22), "grind for the smallest proof-of-work witness".
  - The prover squeezes one byte, then tries candidates 0, 1, …, p − 1 in order. Each candidate is absorbed as one KoalaBear element in 4 little-endian Montgomery bytes, and the prover returns the smallest that passes. So a proof's witness and hash count are fixed by its transcript.
  - The verifier (`KeccakSponge.checkPow`) requires the witness to be `< p` and zero at 0 bits (invariant 4).
  - If no candidate passes, the prover panics. That happens with probability e^{−p/2^b}: 0.04% at 28 bits, 1.9% at 29, 14% at 30, 37% at 31 and 61% at 32.
- **Widening the witness is the protocol change for ≥ 30 bits.**
  - With two elements (62 bits, each `< p`) or a `u64`, the no-solution probability falls to e^{−2^32} and e^{−2^34} at 30 bits: never in practice.
  - Two elements keep invariant 4's `< p` rule per element. A `u64` is not a field element, so the rule would need restating for it.
  - Cost: 4 calldata bytes per widened site, and only the query site needs it (< 0.2k gas, estimated).
  - The transcript changes on both sides: a wide grinder in Plonky3's challenger, and a wide `checkPow` in `src/`, with the usual differential and mutation tests. Not built here.
  - Without a verifier change, a prover can instead restart with fresh hiding randomness when the search runs out. Each failure costs a full 2^31-candidate scan and a new proof.
- **What the wide witness buys at 128 bits.** By `qsolve`, one more query drops in two configurations; b12 stays at q17 up to 32 bits.
  - **b11 q18 (query PoW 30): 62.0 KB and 4.64M**, 3% over on gas. It grinds 1.21G hashes on average, which needs ≥ 163 MH/s (353 MH/s at the 90th percentile) to fit 10 s next to b11's 2.6 s without grinding (projected).
  - **b13 q15 (query PoW 32): 58.6 KB and 4.31M**, inside on bytes and gas. It grinds 4.43G hashes, ~2.2 s at 2,000 MH/s, and it inherits b13's 10.3 s without grinding, so it misses 10 s on this CPU whatever the grinder.

### 14.10 Open decisions

1. **Keep Keccak-256 for notes and nullifiers.**
   - The target is out of reach with today's AIR. With `HidingFriPcs` the best is 101 KB and 9.55M gas at 100 bits (2 permutations; measured openings plus estimated constraint evaluation). With LeanZK it is ~77 KB and 8.2M (estimated).
   - Approaching the target needs three things together:
     - a verifier-optimized Keccak AIR (the targets in §14.7, a separate research and implementation effort);
     - LeanZK in `src/` with a reviewed zero-knowledge proof;
     - a non-Keccak membership tree.
   - The 128-bit target stays out of reach (estimated).
2. **Move only the membership tree** (dual root: TurboSHAKE128, the mildest departure, or Poseidon2). It saves 8–9% of gas with today's AIR, and pays off only together with option 1's new AIR. A Poseidon2 shadow tree also adds 1.62M gas to every deposit with the reference Yul, or 170–217k with batched compaction (measured, §14.9).
3. **Move notes, nullifiers and tree to Poseidon2-KoalaBear.**
   - **Measured with today's `HidingFriPcs` and a deployable verifier:**
     - at 100 bits, 49.5 KB, 4.00M gas and 8.5–9.8 s in Chromium, inside the target;
     - at 128 bits, 65.7 KB and 4.70M with the prover at the 10 s limit, or 68.6 KB and 4.94M at ≤ 5.3 s: 1–10% over.
   - **What could bring 128 bits inside:**
     - an evaluator nearer the straight-line cost, up to 0.40M less (§14.8);
     - heavier grinding with a faster grinder (§14.9). b12 q17 at query PoW 28 measures 62.3 KB and 4.56M. It fits 10 s with a ≥ 63 MH/s grinder on average (135 MH/s at the 90th percentile), 3.5–7.5× the CPU rate in Chromium. That needs WebGPU grinding, whose rates are unmeasured (projected). With the evaluator above it would be inside on bytes and gas;
     - a two-element PoW witness, which permits query PoW 30–32 (§14.9). b13 q15 is then 58.6 KB and 4.31M (measured stand-in plus 4 bytes), inside on bytes and gas. It needs both a GPU-class grinder (4.43G hashes, ~2.2 s at 2,000 MH/s; projected) and a prover that runs under 10 s at blowup 2^13 before grinding (10.3 s today). b11 q18 is 62.0 KB and 4.64M with a ≥ 163 MH/s grinder;
     - LeanZK, ~46 KB and ~3.7M (projected), once its zero-knowledge proof is reviewed.
   - **Departures:**
     - Keccak-256 application state;
     - long-term privacy rests on an algebraic hash with a shorter cryptanalytic record. The Athena Consortium's concluding report (*On the Hash Functions to Use in ZK-friendly Protocols Defined over Small Primes*, v1.0, 29 November 2026) assesses permutations over Mersenne31, KoalaBear and Goldilocks.
       - Its ratings: **Encouraged** for Rescue and BLAKE2; **Adequate** for Poseidon, Poseidon2 and the 64-bit XHash variants; **Premature** for BLAKE3, Monolith, Tip5 and the Mersenne31 XHash variants; **Unrecommended** for Anemoi and Griffin.
       - It knows no full-round attack on the Poseidon instances it lists. It notes that Poseidon cryptanalysis carries over to Poseidon2, and cites 2026 KoalaBear-specific results:
         - degree annihilation against reduced-round Poseidon at t = 16 (Sanso–Vitto, ePrint 2026/1254);
         - full-round distinguishers in compression mode built on a deliberately chosen MDS matrix (Vitto, 2026/1579; Jo, 2026/1760). It judges their CICO-2 form less relevant to its setting;
         - for Poseidon2's 2-to-1 compression at t = 16, a round-skipping construction that skips one external round (Merz–Rodriguez Garcia, 2026/306).
       - This statement uses Poseidon2-KoalaBear-16 in exactly that compression mode, with Plonky3's constants and matrices.
       - The report's Rescue-Prime instance for KoalaBear (α = 3, 8 rounds, t = 16 or 24) and BLAKE2 are the encouraged alternatives. §14.9's L0/L1 figures are machine-readable (`batched_deposits.json` on the research branch), so a tree under either can be costed from its per-node gas;
     - each deposit pays for a Poseidon2 tree insert with the reference Yul: 1.62M one at a time, or 170–217k with batched compaction, against 65–78k today (measured, §14.9). With batching, a deposit becomes withdrawable at compaction. A hidden-flag L0 branch would remove the wait but costs every withdrawal ~0.9M (measured).

### 14.11 Open items

- **Keccak statements.** Their constraint evaluation (4.03M) is estimated from measured op counts and op gas, because a verifier for Experiment 13's AIR does not fit in one contract (§14.2). Their prover times are measured without the `register-file` quotient (§14.8).
- **All-Poseidon2 statement.**
  - Build its note, nullifier and change-note rows: selectors over the same 64 rows, an estimated ~0.5 KB and ≤ 0.1M gas.
  - Build a deployable constraint evaluator closer to straight-line cost. Up to 0.40M gas is at stake at every configuration.
  - Build a faster Poseidon2 tree insert in Yul. The reference costs 1.62M per deposit, or 120–149k per deposit as a share of a batched compaction. A 50–90k share needs a ~25–45k compression.
  - Batched deposits: early compaction of fewer than B entries (~1.7–2.0M for 1–4 entries) is not built. Nor is the L0 branch's prover timed: it adds 33 columns to 173.
- **Not measured.**
  - LeanZK has no Solidity verifier, so its gas figures are projections.
  - The TurboSHAKE128 shadow-tree deposit cost is not measured in Yul, batched or not.
  - GPU grinding. Experiment 19's WebGPU page has not run on a named device, so the 500–2,000 MH/s figures are the proposal's. The 128-bit configurations that need a fast grinder (§14.9) are projections until it has.
  - Prover times are from one machine and Chromium only, with no Firefox, WebKit or mobile runs.
- **Not run.** The lattice estimator for KoalaBear-native Ring-SIS parameters.
- **Sources and gaps.** RFC 9861 came from the RFC Editor, SWIFFT from an author's site, and the 6-round collision results from the Keccak team's third-party cryptanalysis page. The Athena report was read from athena-hashes.net: the PDF served is marked v1.0.1 of 30 November 2026, and the site lists v1.0 of 29 November. The 2026 ePrints it cites (2026/306, 1254, 1579, 1760) were not read. IACR ePrint refused automated fetches from this network, so these papers were not read:
  - ePrint 2022/184 and the Crypto 2024 paper (6-round collisions);
  - 2015/1167 (lattice accumulators);
  - 2023/323 (Poseidon2);
  - 2023/1025 (Monolith).
