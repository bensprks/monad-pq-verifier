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

## 11. Experiment 17: Lattice Routes on Monad

Can any lattice route, including a new design, prove a privacy-pool withdrawal within the bar this repository's Keccak AIRs are held to? The withdrawal is 20 Keccak-f permutations: about 18 for 4-ary Merkle membership, and 2 for the note commitment and nullifier.

The bar, at 100 and 128 bits post-quantum:

- a proof of at most 55–65 KB;
- a Monad charge of at most 3.5–4.5M gas (§2 billing);
- complete statistical zero knowledge;
- a desktop WASM prover within 10 s and 500 MiB;
- proven soundness, with QROM accounting comparable to §5;
- Keccak-256 Fiat–Shamir and Keccak-256 long-lived state.

Code, data and the long proofs are on branch [`research/exp17-lattice-monad`](https://github.com/bensprks/monad-pq-verifier/tree/research/exp17-lattice-monad/research/exp17-lattice-monad). Claims are labelled as follows:

- **measured**: `anvil --network monad` (Foundry 1.9.0, `MonadTen`), deterministic gas, reproduced exactly on the shared benchmark box;
- **estimate**: measured kernels × operation counts;
- **literature**: cited, with the page where it was read; ePrint bodies that could not be fetched are listed in §11.7;
- **ours, unreviewed**: proofs written for this experiment;
- **formally verified**: Lean 4 `v4.37.0-rc2` with Mathlib `0c200c9`, statement given.

Only KRF's counting argument is formally verified.

**Verdict: no lattice route clears the bar.** Gas is no longer what kills them. Proof size, zero knowledge and QROM soundness are:

- **Lattice PCS + Keccak PIOP (Route A):** fails on bytes, ZK and QROM.
  - KRF, the new lever below, cuts Experiment 16's dominant setup-scan cost about 8×. Akita over a 32-bit field drops from a 32.6M to an 8.7M charge (estimate). At the lower-bound counts it drops from 11.0M to 5.1M.
  - Even so, the proof is 67–87 KB **without** zero knowledge, and no published lattice PCS in this class has ZK.
- **LaBRADOR-style succinct proofs (B), polylog-verifier hierarchical PCS (C), folding (D):** eliminated.
  - LaBRADOR's verifier must rebuild a fresh 256 × n Johnson–Lindenstrauss projection, ≥ 2^28 entries at our size.
  - Every polylog-verifier construction is ≥ 112 KB (literature). Below 120 KB only vSIS-based ones exist, a non-standard assumption. The standard-M-SIS one (CMNW24) is 501 KB at our size.
  - Folding gives nothing for a single statement.
- **Native lattice pool (E):** eliminated.
  - A lattice Merkle tree breaks the Keccak-256 long-lived-state invariant.
  - Its membership witness is ≥ 56k–111k bits (ours, core-SVP sizing). That is 14–28× the ~4,000-integer witness hypothesised for it.
  - Linear-size lattice ZK then costs 135–277 KB (estimate). The best published lattice Merkle membership is 143.7 KB at depth 32.
- **Zero knowledge and QROM (F): a second, independent elimination.**
  - Every compact lattice proof system we read is only computationally hiding (M-LWE). Statistically hiding commitments cost roughly 3–6× in proof size (estimate).
  - No theorem gives a non-vacuous concrete QROM soundness bound for a multi-round Fiat–Shamir argument built on M-SIS commitments. The best generic bound (DFM20) leaves 20.8 bits at three challenge rounds for a 2^-128 interactive error, and the M-SIS extraction term makes even that vacuous.
  - §5's FRI figures (~50 / ~64 bits) rest on round-by-round bounds that need hash commitments, so they do not carry over.
- **BARGs and other asymptotic constructions (G):** dropped; none is concrete.

**The lever.** Kronecker random-prime fingerprints (KRF) are a new verifier technique.

- **What it checks.** Ring relations `Σ a_j z_j = t` in `Z_q[X]/(X^d+1)`, for a public matrix stored as contract code (a "ROM").
- **How.**
  1. Lift the relation to `Z[X]`, with prover-sent quotients.
  2. Pack each polynomial into an integer at `X = 2^k`.
  3. Test that integer modulo a 256-bit prime derived from the transcript and certified by one `MODEXP`.
- **Cost.**
  - **measured:** 12.9 gas per matrix coefficient, including the `EXTCODECOPY`, and 1,069 gas per `d = 64` ring element of a matrix row. A 256 KiB ROM loads for 49,502 gas.
  - **formally verified:** the counting argument, in two parts. A nonzero integer polynomial with every coefficient below 2^k in absolute value does not vanish at 2^k. Fewer than B/255 transcript values admit a Proth prime that divides a nonzero B-bit integer. No `sorry`; only the standard axioms.
  - **ours, unreviewed:** with a uniform 117-bit transcript field, a false row passes with probability ≤ 2^-112 per prime at `d = k = 64`. The random-oracle step and Proth's theorem are on paper. The 128-bit profile uses two primes.
  - **measured, end to end:** a prototype checks one lifted `d = 64` row (transcript hash, Proth prime, lane range checks, ROM and prover fingerprints) in 18.3k gas plus 3.8k per matrix ring element. It agrees with the Python reference on all 66 honest, cheating and malformed test proofs.
- KRF only lowers execution gas. It does not shorten proofs, add zero knowledge or give QROM soundness, and those now bind.

### 11.1 EVM levers (measured)

| Kernel | Gas | Note |
|---|---:|---|
| ROM read, 1 / 2 / 4 full 128 KiB contracts (`EXTCODECOPY`) | 24,968 / 49,502 / 98,569 | 0.109 gas/byte + 24.5k per extra cold contract; a 128 KiB ROM deploys for 28.4M (one-off) |
| KRF fingerprint of ROM words | 48.1 / word net, 51.6 with the load | one `MULMOD` + `ADDMOD` per 32 bytes; 12.9 / coefficient at 64-bit slots |
| KRF fingerprint, two primes | 147.5 / word | compiler-bound; floor ≈ 2× one prime |
| Keccak-256 seed expansion + fingerprint | 105.5 / word | Experiment 16's setup scan: 101–110 / coefficient |
| KRF row check, `d = 64` | 1,069 / ring element | stride-512 ROM rows |
| Prover vectors as offset lanes: spread fingerprint / Horner (unrolled) / exact ℓ2 (unrolled) | 43.8 / 63.3 / 44.8 per coefficient | ℓ∞ is structural (every lane value is in range) |
| Proth prime certificate (one 256-bit `MODEXP`) | 4,784 | |
| KRF row verifier, end-to-end prototype (`d = 64`, m = 1–8 matrix ring elements) | 18,350 + 3,820 per ring element | transcript hash, Proth prime, SWAR lane bounds, fingerprints; 66/66 differential cases against `krf.py`; one row's transaction is calldata-floor-bound at 75k–138k gas (64-bit slots, unpacked) |
| `R_q` product, `d = 64`: NTT straight-line / NTT loop / schoolbook | 16,452 / 37,025 / 502,436 | NTT per transform; straight-line built via-IR without the optimizer |
| `R_q` product, `d = 64`: Kronecker via `MODEXP` | 79,929 | EIP-7883 pricing; EIP-7823 caps operands at 1,024 bytes (`d ≤ 64` at 64-bit slots) |

The experiment set five hypotheses:

| Hypothesis | Result |
|---|---|
| H1: the public matrix fits in 16–64 KiB without seed expansion | **Holds for small objects, not for PCS scans.** An Ajtai Merkle node matrix is 8k–62k coefficients (30–46 KiB raw). Lattice PCS scans need 0.5–6 MiB at 64-bit slots (65k–786k coefficients). Size is not the obstacle: each extra 128 KiB costs 24.5k gas to read. |
| H2: `EXTCODECOPY` loads 256 KiB for ~49k gas | **Confirmed:** 49,502 (measured). |
| H3: Kronecker-`MODEXP` makes ring multiplication cheap | **Refuted on Monad.** Under EIP-7883 a product costs 8.2k / 23.9k / 79.9k gas at `d` = 16 / 32 / 64. That is about break-even with a straight-line NTT product (three transforms) at `d ≤ 32`, and 1.6× worse at `d = 64`. Above that the 1,024-byte cap rules it out. KRF makes exact products unnecessary for verification anyway. |
| H4: a hierarchical-Ajtai PCS reaches ~15–30 KB at ~1.5–3.0M gas | **Refuted.** Polylog-verifier constructions are ≥ 112 KB (literature); the best `√N`/scan-based ones are 57.7–70 KB for the PCS alone, without ZK. |
| H5: a native lattice pool reaches ~15–25 KB, ~0.8–1.8M gas, a ~4,000-integer witness | **Refuted.** The Merkle path alone is ≥ 56k binary witness bits (100-bit, depth 20); see Route E. |

KRF's construction, proof and limits are in [`KRF.md`](https://github.com/bensprks/monad-pq-verifier/tree/research/exp17-lattice-monad/research/exp17-lattice-monad/KRF.md) on the branch.

### 11.2 Routes against the bar

**Route A: lattice PCS + Keccak PIOP, re-gated with KRF.** These are estimates. They take Experiment 16's operation counts (§10, `research/exp16-lattice-pcs@bb11284`) and price the setup scan with measured KRF instead of Keccak expansion. Each proof gains 2.3 KB of KRF quotients.

| Scheme (no ZK) | Tier | KB | Scan, M gas (KRF) | Execution, M | Charge, M | Exp16 charge, M |
|---|---|---:|---:|---:|---:|---:|
| Akita fp32 | opcode floor | 67.3 | 0.85 | 1.47 | 2.77 | 3.19 |
| Akita fp32 | lower-bound counts, measured kernels | 67.3 | 0.85 | 3.99 | 5.11 | 11.03 |
| Akita fp32 | estimate (×1) | 86.9 | 3.38 | 7.28 | 8.72 | 32.55 |
| Akita fp128 | lower-bound counts | 71.2 | 9.02 | 9.34 | 10.52 | 27.92 |
| Hachi fp32 (LaBRADOR tail not counted) | lower-bound counts | 64.7 | 2.54 | 5.68 | 6.76 | 24.62 |

- **What remains after KRF.** At lower-bound counts the F_{q^4} PIOP arithmetic dominates: 3.1M of the 4.0M.
- **Gas.** Only at the opcode floor does any row reach the gas bar.
- **Bytes.** Every row is over 55 KB, and every row lacks ZK. Only Hachi (64.7 KB) is under 65 KB, and its LaBRADOR tail is eliminated under Route B.
- **Assumptions behind the re-gate.**
  - KRF applies to Akita's scan `Σ_p S_p·ω(p)` because its weights factor into a ring-element index times a coefficient index, as eq-weights do. The prover sends the `d`-coefficient partial sums, and the contract fingerprints the rest.
  - The setup must be stored in ROM rather than derived with SHAKE256 (which `KECCAK256` cannot compute anyway): 16 contracts of 128 KiB at 64-bit slots for 262,144 coefficients, deployed once.
- **Not counted here.** Hachi's tail is LaBRADOR, whose verifier is killed below. Akita's catalogue sizes target 169-bit quantum core-SVP; re-sizing to 100 bits might trim bytes, but it was not attempted.

**Route B: LaBRADOR on binary R1CS for Keccak.**

- **Size.** About 49 KB at 2^20–2^21 constraints, without ZK (literature, author slides).
- **The verifier.** It must regenerate a fresh 256 × n JL projection and fold it into its aggregated constraint. The projection must be fresh: a fixed one has a kernel the prover can use, so it cannot live in a ROM. At n = 2^20 that is 2^28 entries: 0.5–0.8 billion gas at a table-lookup 2–3 gas per entry, and 268M even at 1 gas per entry, 9× the 30M transaction cap (estimate).
- **Zero knowledge.** LaBRADOR's ZK variant (ePrint 2026/1289) is computational.
- **Verdict: eliminated.**

**Route C: polylog verifiers and hierarchical Ajtai.**

- "HyperWolf" exists (ePrint 2025/922), but it was **withdrawn** on 2025-10-03. Its successor Serval estimates 259–436 KB at 2^15–2^20.
- CMNW24 (ePrint 2024/281) is the only standard-M-SIS polylog verifier: 120 KB at 2^15, 501 KB at 2^20.
- RoKoko (ePrint 2026/575) is 112 KB at 2^26–2^30. It and RoK-and-Roll / SALSAA rest on vSIS, a non-standard assumption.
- Offloading the scan to an inner LaBRADOR proof (Greyhound) brings back Route B's JL cost. Akita's own offloading starts at 2^24 coefficients.
- **Verdict: eliminated on bytes.** It is ≥ 112 KB, and nothing below 120 KB rests on standard assumptions.

**Route D: folding / IVC.** LatticeFold(+), Neo, Lova, Cyclo, Symphony and Nightstream amortise many statements; one withdrawal is one statement. Nightstream's deployed spec gives 76–118 KB without ZK. LatticeBlindFold is interactive. **Eliminated.**

**Route E: native lattice pool.**

- **Note and nullifier: feasible in isolation.** The note is an M-SIS commitment. Opening it in zero knowledge costs about 13–20 KB (LNP22 / LaZer, computational ZK; literature).
- **Nullifier.**
  - A linear nullifier `nf = A_nf·nk` with a high-entropy key is statistically unlinkable by the leftover hash lemma. Uniqueness comes from the note commitment's binding. It breaks if a key is reused (ours, unreviewed).
  - No concrete lattice-PRF-in-ZK exists. LLNW17 is asymptotic.
- **Membership: decisive, by core-SVP sizing (ours).** The smallest Ajtai compression node `A·[bits(x); bits(y)]` with quantum core-SVP ≥ 100 / 128 bits is 1,392 / 1,728 bits.
  - A path then needs 2·N·L witness bits: 56k–89k at 100 bits and 69k–111k at 128 bits, for depth 20–32.
  - Linear-size lattice ZK spends about 18–19 proof bits per witness bit (LNP22 size formula), giving 135–277 KB.
  - The best published lattice Merkle membership is 143.7 KB at depth 32 (Si–Lin–Wei 2024).
  - 1-of-N proofs (SMILE, Lantern, MatRiCT+) are 14–22 KB, but their verifier reads the whole note set, so they are out.
  - Succinct membership brings back Routes A–C.
- **State.** A lattice Merkle tree as long-lived state breaks AGENTS.md invariant 2. Each deposit would also have to prove its path's node computations to the contract: about 1.4M gas at depth 32 with KRF (estimate), against 16 Keccak-f for the 4-ary Keccak tree.
- **Verdict: eliminated.**

**Route F: zero knowledge and QROM.** These limits apply to every lattice argument above.

- **Statistical hiding of commitments.**
  - Regularity (Micciancio 2007 Thm 4.2; SSTX09 Lemma 6) bounds the statistical distance by ½·√((1 + (q^κ/3^m)^{d/k})^k − 1). This holds for ternary randomness of m ring elements, prime q, and `X^d+1` splitting into k factors.
  - Reaching 2^-128 needs m ≥ [κ·log2 q + (k/d)(254 + log2 k)]/log2 3. At `d = 64`, `q ≈ 2^32` and one row, that is 26–31 ring elements for k = 2–4, and 185 if q splits fully (ours, a κ-row generalization; unreviewed).
  - κ counts every row that shares the randomness. On LNP22's 13.1 KB instance (~27 rows) that is ~550 ring elements, roughly 3–6× the proof (estimate).
  - LNP22's ABDLOP commitment is only computationally hiding.
- **Statistical HVZK of responses.**
  - Gaussian rejection sampling (Lyubashevsky 2012) is statistical, with SD ≤ 2^-κ/M. At M = 3 it costs about log2‖v‖ + 5.7 bits per response coefficient.
  - Uniform rejection (Dilithium-style) is perfect, at ~17 bits per coefficient in the same example.
  - Bimodal and one-bit rejection (BLISS, LNS21, LNP22) are cheaper (~9.3 bits), but only computational as proven (Extended-MLWE).
  - Rényi-based flooding gives no statistical-distance bound, and statistical flooding costs ~137 bits per coefficient.
- **ZK in the QROM.** Adaptive reprogramming (GHHM21 Prop. 2) costs (3R/2)·√(q·p_max). Hashed prover messages therefore need ≥ 253 bits of min-entropy for 2^-64 over 2^30 proofs and 2^64 queries.
- **Soundness in the QROM.**
  - **Σ-protocols** lose (2Q+1)² (DFM20 Thm 2). KRF's own step uses this bound: about 2^55 queries at ε = 2^-112.
  - **(2μ+1)-message protocols** lose (2Q+μ+1)^{2μ}/μ! (DFM20 Cor. 13). This is tight up to a factor that depends only on μ. For an interactive error of 2^-128 it leaves 63.0 / 20.8 / 12.5 / 6.5 QROM bits at μ = 1 / 3 / 5 / 10 challenge rounds (`model/qrom_fs.py`).
  - **The interactive protocol must itself be sound against quantum provers.** For M-SIS arguments that means quantum rewinding (collapsing; LZ19, CMSZ21), whose extractor succeeds with probability O(ε³/Q⁶). With an M-SIS advantage of 2^-128, the bound is vacuous even for one round.
  - **§5's bounds do not carry over.** The round-count-independent bounds behind §5 (CMS19 round-by-round; DFMS22) need hash commitments and statistical soundness, and Ajtai binding is computational.
  - **No published proofs.** LaBRADOR, Greyhound, Akita and RoKoko are proven in the ROM only; Akita lists a QROM proof as future work.
  - **The exits:**
    - straight-line extraction, which Katsumata 2021 reports at about 2.6× the proof size for 5-round lattice protocols (author slides);
    - a hash-committed, BCS-style structure.
- **Verdict.** Statistical ZK is achievable at a 3–6× size cost. QROM soundness comparable to §5 is not available for any lattice argument today. That alone eliminates Routes A–E as specified, whatever their size and gas.

**Route G: BARGs / SNARGs from LWE, correlation-intractable hashing.** All are asymptotic. Designated-verifier lattice SNARKs cannot be verified by a public contract. **Dropped.**

**Browser prover.** No route passed the bytes, gas and ZK gates, so no prover was built and nothing was measured.

### 11.3 Verdict table

| Route | Best proof size | Best charge | Statistical ZK | Assumptions | Verdict |
|---|---|---|---|---|---|
| A: Akita/Hachi PCS + Keccak PIOP, KRF | 64.7–86.9 KB, no ZK (estimate) | 5.1–8.7M at counts / 2.8M floor (estimate) | none exists | M-SIS | fails ZK, QROM; ≤ 65 KB only for Hachi, whose tail fails B; gas only at floor |
| B: LaBRADOR binary R1CS | ~49 KB, no ZK (literature) | ≥ 268M (JL; estimate) | computational only | M-SIS | eliminated |
| C: polylog / hierarchical Ajtai | ≥ 112 KB (literature) | ≥ 4.6M in bytes alone | no | vSIS below 120 KB | eliminated |
| D: folding / IVC | 76–118 KB, no ZK (literature) | ≥ 3.1M in bytes alone | no | M-SIS | eliminated |
| E: native lattice pool | 135–277 KB (estimate); 143.7 KB published | ≥ 5.9M in bytes alone | computational | M-SIS/M-LWE; breaks Keccak state | eliminated |
| F: statistical ZK + QROM (applies to A–E) | +3–6× for statistically hiding commitments (estimate) | — | achievable (Gaussian or uniform rejection, regularity-regime commitments) | no non-vacuous QROM bound for multi-round M-SIS Fiat–Shamir | binds every route |
| G: BARG / CI-hash | asymptotic | — | — | LWE | dropped |

### 11.4 Concrete hardness

These estimates come from a pure-Python core-SVP estimator (`model/coresvp.py` on the branch):

- **Model.** BKZ with Chen's root-Hermite formula. Costs are 0.292 b classical (BDGL16 sieve) and 0.265 b quantum (Laarhoven's quantum sieve, as in Kyber/Dilithium round 3).
- **Attacks.**
  - M-SIS: the best column count, with ℓ∞ bounds converted conservatively to ℓ2.
  - M-LWE: primal uSVP, the ADPS16 2016 estimate.
- **Validation.** Cross-checked with the lattice estimator (`malb/lattice-estimator@67e4e7d`, SageMath 10.7) under the same ADPS16 core-SVP model:
  - Kyber-512 primal block size: 406 from the estimator, 406 from ours (the spec gives ~403);
  - Kyber-768: 624 against 623;
  - the two Ajtai nodes below: 385 against 386, and 483 against 485.
- **Not covered.** Our estimator does not model dual or hybrid attacks. The estimator's ℓ∞ SIS path failed on this Sage version, so ℓ∞ bounds stay converted to ℓ2, which is conservative.

The Ajtai node sizes in Route E (`results/ajtai_merkle.json`):

| Target (quantum core-SVP) | Smallest binary node | Block size, ours (classical / quantum bits) | Block size, lattice estimator (quantum bits) |
|---|---|---|---|
| 100 bits | 1,392 bits (`d = 16`, `q ≈ 2^29`, rank 3) | 386 (112.7 / 102.3) | 385 (102.0) |
| 128 bits | 1,728 bits (`d = 16`, `q ≈ 2^6`, rank 18) | 485 (141.6 / 128.5) | 483 (128.0) |

The estimator puts the 128-bit node at 127.995 bits, so about 1.73 kbit is the minimum to within rounding.

The search covers `d` from 16 to 256 and `log2 q` from 6 to 32. The minimum is set by `N·log δ` (Micciancio–Regev), so it barely depends on how `N` splits between rank and modulus. Larger digits (w = 2 or 4 bits) shrink the node but lengthen the path in bits.

### 11.5 Change to §5's security model

**None.** No lattice route is adopted. If one were, §5 would gain four rows:

- M-SIS binding and M-LWE hiding, with named core-SVP models and an estimator commit;
- KRF soundness, ≤ 2^-112 per prime per query (the counting argument is formally verified, the random-oracle step is ours and unreviewed);
- the ROM contracts' integrity, pinned by code hash at deploy;
- a QROM row that today has no non-vacuous proof. DFM20 leaves 20.8 bits at three rounds for ε = 2^-128, before the extraction loss. A lattice route would need straight-line extraction (about 2.6× proof size, Katsumata 2021) or a hash-committed structure.

Statistical ZK would become computational ZK under M-LWE unless the 3–6× statistically hiding parameters were paid. That would relax criterion 2 of §1 and must be flagged, never silent.

### 11.6 What would reopen a lattice route

- A lattice PCS with zero knowledge and a proof of 40 KB or less at N ≈ 2^20, without JL in the verifier. Route A's gas then fits at about the opcode floor, given KRF and floor-level F_{q^4} arithmetic.
- A projection-free norm check that a fixed ROM matrix plus KRF can verify.
- A statistically hiding commitment at under 1.5× the M-LWE size.
- A QROM proof for an M-SIS argument whose loss does not grow with the round count, or straight-line extraction at under ~1.5× the proof size.

KRF itself is reusable outside this question. It applies to on-chain verification of other lattice objects whose public polynomial can live in a ROM, for example a Falcon-style check `s1 + s2·h = c` against a stored key `h`. That use was not evaluated here.

### 11.7 Open items

- Formalize Proth's theorem and the random-oracle step of KRF's argument; the counting lemmas are done.
- Run the estimator's ℓ∞ SIS path on a Sage version it supports.
- Formal verification of the rest is out of reach today. EasyCrypt mechanizes Dilithium's ROM proof, but its QROM part is on paper. Nothing mechanizes Gaussian rejection, BDLOP hiding, module regularity or QROM Fiat–Shamir.
- ePrint bodies not fetched (Cloudflare 403); numbers from them come from abstracts, slides, code or citing papers:
  - LaBRADOR 2022/1341, CMNW24 2024/281, RPS 2024/1972, RoK-and-Roll 2025/1220, HyperWolf 2025/922, SALSAA 2025/2124;
  - LaBinius 2026/2103, the LaBRADOR ZK toolkit 2026/1289, Orthus 2026/398, TTRP 2026/2146, PikkuFold 2026/1809;
  - SMILE, MatRiCT+, BDLOP's statistical-hiding lemma, and Si–Lin–Wei 2024.
