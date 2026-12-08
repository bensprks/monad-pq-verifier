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
