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
