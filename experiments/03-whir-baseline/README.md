# 03 · WHIR baseline on Monad

**Verdict.** A safe WHIR opening verifies on Monad for 2.2M–7.1M gas, well inside every limit. Against the 10 s browser target with 8 threads, the cheapest options grind 28 bits per step: 2.16M gas at 2^16 up to 3.02M at 2^20 at 100 bits, and 2.89M–4.47M at 128 bits. At 2^22 the cheapest are 3.71M and 7.09M, at 24 bits. A 28-bit budget saves only 2–5% gas over a 24-bit one (14% at 2^20, 128 bits), and costs 5.7–9.0 s per proof on average (14–18 s at the 95th percentile) against at most 2.2 s. So a browser prover should take the 24-bit configurations, which also meet the 5 s stretch goal. Full 32-byte digests cost only 5–6% more than upstream's 20-byte ones. At upstream's own point, our generated verifier costs 21% more than upstream's hand-written one. Plonky3's hiding WHIR does not reach 100 proven bits on the quintic extension as analysed today.

## Question

What does a standalone WHIR opening ([`whir-open-2^k`](../../workloads/whir-open.md)) cost on Monad, once made safe? Safe means 32-byte digests, only proven (Johnson-regime) soundness terms, and range checks on every field element. Which rates and grinding levels keep the browser prover within 10 s, or the 5 s stretch goal, at each witness size?

## Hypothesis and stop criteria

- **Hypothesis.** The upstream 2.97M-gas figure at 2^22 rests on 20-byte digests. Full digests and proven parameters should cost more. Lower rates should buy back gas, at the price of prover time.
- **Stop rule.** The charter's client target: a withdrawal-sized witness proves in at most 10 s in the browser on an M3-class laptop, with 5 s as a stretch goal. A configuration that misses it is dropped from the frontier but stays in the gas tables, because a prover on a server is not bound by it. Experiment 04 fixes the witness size, so this experiment reports the frontier for each size from 2^16 to 2^22.

## Method

### 1. Reproduce upstream first

`ethereum/sol-whir-p3` at `b82359e` was cloned to a scratch directory, built as upstream does (solc 0.8.28, via-IR, 833 runs, Prague; solady `9fe23ff`) and measured with our harness. It is unlicensed, so none of its code or fixtures are in this repository. `upstream/` holds only our own scripts: calldata assembly, a non-canonical check in both byte orders, and an encoding probe. `results/upstream/` holds their output.

`ethereum/sol-spartan-whir` now redirects to `sol-whir-p3`, so there is nothing separate to reproduce.

### 2. Our pipeline

| Step | What | Where |
|---|---|---|
| Prover | Plonky3 `p3-whir` at `0d80373`, KoalaBear with the quintic extension, Keccak-256 Merkle trees (`MerkleTreeMmcs`, cap height 0) and Plonky3's Keccak `SerializingChallenger32`. Every proof is checked by Plonky3's own verifier, which also writes its sponge trace. | `prover/` (Rust 1.96.0) |
| Reference verifier | Re-implements Plonky3's `verify` step by step in Python. It replays each proof against Plonky3's sponge trace, byte for byte and challenge for challenge, and writes the calldata and the position and proof section of every field element (`layout.json`). | `scripts/whir.py` |
| EVM verifier | Generated per configuration as a Yul object: the round schedule, Merkle arity schedule, two-adic generators and transcript seeds are inlined. It is a port of the reference verifier and is compiled with solc 0.8.28 `--strict-assembly --optimize`, targeting Prague. | `scripts/gen_verifier.py` |
| Measurement | `harness/measure_onchain.py` on local Monad (`MonadTen`): 20 proofs from independent OS randomness, 32 one-byte mutations, and x + p on the first proof's field elements (every element, or a sample covering every section: Method 3) | `scripts/sweep.py` |
| Timing | `bench.sh`: grinding, and the prover natively and compiled to `wasm32` in Node and headless Chromium, single- and multi-threaded. Every unit runs through `harness/measure_prover.py` (wall time, peak RSS, download, provenance), on an otherwise idle machine. | `bench.sh`, `wasm/` |

### 3. Making it safe

- **Digests.** Full 32-byte Keccak-256 throughout. 20-byte digests appear only as a reference point.
- **Proven terms only.** Every configuration comes from Plonky3's `WhirConfig` with `SecurityAssumption::JohnsonBound`, the proven list-decoding regime of [DKT26] as merged in Plonky3 PR #2282. No capacity or "conjectured" setting is used anywhere.
  - Plonky3 sizes each error term to the requested level on its own. A profile, however, needs the **sum** of all terms (the union bound), so `prover/src/security.rs` raises the per-term level until the sum reaches the profile. That sum matches Plonky3's own `prescribed_security` total to the last digit for every configuration.
  - Upstream defaults were checked. `spartan-whir` defaults to `CapacityBound`, the disproven conjecture (claims ledger). sol-whir-p3's schedule is Johnson-regime but masks digests to 20 bytes.
- **Canonical encodings.**
  - Every 4-byte element must satisfy m < p before use. That covers each extension coefficient, every opened Merkle row and every proof-of-work witness. The PoW witnesses get an explicit check because x + p re-encoding cannot detect a missing one (see the upstream findings).
  - The calldata length must match the configuration exactly, so trailing bytes are rejected.
  - Field elements travel in Plonky3's Montgomery form, the bytes Plonky3 hashes and absorbs. The verifier hashes calldata as it stands and converts only where it computes. Montgomery form is a bijection on [0, p), so m < p is exactly the canonical check.
  - **How the check is tested.** The harness re-encodes one field element at a time as x + p, and the verifier must reject each copy. Each configuration's verifier is generated from the same code, and only a few properties change how it decodes and range-checks: the width of an opened row (folding factor), Merkle arity, digest length, and the profile (only 128-bit schedules carry proof-of-work witnesses in the sumcheck rounds). For each combination of these, at least one configuration is tested on every field element of a proof. The others are tested on a seeded sample (`scripts/sweep.py`, `noncanonical_sample`) of at least 256 elements. The sample covers every section of the proof, round by round, with at least 8 elements from each (or all of a smaller section). Within a section the elements are evenly spaced from a random start, so the first and last queries are both tested. `sweep.json` lists, per configuration, the elements tested and the elements in the proof.

### 4. The sweep

Folding factor 4, binary Merkle trees and 32-byte digests unless stated. 129 configurations, each over 20 proofs (2,580 in all):

| Axis | Values |
|---|---|
| Witness size × initial rate × grinding budget (100-bit profile) | k ∈ {16, 18, 20, 22} × rate ∈ {1/4, 1/8, 1/16, 1/32} × {16, 20, 24, 28} bits |
| 128-bit profile | Every feasible point of the same grid (32 configurations). The other 32 need more folding grinding than the budget. |
| Folding factor 3 | The k × rate grid at a 20-bit budget |
| Merkle arity 4 | k ∈ {16, 18, 20, 22} × rate ∈ {1/4, 1/16}, 20 bits |
| 20-byte digests (reference only) | The same 8 points, plus 2^22 at rate 1/16 with a 28-bit budget: upstream's size, rate and budget |

The grinding budget caps the bits Plonky3 may grind at any one step. Plonky3 grinds only as many bits as each term needs, so the actual bits per step are listed with each configuration.

## Results

### Upstream, reproduced

Upstream's headline figure reproduces exactly on our harness, and on Monad it is 4,608 gas cheaper. The whole difference is memory pricing.

| Proof (depth-first siblings) | Calldata | Monad charged gas | Monad execution | Ethereum (Osaka) receipt | Upstream README |
|---|---:|---:|---:|---:|---|
| seed-1 (dense; the headline) | 54,660 B | **2,967,791** | 2,076,863 | 2,972,399 | 2,972,399 ✔ |
| seed-2 (dense) | 54,276 B | 2,960,054 | 2,074,418 | 2,964,662 | 2,964,662 ✔ |
| structured fixture | 54,436 B | 2,746,385 | 1,869,037 | 2,749,909 | not given |

- **Deployment.** 7,736,957 gas for 35,671 B of runtime.
- **Mutations.** 32/32 rejected on each network.
- **Non-canonical encodings.** Every one of the 6,423 base-field words per proof was re-encoded as x + p, and all were rejected. This held for all 3 proofs, both sibling orders and both networks.
- **Breadth-first sibling order.** This is what the Rust exporter emits, and it costs 3.5% more: 3,077,651 for seed-1.

Three caveats:

- **Too few proofs.** Upstream ships 3 valid proofs, so its gas spread rests on 3 proofs rather than 20. The 221,406 includes the structured fixture; the two dense proofs differ by 7,737.
- **Proof-of-work witnesses are not range-checked.** `WhirVerifierCore5._checkWitnessBaseLeBlob` absorbs the raw 4 bytes and checks only the grinding bits. Our x + p test rejects these 20 witnesses only because the re-encoding changes the transcript. A witness in [p, 2^32) that also met the PoW would be accepted. The harness check cannot see this class of bug, so our verifier range-checks witnesses explicitly.
- **Loose ABI decoding.** Nonzero ABI padding and trailing calldata are accepted. This is ordinary Solidity decoding, but it means a calldata hash must not serve as a replay key.

### What a safe opening costs

Every safe configuration verifies well inside Monad's limits. At 100 bits it costs 2.16M–6.69M charged gas, and at 128 bits 2.89M–7.09M, against the 30M transaction cap. Calldata is 37–129 KB, runtime code 22–40 KB (the limit is 128 KiB, 131,072 bytes) and deployment 4.7M–8.7M gas. Execution is 66–79% of the gas, so the EIP-7623 calldata floor never binds. Over the 20 proofs of one configuration, gas varies by at most 2.5% (18k–96k gas); Monad charges the gas limit, so a wallet budgets for the maximum, which is the figure given everywhere here.

The cheapest configuration at each size, before the browser target is applied (32-byte digests, folding factor 4, binary trees, 28-bit grinding budget):

| Size | 100-bit | 128-bit |
|---|---:|---:|
| 2^16 | 2.16M (rate 1/32) | 2.89M (rate 1/32) |
| 2^18 | 2.49M (rate 1/32) | 3.33M (rate 1/32) |
| 2^20 | 3.02M (rate 1/32) | 4.10M (rate 1/32) |
| 2^22 | 3.53M (rate 1/32) | 5.10M (rate 1/16) |

What moves the gas, at the same witness size:
- **Rate.** From 1/4 to 1/32 saves 31–34%: fewer queries, paid for with an 8× larger codeword in the prover.
- **Grinding budget.** From 16 to 28 bits saves 9–11%, paid for in client hashes (see the frontier).
- **Profile.** 128 bits costs 30–36% more than 100 bits at the same point.
- **Shape.** Folding factor 3 costs 16–23% more than 4, and Merkle arity 4 costs 11–14% more than binary trees. 20-byte digests save only 5–6%, so truncation is not what makes upstream's figure low.

Charged gas, with the largest calldata over 20 proofs in brackets. Folding factor 4, binary Merkle trees and 32-byte digests unless stated. † marks a configuration whose mean client time in Chromium with 8 threads is over the 10 s target (the frontier, below); folding factor 3, arity 4 and 20-byte digests were not timed. `python3 scripts/report.py tables` prints these grids at every budget, and one row per configuration.

**100-bit profile, 20-bit grinding budget**

| k | rate 1/4 | rate 1/8 | rate 1/16 | rate 1/32 |
|---|---:|---:|---:|---:|
| 2^16 | 3.45M (56.3 KB) | 2.86M (48.3 KB) | 2.55M (43.5 KB) | 2.33M (40.2 KB) |
| 2^18 | 4.10M (66.3 KB) | 3.38M (55.9 KB) | 2.98M (50.1 KB) | 2.69M (45.8 KB) |
| 2^20 | 4.91M (85.8 KB) | 4.04M (71.7 KB) | 3.55M (63.9 KB) | 3.27M (58.7 KB) |
| 2^22 | 5.53M (96.7 KB) | 4.57M (79.8 KB) | 4.07M (70.8 KB) | 3.82M (66.1 KB) |

**100-bit profile, 28-bit grinding budget**

| k | rate 1/4 | rate 1/8 | rate 1/16 | rate 1/32 |
|---|---:|---:|---:|---:|
| 2^16 | 3.20M (52.1 KB) | 2.66M (44.3 KB) | 2.39M (40.1 KB) | 2.16M (36.9 KB) |
| 2^18 | 3.81M (61.3 KB) | 3.16M (52.0 KB) | 2.79M (46.2 KB) | 2.49M (41.5 KB) |
| 2^20 | 4.51M (78.1 KB) † | 3.76M (66.1 KB) | 3.33M (59.3 KB) | 3.02M (53.4 KB) |
| 2^22 | 5.09M (88.1 KB) † | 4.25M (73.5 KB) | 3.83M (65.8 KB) | 3.53M (59.9 KB) † |

**128-bit profile, 24-bit grinding budget**

| k | rate 1/4 | rate 1/8 | rate 1/16 | rate 1/32 |
|---|---:|---:|---:|---:|
| 2^16 | 4.44M (71.4 KB) | 3.67M (61.0 KB) | 3.23M (54.8 KB) | 2.96M (51.1 KB) |
| 2^18 | 5.25M (84.5 KB) | 4.31M (71.1 KB) | 3.76M (63.2 KB) | 3.40M (58.0 KB) |
| 2^20 | 6.29M (109.0 KB) | 5.21M (91.8 KB) | — | — |
| 2^22 | 7.09M (123.4 KB) | — | — | — |

**128-bit profile, 28-bit grinding budget**

| k | rate 1/4 | rate 1/8 | rate 1/16 | rate 1/32 |
|---|---:|---:|---:|---:|
| 2^16 | 4.29M (69.0 KB) | 3.57M (59.4 KB) | 3.18M (54.1 KB) | 2.89M (49.7 KB) |
| 2^18 | 5.09M (82.2 KB) | 4.20M (68.9 KB) | 3.68M (61.8 KB) | 3.33M (56.6 KB) |
| 2^20 | 6.12M (105.9 KB) | 5.07M (89.2 KB) | 4.47M (79.9 KB) | 4.10M (73.3 KB) † |
| 2^22 | 6.87M (119.3 KB) † | 5.72M (99.7 KB) † | 5.10M (88.9 KB) † | — |

A dash is a point the profile cannot reach within the budget: at 128 bits a larger witness or a lower rate needs more grinding per folding round than the budget allows. At 16- and 20-bit budgets the 128-bit profile is feasible only at 2^16 and 2^18.

**Folding factor 3 (100-bit, 20-bit budget)**

| k | rate 1/4 | rate 1/8 | rate 1/16 | rate 1/32 |
|---|---:|---:|---:|---:|
| 2^16 | 4.06M (63.2 KB) | 3.39M (54.4 KB) | 2.99M (49.6 KB) | 2.73M (46.1 KB) |
| 2^18 | 4.76M (75.6 KB) | 3.95M (64.3 KB) | 3.47M (57.4 KB) | 3.17M (53.4 KB) |
| 2^20 | 5.68M (95.0 KB) | 4.71M (80.4 KB) | 4.14M (71.7 KB) | 3.83M (66.2 KB) |
| 2^22 | 6.69M (117.0 KB) | 5.61M (99.4 KB) | 5.00M (88.2 KB) | 4.65M (81.7 KB) |

**Merkle arity 4 (100-bit, 20-bit budget)**

| k | rate 1/4 | rate 1/16 |
|---|---:|---:|
| 2^16 | 3.81M (71.4 KB) | 2.86M (55.9 KB) |
| 2^18 | 4.57M (85.4 KB) | 3.33M (64.5 KB) |
| 2^20 | 5.55M (111.8 KB) | 4.04M (84.0 KB) |
| 2^22 | 6.32M (128.6 KB) | 4.65M (94.3 KB) |

**20-byte digests, reference only (100-bit IOP, 80-bit binding, 20-bit budget)**

| k | rate 1/4 | rate 1/16 |
|---|---:|---:|
| 2^16 | 3.29M (44.4 KB) | 2.41M (33.4 KB) |
| 2^18 | 3.89M (51.0 KB) | 2.80M (37.7 KB) |
| 2^20 | 4.61M (64.6 KB) | 3.33M (47.8 KB) |
| 2^22 | 5.19M (72.1 KB) | 3.82M (52.6 KB) |

At upstream's own point (2^22, rate 1/16, 28-bit budget, 20-byte digests) the generated verifier costs 3.59M gas on 48.9 KB of calldata (judgement call 1).

### Where the gas goes

`scripts/profile_gas.py` rebuilds a verifier with gas logs between phases and traces one proof. The two configurations below exclude the intrinsic and calldata gas.

| Phase | 2^16, rate 1/4, 20-bit budget | 2^22, rate 1/16, 20-bit budget |
|---|---:|---:|
| Equality and select weights at the final point | 869k (34%) | 1,114k (38%) |
| Opened rows: range check, leaf hash, fold | 875k (34%) | 773k (26%) |
| Merkle paths | 358k (14%) | 513k (17%) |
| Transcript, OOD, batching and sumcheck | 171k (7%) | 162k (5%) |
| Query sorting and deduplication | 143k (6%) | 140k (5%) |
| Query points and OOD weights | 71k (3%) | 142k (5%) |
| Final polynomial at the final queries | 59k (2%) | 109k (4%) |
| **Execution, sum of phases** | **2.55M** | **2.95M** |

The weights grow with every query, so lower rates (fewer queries) cut them most. Rows and Merkle paths scale with queries times row width, and with log of the domain.

### Proving and grinding on the client

Timed on Apple M3 Max (16 cores, 48 GiB), 5 repetitions after 1 warm-up per unit. Load averages (1, 5, 15 min) before: 2.56 5.34 8.37; after: 24.45 13.57 8.69. The load figures include the benchmark's own processes.

**The prover at a 16-bit grinding budget**, median ms per proof (witness generation excluded; the client receives the witness from the application). At this budget grinding is under a fifth of the time, except at 2^16 and rate 1/4 (a quarter to a half), so the table mostly shows the rest of the prover:

| k | Rate | native-1t | native-16t | wasm-node-1t | wasm-node-8t | wasm-chromium-1t | wasm-chromium-8t | WASM memory, 1 thread |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 2^16 | 1/4 | 14 | 5 | 39 | 10 | 28 | 10 | 8 MiB |
| 2^16 | 1/8 | 23 | 7 | 64 | 16 | 48 | 14 | 14 MiB |
| 2^16 | 1/16 | 39 | 9 | 107 | 23 | 80 | 21 | 27 MiB |
| 2^16 | 1/32 | 71 | 13 | 208 | 42 | 160 | 36 | 52 MiB |
| 2^18 | 1/4 | 41 | 10 | 124 | 24 | 97 | 21 | 28 MiB |
| 2^18 | 1/8 | 74 | 14 | 228 | 40 | 175 | 34 | 54 MiB |
| 2^18 | 1/16 | 137 | 20 | 425 | 70 | 328 | 59 | 104 MiB |
| 2^18 | 1/32 | 284 | 36 | 865 | 136 | 664 | 111 | 206 MiB |
| 2^20 | 1/4 | 181 | 26 | 569 | 93 | 439 | 78 | 107 MiB |
| 2^20 | 1/8 | 316 | 41 | 1,022 | 161 | 813 | 133 | 210 MiB |
| 2^20 | 1/16 | 607 | 75 | 1,986 | 307 | 1,538 | 254 | 414 MiB |
| 2^20 | 1/32 | 1,227 | 140 | 3,925 | 606 | 3,085 | 495 | 821 MiB |
| 2^22 | 1/4 | 695 | 83 | 2,363 | 335 | 1,858 | 279 | 426 MiB |
| 2^22 | 1/8 | 1,286 | 144 | 4,406 | 623 | 3,530 | 511 | 834 MiB |
| 2^22 | 1/16 | 2,484 | 279 | 8,429 | 1,208 | 6,693 | 996 | 1,650 MiB |
| 2^22 | 1/32 | 4,914 | 523 | 16,870 | 2,389 | 13,526 | 1,951 | 3,282 MiB |

- **Time grows with the codeword.** Halving the rate or doubling the witness roughly doubles the time: committing (the FFT and the Merkle tree) dominates.
- **Threads help in the browser.** Chromium with 8 threads is 2.8–6.9× faster than with one, and 2–3.7× slower than native code with 16 threads.
- **Memory.** Single-threaded WASM needs up to 3.2 GiB at 2^22 and rate 1/32, close to wasm32's 4 GiB address space.
- **Download.** The single-threaded build is 792 KB (269 KB gzipped) and the multi-threaded one 1.26 MB (371 KB).

**Grinding**, one Keccak-256 per attempt. The WASM runners count every candidate, so their rates are exact. Natively the rate comes from 200 20-bit instances. Each column gives the mean time per instance, then in brackets the expected 2^b hashes at the measured rate:

| Environment | Hashes per second | 16 bits: mean (expected) | 20 bits: mean (expected) | 24 bits: mean (expected) | 28 bits: mean (expected) |
|---|---:|---:|---:|---:|---:|
| native-16t | 150.0M | 0 ms (0), n = 200 | 7 ms (7), n = 200 | 99 ms (112), n = 10 | 2,011 ms (1,789), n = 3 |
| native-1t | 15.0M | 5 ms (4), n = 200 | 70 ms (70), n = 200 | 619 ms (1,117), n = 10 | 34,704 ms (17,877), n = 3 |
| wasm-chromium-1t | 10.3M | 6 ms (6), n = 200 | 103 ms (101), n = 200 | 1,382 ms (1,621), n = 10 | 14,505 ms (25,938), n = 3 |
| wasm-chromium-8t | 67.3M | 1 ms (1), n = 200 | 16 ms (16), n = 200 | 208 ms (249), n = 10 | 2,241 ms (3,989), n = 3 |
| wasm-node-1t | 6.3M | 10 ms (10), n = 200 | 171 ms (167), n = 200 | 2,278 ms (2,672), n = 10 | 23,833 ms (42,749), n = 3 |
| wasm-node-8t | 43.1M | 1 ms (2), n = 200 | 25 ms (24), n = 200 | 337 ms (389), n = 10 | 3,458 ms (6,229), n = 3 |

A b-bit search needs an exponentially distributed number of hashes with mean 2^b, so a few large instances vary a lot, as the 24- and 28-bit columns show.

**Model check.** Each configuration's client time is its prover time without grinding plus its own grinding at the measured rate (judgement call 5). Plonky3 keeps the smallest witness that passes, so `bench.sh`'s `pow` part reads off exactly how many hashes each timed proof did. Every timed unit was then predicted from the 16-bit run of the same size and rate, plus that proof's own hashes:

| Environment | Configurations timed | Largest gap, own grinding | Over 10% | Largest gap, expected grinding |
|---|---:|---:|---|---:|
| native-16t | 34 | 20% | `k18_lir3_ff4_a2_d32_pow20_p128` (20%), `k16_lir5_ff4_a2_d32_pow28_p100` (14%), `k18_lir5_ff4_a2_d32_pow24_p128` (10%), `k20_lir4_ff4_a2_d32_pow24_p100` (10%) | 67% |
| native-1t | 5 | 9% | none | 12% |
| wasm-chromium-1t | 34 | 16% | `k16_lir5_ff4_a2_d32_pow24_p128` (16%) | 62% |
| wasm-chromium-8t | 34 | 16% | `k16_lir5_ff4_a2_d32_pow24_p128` (16%), `k16_lir5_ff4_a2_d32_pow28_p128` (12%), `k16_lir4_ff4_a2_d32_pow20_p128` (10%) | 71% |
| wasm-node-1t | 5 | 28% | `k16_lir5_ff4_a2_d32_pow24_p128` (28%) | 35% |
| wasm-node-8t | 34 | 13% | `k22_lir2_ff4_a2_d32_pow20_p100` (13%) | 68% |

The prediction is within 10% for 136 of the 146 timed units, and within 28% for all of them. Multi-threaded, the measured time runs a median 4–5% above it, probably because a parallel search hashes past the smallest witness, by up to one chunk per worker. In single-threaded WASM the median gap is 1%. Against the *expected* grinding instead of each proof's own, the gaps reach 71%: five proofs are only five draws from a long tail. `python3 scripts/report.py tables` prints every unit.

Single-threaded native code and single-threaded Node were timed end to end for 5 of the 34 configurations. For the other 29, their times in the result records are derived and marked so.

### The frontier

The cheapest configuration within the 10 s target and within the 5 s stretch goal, in Chromium with 8 threads, and within the target single-threaded (the fallback for a page that cannot run threads). Every candidate has folding factor 4, binary trees and 32-byte digests. A cell gives the rate and grinding budget, the charged gas, and the client time as mean (95th percentile) over proofs. Every configuration chosen here was timed end to end in its environment:

| Size | Profile | Within 10 s, 8 threads | Gas | Client time | Within 5 s, 8 threads | Gas | Client time | Within 10 s, 1 thread | Gas | Client time |
|---|---|---|---:|---:|---|---:|---:|---|---:|---:|
| 2^16 | 100 | 1/32, 28-bit | 2.16M | 7.58 s (16.6 s) | 1/32, 24-bit | 2.23M | 0.45 s (1.0 s) | 1/32, 24-bit | 2.23M | 2.69 s (6.3 s) |
| 2^16 | 128 | 1/32, 28-bit | 2.89M | 5.72 s (13.8 s) | 1/32, 24-bit | 2.96M | 0.74 s (1.3 s) | 1/32, 24-bit | 2.96M | 4.50 s (8.1 s) |
| 2^18 | 100 | 1/32, 28-bit | 2.49M | 7.79 s (16.8 s) | 1/32, 24-bit | 2.61M | 0.47 s (1.0 s) | 1/32, 24-bit | 2.61M | 2.92 s (6.3 s) |
| 2^18 | 128 | 1/32, 28-bit | 3.33M | 6.32 s (14.5 s) | 1/32, 24-bit | 3.40M | 1.26 s (2.0 s) | 1/32, 24-bit | 3.40M | 7.84 s (12.4 s) |
| 2^20 | 100 | 1/32, 28-bit | 3.02M | 8.97 s (18.1 s) | 1/32, 24-bit | 3.17M | 0.88 s (1.4 s) | 1/32, 24-bit | 3.17M | 5.31 s (8.6 s) |
| 2^20 | 128 | 1/16, 28-bit | 4.47M | 8.68 s (16.9 s) | 1/8, 24-bit | 5.21M | 1.47 s (2.3 s) | 1/8, 24-bit | 5.21M | 9.00 s (14.2 s) |
| 2^22 | 100 | 1/32, 24-bit | 3.71M | 2.17 s (2.5 s) | 1/32, 24-bit | 3.71M | 2.17 s (2.5 s) | 1/16, 20-bit | 4.07M | 6.95 s (7.3 s) |
| 2^22 | 128 | 1/4, 24-bit | 7.09M | 1.69 s (2.5 s) | 1/4, 24-bit | 7.09M | 1.69 s (2.5 s) | none | — | — |

- **A 28-bit budget barely pays.** Within 10 s with 8 threads, the cheapest options grind up to 28 bits per step. They cost 2–5% less gas than the 24-bit option within the stretch goal, or 14% at 2^20 with 128 bits. But their proofs take 5.7–9.0 s on average and 14–18 s at the 95th percentile, against at most 2.2 s and 2.5 s at 24 bits. For a browser prover, a 24-bit budget at rate 1/32 meets the stretch goal up to 2^20 at 100 bits and up to 2^18 at 128 bits. At 2^20 the 128-bit profile needs rate 1/8 at that budget (5.21M).
- **2^22 is where grinding stops paying.** No 28-bit configuration fits at 2^22. The cheapest within 10 s is rate 1/32 at 24 bits for 100 bits (3.71M gas) and rate 1/4 at 24 bits for 128 bits (7.09M).
- **Single-threaded,** a 24-bit budget fits the target up to 2^20 at both profiles (at 2^20 and 128 bits, at rate 1/8). At 2^22 the 100-bit profile needs rate 1/16 at 20 bits (4.07M). The 128-bit profile has nothing within 10 s: the closest is rate 1/4 at 24 bits, at 10.9 s.
- **Seven configurations miss the target with 8 threads**, all on grinding with a 28-bit budget (marked † in the grids). At 100 bits these are 2^20 and 2^22 at rate 1/4 (11.0 and 11.2 s) and 2^22 at rate 1/32 (10.4 s). At 128 bits they are 2^20 at rate 1/32 (16.4 s) and 2^22 at rates 1/4, 1/8 and 1/16 (10.2, 11.1 and 17.0 s). The other eleven 128-bit, 28-bit configurations are within it. The seven times are derived, not timed, but the model, if anything, runs a few percent fast when multi-threaded. These configurations stay in the gas tables because some are the cheapest verifiers on gas for a prover that runs on a server.

`results/frontier.json` and the result records take the cheapest configuration within 10 s with 8 threads, with its client time in every environment. `python3 scripts/report.py tables` also prints each environment's table, with configuration names and the nearest cheaper misses.

### Zero knowledge

Plain WHIR is not zero-knowledge: every opened row is a codeword symbol of the witness. Plonky3's hiding WHIR (`HidingWhirPcs`, ePrint 2026/391, merged in PR #1767) was run with the same Keccak trees and sponge, at the same per-term level, with Plonky3's benchmark mask parameters (`ell_zk` = 16, mask rate 1/32). Its randomness comes from the OS. Only the prover side was measured; there is no EVM verifier for it here. Each proof was checked by Plonky3's hiding verifier. Times are native with 16 threads (`bench.sh`, part `zk`; the `zk` records in `results/timing.json`).

| Extension | Size, rate | Plain proof | Hiding proof | Ratio | Plain prover | Hiding prover | Plonky3's hiding base case, proven bits |
|---|---|---:|---:|---:|---:|---:|---:|
| quintic | 2^16, 1/4 | 55.1 KB | 184.9 KB | 3.4× | 18 ms | 29 ms | 8 |
| quintic | 2^16, 1/16 | 43.2 KB | 169.5 KB | 3.9× | 32 ms | 36 ms | 4 |
| quintic | 2^18, 1/4 | 65.6 KB | 196.2 KB | 3.0× | 27 ms | 34 ms | 6 |
| quintic | 2^18, 1/16 | 48.3 KB | 175.5 KB | 3.6× | 32 ms | 34 ms | 2 |
| quintic | 2^20, 1/4 | 84.4 KB | 260.3 KB | 3.1× | 46 ms | 54 ms | 0 |
| quintic | 2^20, 1/16 | 62.6 KB | 229.2 KB | 3.7× | 94 ms | 103 ms | 0 |
| quintic | 2^22, 1/4 | 96.0 KB | 272.3 KB | 2.8× | 92 ms | 123 ms | 0 |
| quintic | 2^22, 1/16 | 70.2 KB | 240.5 KB | 3.4× | 280 ms | 311 ms | 0 |
| octic | 2^16, 1/4 | — | 224.8 KB | — | — | 24 ms | 82 |
| octic | 2^20, 1/4 | — | 313.9 KB | — | — | 53 ms | 47 |

Proof sizes are Plonky3's serialized (postcard) sizes, a little larger than our calldata.

- **Prover time** barely moves. The hiding prover takes 2–31 ms more per proof: 6–33% longer, or 60% at 2^16 and rate 1/4. That outlier is mostly grinding noise, because both provers grind with fresh randomness and a plain proof there takes only 18 ms. At 2^22 the cost is a steady 31 ms.
- **Proof size** does not stay small. The masks add a roughly constant 130–180 KB, which is 2.8–3.9× the plain proof at these sizes. On Monad that alone would add 5–7M gas of calldata floor.
- **Soundness is the real problem.** Plonky3's hiding base-case report says it is "diagnostic only" and that "the full hiding reduction remains unavailable". Even so, it scores the final batching round with a proven list bound of 2^146 over a 2^154 field. That leaves 0–8 bits on quintic. Over the octic extension (≈ 2^247) the same report gives 82 proven bits at 2^16 before grinding (101 with grinding, which it marks "conditional") and 47 at 2^20. **As implemented and analysed today, hiding WHIR does not reach 100 proven bits on KoalaBear quintic at any size measured.** Any ZK candidate built on it needs a larger field, a different base case, or a new analysis.

## Security

Each item follows [security.md](../../docs/security.md). The sources and their status are in the [claims ledger](../../docs/claims.md). The figures are for two representative 2^22 configurations. Every configuration's union bound and weakest term are in `results/sweep.json`, and `scripts/security.py NAME` prints this statement for any configuration.

**1. Field.**
- KoalaBear, p = 2^31 − 2^24 + 1, with the quintic extension X^5 + X^2 − 1. That gives \|F\| = p^5 ≈ 2^155, of which Plonky3 counts 154 bits.
- Commitments are over the base field and challenges over the extension.
- Both profiles use the same field. Up to 2^22, the 128-bit profile does not need a larger extension; it grinds on the folding rounds instead (item 4).

**2. Error terms.** These come from Plonky3's `JohnsonBound` accounting at `0d80373`, summed into a union bound (Method 3).

**`k22_lir4_ff4_a2_d32_pow20_p100`**: 50 terms; field ≥ 2^154; initial domain 2^26, final domain 2^23

| Error term | Count | Weakest term (bits) | Grinding per instance (bits) | Group total (bits) |
|---|---:|---:|---:|---:|
| Initial claim batching (Schwartz-Zippel) | 1 | 146.7 | — | 146.7 |
| Out-of-domain samples | 4 | 112.4 | — | 111.9 |
| Folding: proximity gap, Johnson regime (DKT26 Thm 5.12, lines) | 16 | 105.4 | — | 103.0 |
| Final sumcheck | 6 | 153.0 | — | 150.4 |
| Folding: sumcheck | 16 | 136.7 | — | 134.5 |
| Query and out-of-domain combination | 3 | 151.5 | 19–20 | 151.4 |
| Queries (Johnson distance) | 4 | 102.3 | 19–20 | 100.6 |
| **All terms (union bound)** | 50 | | | **100.39** |

Fiat–Shamir with 256-bit digests: classical 100.4 bits (digest term alone 128.0), quantum 50.2 bits (digest term alone 85.3). With the theorems' stated constants: classical 100.4, quantum 48.9.

**`k22_lir2_ff4_a2_d32_pow24_p128`**: 50 terms; field ≥ 2^154; initial domain 2^24, final domain 2^21

| Error term | Count | Weakest term (bits) | Grinding per instance (bits) | Group total (bits) |
|---|---:|---:|---:|---:|
| Initial claim batching (Schwartz-Zippel) | 1 | 147.7 | — | 147.7 |
| Out-of-domain samples | 4 | 254.4 | — | 253.9 |
| Folding: proximity gap, Johnson regime (DKT26 Thm 5.12, lines) | 16 | 132.4 | 17–23 | 128.4 |
| Final sumcheck | 6 | 153.0 | — | 150.4 |
| Folding: sumcheck | 16 | 161.7 | 17–23 | 158.8 |
| Query and out-of-domain combination | 3 | 155.8 | 22–24 | 155.6 |
| Queries (Johnson distance) | 4 | 132.0 | 22–24 | 130.4 |
| **All terms (union bound)** | 50 | | | **128.08** |

Fiat–Shamir with 256-bit digests: classical 127.3 bits (digest term alone 128.0), quantum 64.0 bits (digest term alone 85.3). With the theorems' stated constants: classical 126.7, quantum 62.7.

- **Proximity gaps.** These use DKT26 Theorem 5.12 for lines only, because every fold combines two words (`num_functions = 2`). Plonky3 also has its own extension of that bound to degree-ℓ curves, which no paper states; it is not used here.
- **List bound.** The out-of-domain and combination terms use DKT26's list bound, eq. (67). Plonky3's comments mis-cite it as "[BCSS25] Thm 4.2".
- **Fold sumcheck.** Plonky3's fold-sumcheck term, 2ℓ/\|F\|, is 0.585 bits tighter than WHIR Theorem 5.2 as printed, although it follows from the proof. Those terms sit 25 or more bits above the weakest, so the difference moves no total.
- **Fiat–Shamir figure.** WHIR is round-by-round sound (WHIR Theorem 5.2). Compiled with Keccak-256 (the BCS transform), a classical attacker making t hash queries succeeds with probability about t·ε + t²/2^256, where ε is the round-by-round error. We use the union of all terms as ε, which is conservative. As in [security.md](../../docs/security.md#the-fiatshamir-figure), each figure is log₂ of the query count at which a bound reaches 1, with its constants taken as 1. The constants Chiesa–Yogev state, (t + k)·ε + 3.5t²/2^256 for k rounds (Theorems 25.2.1 and 31.2.1), lower it by at most 0.6 bits here; both are printed above.
- **The 128-bit profile and Keccak-256.** The profile counts the IOP's proven round-by-round soundness, with 256-bit Keccak digests ([charter decision 10](../../docs/charter.md#decisions)). The 128-bit configuration above has 128.08 bits, and compiles to 127.3: the figure security.md gives at the profile's floor. The digest term alone caps any argument with 256-bit digests at 128 bits.

**3. Digests.** Merkle leaves, Merkle nodes and the Fiat–Shamir sponge all use 32-byte Keccak-256.
- **Classical binding:** at most d/2 = 128 bits.
- **Quantum binding:** at most d/3 = 85.3 bits.
- **20-byte reference configurations:** 80 classical and 53.3 quantum bits from the digests alone. That fails both profiles' digest requirement; they appear only for comparison with upstream.

**4. Grinding.**
- **What one instance costs.** Plonky3 grinds one Keccak-256 per attempt, so z bits take 2^z attempts on average. Each configuration lists its bits per instance.
- **How many instances.** The 100-bit profile grinds only before the query steps: 3 to 5 instances, and Plonky3 grinds only the bits each term lacks. The 128-bit profile also grinds on every folding sumcheck round, which is 16 more instances at 2^22 with folding factor 4. The 128-bit configuration above grinds 4 × (2^17 + 2^19 + 2^21 + 2^23) + 2^24 + 2^23 + 2^22 + 2^24 ≈ 2^26.4 hashes per proof. The 100-bit one grinds 2^20 + 2^20 + 2^19 + 2^19 ≈ 2^21.6.
- **Client cost.** At the measured rates (67.3M hashes per second in Chromium with 8 threads, 10.3M with one), the 128-bit configuration above grinds for 1.3 s per proof on average with 8 threads and 8.6 s with one. The 100-bit one grinds for 47 ms and 0.3 s. Each instance takes an exponentially distributed time, so a proof's grinding at the 95th percentile is up to three times its mean (the frontier gives both).
- **Quantum value.** Against a quantum attacker, z bits of grinding are worth about z/2. That is our derivation (ethSTARK Theorem 6 inside CMS19 Theorem 8.6, where the term becomes t²·ε·2^−z), not a published statement. The quantum figures in item 5 already count grinding this way, because grinding is part of ε.

**5. Quantum soundness.** The model is the quantum random oracle model (QROM), with CMS19 Theorem 8.6(1). Compile a round-by-round sound IOP with error ε and λ-bit hash outputs. Then a t-query quantum attacker succeeds with probability O(t²ε + t³/2^λ). Read as [security.md](../../docs/security.md) reads it, with the constants taken as 1, the bound reaches 1 at about min{κ/2, λ/3} quantum bits, where κ = −log₂ε. The constants in CMS19's proof (§8.5.1), 6(t²ε + 4t³/2^λ), make that min{(κ − log₂6)/2, (λ − log₂24)/3}, which is 1.3 bits lower:

| | κ (union bound) | t²ε term | Digest term, λ = 256 | Quantum bits | With CMS19's constants |
|---|---:|---:|---:|---:|---:|
| 100-bit profile, `k22_lir4_ff4_a2_d32_pow20_p100` | 100.39 | 100.39/2 = 50.2 | 256/3 = 85.3 | **50.2** | 48.9 |
| 128-bit profile, `k22_lir2_ff4_a2_d32_pow24_p128` | 128.08 | 128.08/2 = 64.0 | 85.3 | **64.0** | 62.7 |
| 20-byte reference (λ = 160) | 100.39 | 50.2 | 160/3 = 53.3 | 50.2 | 48.9 |

Three caveats:
- **Metric.** This is the query count at which the bound reaches 1. The stricter worst-case metric, where success must stay at most 2^−κ for every t ≤ 2^κ, gives 33.5 and 42.7 (32.6 and 41.8 with CMS19's constants).
- **Hash chain.** CMS19 proves the theorem for a modified BCS hash chain. For the original chain it needs a stronger round-by-round soundness. Plonky3's `SerializingChallenger32` is an observe-and-rehash sponge that is literally neither, so treating it as the CMS19 oracle is an assumption (item 8).
- **ε.** CMS19 needs only the largest per-round error. Using the union bound instead is conservative.

**6. Zero-knowledge.** None. Plain WHIR opens codeword symbols of the witness, so these openings hide nothing. Plonky3's hiding WHIR was measured on the prover side (Zero knowledge, above). Under Plonky3's own analysis, it does not reach 100 proven bits on the quintic extension.

**7. Canonical encodings.** The checks are those in Method 3. Across the sweep, all 384,033 x + p re-encodings were rejected: every field element of 67 configurations, including one per decoding path, and a sample of 302–354 elements in each of the other 62. All 4,128 one-byte mutations were rejected too. Unlike upstream, the verifier checks the proof-of-work witnesses and the calldata length explicitly.

**8. Assumptions.**
- Keccak-256 is modelled as a random oracle, classical or quantum, for both the Merkle trees and Fiat–Shamir. Plonky3's challenger is modelled as the BCS/CMS19 hash chain.
- Reed–Solomon codes have mutual correlated agreement on lines up to the Johnson bound, as proven in DKT26 Theorem 5.12, and also by Haböck, in BCGM26 and in BCHKS25 Theorem 4.6. WHIR as published had assumed this (its Conjecture 4.12). DKT26 and BCHKS25 are complete preprints, which count as proven ([charter decision 9](../../docs/charter.md#decisions)).
- WHIR is round-by-round sound (Theorem 5.2), with the terms as Plonky3 itemises them at `0d80373`. Our sum matches Plonky3's `prescribed_security` exactly. The terms themselves were checked against the papers by reading, not re-derived (claims ledger).
- No conjecture is used.

## Judgement calls

Decisions the brief left open. Each is recorded so a reviewer can disagree with it.

1. **A new verifier rather than a patched upstream.** Upstream is unlicensed, so it cannot be copied or modified here, and its schedule is fixed in generated code. The Yul verifier is generated from each configuration and checked against Plonky3's own transcript. It is not hand-tuned. At upstream's witness size, rate, folding factor and 28-bit budget, with upstream's 20-byte digests, it costs 3.59M against upstream's 2.97M (see the digest table): 2.79M of execution against 2.08M, on 5.8 KB less calldata. The schedules are not identical. Upstream grinds 27 bits on each of its first four folding rounds, while ours needs no folding grinding at 100 bits. So the gap mixes schedule and implementation, but it is execution, not calldata: a hand-tuned verifier might recover part of it at every point here.
2. **Raw calldata, Montgomery form.** No selector and no ABI framing. The verifier is a single-purpose contract, and a wrapper adds a constant. Field elements are sent in the form Plonky3 hashes, which saves a conversion per element and keeps the range check exact.
3. **The opening point comes from the transcript** (see the [workload](../../workloads/whir-open.md)). This saves the 440 B of calldata upstream spends on an explicit point. In an application the point comes from the outer protocol's transcript.
4. **Union bound, not per-term bound.** Plonky3's `security_level` bounds each term separately. We raise it until the sum of all terms reaches the profile, which costs 1–2 bits of per-term level.
5. **The target is applied in the browser, to the mean, and checked end to end.** There are 129 configurations, too many to time each in every environment. So the prover is timed for each witness size and rate at a 16-bit grinding budget, and a configuration's time is derived from that run: its time without grinding, plus the configuration's own grinding at the environment's measured hash rate. The budget moves query counts by a few percent, which barely moves a commit-dominated prover. Every configuration that could decide the frontier is then timed end to end: the cheapest one whose derived time is within 2.5 s, and every cheaper one under 10 s. Grinding makes a proof's time random with a long tail, so five timed proofs are only five draws from it. Plonky3 keeps the smallest proof-of-work witness that passes, so the witnesses give each proof's exact hash count, and every environment proves the same seeds. A timed configuration's client time is therefore the median of its proofs' times less their own grinding, plus its grinding distribution at the measured rate. The model check (prover section) tests this split on every timed unit. The target applies to the mean, with the 95th percentile beside it. Chromium with 8 threads (an 8-core laptop) is the primary environment, and single-threaded Chromium the fallback.
6. **Binary Merkle trees by default.** With pruned multiproofs, arity 4 sends three siblings per level over half as many levels, which is 1.5× the sibling bytes, and it cost more at every point measured (see the arity table).
7. **Records are calibrations.** A standalone opening is not a design anyone would deploy alone. `results/records/` keeps one record per witness size and profile: the cheapest 32-byte configuration within the 10 s target in Chromium with 8 threads. A second record is upstream as reproduced. The security fields are filled in all the same.
8. **One reference machine.** Every timing comes from one Apple M3 Max (16 cores, 48 GB), with nothing else heavy running. `results/timing.json` records `uptime` before and after the run. Gas, sizes and soundness figures do not depend on the machine.

## Not measured

- **A zero-knowledge verifier on chain.** Plain WHIR is not zero-knowledge. The hiding prover was measured (above), but no EVM verifier for it was written, so its gas is unknown. Its proofs are 2.8–3.9× larger, so the calldata floor alone would add 5–7M gas.
- **Octic or other fields.** Experiment 02 chooses fields. Everything here is KoalaBear quintic. The 128-bit profile reaches its target on quintic through folding grinding; octic would need a new verifier.
- **Phones and other machines.** All client figures come from the M3 Max reference machine.
- **Batching.** One column, one opening. An application batches many columns and claims into one opening, which amortises most of this cost; experiment 05 measures that.
- **Other hashes.** Poseidon2 Merkle trees would cut prover time and raise verifier gas; that trade is out of scope here.
- **Gas against other verifier implementations.** The gap to upstream's hand-written verifier is measured only at upstream's own schedule.

## Reproduce

```bash
./run.sh                    # everything (several hours on an M3 Max)
STEPS="sweep" ./run.sh      # one step: upstream build sweep bench report
./bench.sh --help           # the timing benchmark on its own; run it on an otherwise idle machine
```

`results/` holds what the README's tables are built from. `run.sh` also writes each transaction's raw harness output to `results/raw/`, which git ignores; a re-run on the same calldata reproduces it exactly.

| Path | What |
|---|---|
| `results/upstream/` | Upstream's verifier as reproduced: gas on Monad and Ethereum (`onchain.json`), the non-canonical checks, the calldata manifest and the encoding probe |
| `results/configs.json` | Every configuration considered, with its schedule and soundness, feasible or not |
| `results/sweep.json` | One row per measured configuration: gas, calldata, rejection checks, soundness, grinding, and the seed of each of its 20 proofs (`whir-open prove --seed S --n 1` with the configuration's flags reproduces that proof) |
| `results/timing.json` | The timing benchmark, one record per unit: the run's settings, machine and `uptime` before and after, then grinding, prover and zero-knowledge timings, the WASM download sizes, and how many hashes each timed proof spent grinding |
| `results/frontier.json` | The frontier, from `scripts/report.py`; `python3 scripts/report.py tables` prints every table above, plus one row per configuration |
| `results/records/` | The result records for the repository table |
| `results/sample/` | One proof with its verifier; `tests/test_exp03_whir.py` checks it in CI |
