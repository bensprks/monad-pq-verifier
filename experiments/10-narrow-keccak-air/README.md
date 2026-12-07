# 10 · Narrow Keccak AIR under hiding FRI

**Verdict: Stop.** At the `128` profile, no realistic narrow Keccak AIR fits about 140 KB and 8.85M gas under Plonky3's hiding FRI.
- **The best realistic case** is Plonky3's `keccak-air`, reshaped to 155 columns with the smallest possible bus. Its proof is 137 KB (147 KB at 78 columns). Its withdrawal is estimated at 10.35M gas or more, by the more favourable of two estimates. To get there it needs rate 1/128, 28 bits of grinding and 3.2 GiB of WASM memory, and projects to 8.3 s with 8 threads only under the optimistic speedup (13.9 s under the conservative one).
- **ZisK's narrow layout** gives 152 KB, and no configuration under 140 KB.
- **Only a floor that no AIR reaches fits:** the bare Keccak state with no bus, at 98 KB and 7.8M–8.5M gas.

At 128, the quintic extension with grinding at the batching and folding challenges gives the smallest proofs; KoalaBear⁸'s are 18–26% larger. The reviewer's 100–125 KB at rate 1/8–1/16 with about 22 bits of grinding does not hold: those settings give 149–291 KB. A narrow AIR cuts `multi-stark`'s column evaluations from 92 KB to 3–6 KB, but its whole proof stays at 156–161 KB without zero-knowledge. At the `100` profile the realistic designs give 102–110 KB, in KoalaBear⁴. Nothing was timed.

## Question

Can a Keccak-f[1600] AIR of about 64–128 columns, under Plonky3's hiding FRI (`HidingFriPcs`) with Keccak-256 commitments, give a fully zero-knowledge proof of `qp-withdraw-v0` (about 20 permutations) that fits about 100–140 KB and 8.85M gas for the whole withdrawal at the `128` profile, while proving in at most 10 s in multi-threaded Chromium ([roadmap](../../docs/roadmap.md), track A)?

## Hypothesis and stop criteria

- **Why it might work.** A FRI proof opens every committed column at every query, so its size grows with the AIR's width and only logarithmically with its height. Plonky3's stock `keccak-air` has 2,633 columns and gives 1.63–3.01 MB proofs for 20 permutations under hiding FRI at 128 bits ([experiment 04](../04-keccak-circuit/README.md#n--20-single-threaded-in-headless-chromium)). Quantum Pools already proves its Poseidon2 withdrawal with the same scheme in 110–114 KB ([charter](../../docs/charter.md#first-applications)). A reviewer's note added two more levers: lower rates (1/8, 1/16) and more grinding (20–24 bits) should cut the queries enough to reach about 100–125 KB with 64–128 columns, and 20–24 bits of grinding should cost under 0.3 s in Chromium with 8 threads.
- **Stop rule (roadmap).** Full zero-knowledge at the `128` profile does not fit about 140 KB and 8.85M gas, or proving takes over 10 s in the browser. The method stops at the first decisive result: if the size model and the gas estimate show that no realistic design fits both within the browser budget, there is nothing to time.

## Method

The experiment never builds a Keccak AIR. It models the proof's size from the AIR's shape, checks the model against real hiding-FRI proofs of a proxy AIR with that shape, and takes the shapes from published Keccak layouts.

### 1. A shape-equivalent proxy

Under hiding FRI the proof depends on an AIR only through its shape: trace width and height, preprocessed width, which columns are read on the next row, and the maximum constraint degree, which fixes the number of quotient chunks. Every value the proof carries is an evaluation of a randomised polynomial, so what the constraints mean does not enter it.

[`prover/src/proxy.rs`](prover/src/proxy.rs) is an AIR with a given shape and nothing else: random columns, and product columns that each check one product of exactly the declared degree, one factor read on the next row. Its sizes are valid for any AIR of that shape. Its prover time is not, because a Keccak AIR's constraints cost more to evaluate. Its tests check that an honest trace satisfies it and a tampered one does not, and that Plonky3 refuses to prove a tampered trace (or the verifier rejects the proof).

[`prover/src/stark.rs`](prover/src/stark.rs) proves it with Plonky3's `uni-stark` at [`0d80373`](https://github.com/Plonky3/Plonky3/commit/0d803737b681774186cd283b1fd2d8e493655c82) in experiment 04's configuration: `HidingFriPcs` over KoalaBear with as many random codewords as the extension degree, salted Keccak-256 Merkle trees (`MerkleTreeHidingMmcs`, 5 salt elements per leaf, 32-byte digests) and a Keccak-256 transcript. Rate, queries, grinding at each site, folding arity, final polynomial and Merkle cap are settable. Every proof is serialised, deserialised and checked by Plonky3's verifier, and a serde counter splits it into field elements, digests and framing.

### 2. The size model

[`model.py`](model.py) rebuilds the same proof part by part:
- **Trees.** A random-polynomial tree (2D columns), the trace (W + D), a LogUp tree when the design has one ((k + 1)·D + D for k lookups), and C quotient chunks of 2D columns each, where C = 4 at degree 2 and 8 at degree 3 under zero knowledge. D is the extension degree. Every tree has 2^(h+1+b) leaves for 2^h trace rows at rate 2^−b, because hiding FRI doubles the trace.
- **Per query.** Each tree opens one row per matrix plus 5 salt elements per matrix, with a pruned multiproof. Its expected size for Q uniform queries is Σ over levels m of 2^m·((1 − 2^−m)^Q − (1 − 2^(1−m))^Q) digests.
- **FRI.** h + 1 − L folding bits in rounds of the largest arity allowed. Each round sends 2^a − 1 extension siblings and a salt per query, and its own multiproof. The final polynomial has 2^L coefficients.
- **The rest.** Out-of-domain values (trace and lookup columns at two points, everything else at one), one digest per commitment (2^c with a cap of height c), and one proof-of-work witness per grinding site.

Sizes are **flat bytes**: 4 per KoalaBear element and 32 per digest, as a fixed-layout verifier reads them from calldata. Plonky3's own serialisation (postcard) adds varint framing; its size is reported next to every measured proof.

The fewest queries for each setting come from Plonky3's own proven-security report (`p3_security::stark::proven_security_report`, the report experiment 04 used): the better of unique decoding and Johnson-regime list decoding, with 256-bit digests. `narrow-fri queries` computes it from the shape alone, and a test checks it against the report Plonky3 derives from the AIR itself.

### 3. Designs

Cells per permutation fix the trace: 20 permutations in 2^h rows need W = ⌈20 · cells / 2^h⌉ columns. Three designs span the range:

| Design | Cells per permutation | Degree | LogUp columns | Columns at 2^13 / 2^14 rows | What it is |
|---|---:|---:|---|---:|---|
| `state-floor` | 38,400 | 2 | none | 94 / 47 | The 1,600-bit state once per round, one bit per cell, and nothing else: no θ parities, no χ intermediates, no way to move bits between rows. No narrow layout comes close. ZisK's narrowest uses 89,775 cells (below). Its widest (2,611 columns) gets to 35,249 only because its 1,600 state columns carry two permutations at once. An optimistic floor. |
| `keccak-air-reshaped` | 63,192 | 3 | 2 (one lookup) | 155 / 78 | Plonky3's `keccak-air` (2,633 columns × 24 rows per permutation, [roadmap](../../docs/roadmap.md)) folded into fewer columns at no extra cell cost, which is itself optimistic. |
| `zisk-narrow` | 89,775 | 3 | 2 (one lookup) | 220 / 110 | ZisK's narrowest published layout: 266 columns, 177 constraints of degree 3, 704 opening points ([claims](../../docs/claims.md#narrow-keccak-airs-experiment-10)). Plonky3 reads only two rows, so the bus stands in for the other 702. |

The two realistic designs carry the smallest LogUp bus: one lookup, so two extension-field columns in their own committed tree, as Plonky3's `batch-stark` lays it out. A Plonky3 AIR reads only the current and next row, and a narrow layout cannot hold a round's state on one row, so state has to move between rows by some argument. A real design would likely need more than one lookup. Round constants are taken as periodic columns, so no design has preprocessed columns. Every choice here favours the candidate.

### 4. Sweep and budget

For each design and height (2^10–2^18 rows), the sweep tries every rate from 1/2 to 1/1024, query grinding of 16, 20, 22, 24, 26 and 28 bits, folding arity 2–32, final polynomial 1–1,024 and Merkle cap height 0–4. Profiles and challenge fields:
- **128:** KoalaBear⁸ (247.9 bits) and the quintic X⁵ + X² − 1 (154.9 bits).
- **100:** the quintic, KoalaBear⁸ and KoalaBear⁴ (123.9 bits).

Plonky3 can grind at four places: before the queries, the out-of-domain point, the batching challenge and each folding challenge. KoalaBear⁸ needs only the first. In the smaller fields the batching and folding errors are divided by a smaller field, so the Johnson regime needs grinding there too: in KoalaBear⁴ always, in the quintic at 128 bits. For those two fields the sweep also tries 20 or 24 bits at the out-of-domain and batching challenges, with 20 bits before each fold. That is 825,000 query counts, each tried with every cap height. Each configuration is checked against the browser budget:
- **Time.** Committed elements × 47.2 ns, divided by Chromium's 8-thread speedup, plus the expected grinding at every site at 67.3M hashes per second. 47.2 ns is experiment 04's uni-stark in single-threaded Chromium (540.2 ms for 11.4M committed elements, 20 permutations, rate 1/4), and experiment 03 measured 8 threads at 2.8–6.9× the speed of one ([experiment 03](../03-whir-baseline/README.md#proving-and-grinding-on-the-client)). The *optimistic* projection takes 6.9×, the *conservative* one 2.8×.
- **Memory.** 6.2 bytes of WASM memory per committed element (experiment 04: 71.0 MB for the same proof), within wasm32's 4 GiB.

The verdict uses the optimistic projection. It favours the candidate: a stop under it holds under any slower prover.

### 5. Measurement

`model.py measure` proves the proxy 20 times at experiment 04's own setting (2,637 columns, 2^9 rows, rate 1/4, 113 queries). It does the same at each design's smallest configuration in budget with 64–128 columns, at profile 128 (KoalaBear⁸ and the quintic) and profile 100 (the quintic and KoalaBear⁴). For these proofs a design's LogUp columns are folded into the main trace, and the model is checked on that shape: the same rows and openings, one tree fewer. (A real LogUp column depends on challenges drawn after the trace is committed, so it needs a tree of its own, which the designs' sizes include.) It also proves the proxy with Plonky3's `multi-stark` (WHIR, not zero-knowledge, experiment 04's configuration) to count the column evaluations its proof carries.

### 6. Gas

There is no Solidity verifier. Three estimates, none measured:
- **Floor.** Experiment 01's calldata floor, 21,000 + 40 per nonzero byte + 10 per zero byte, exact for a given proof size.
- **Scaled.** Quantum Pools' verifier, 5.59M gas for 110–114 KB of the same proof system ([charter](../../docs/charter.md#first-applications)), scaled by proof bytes.
- **Kernels.** The verifier's arithmetic and hashing counted with experiment 02's per-operation gas on Monad ([experiment 02](../02-field-kernels/README.md#on-chain-cost-per-operation-execution-gas-monad-rules)): leaf hashes, Merkle steps, the DEEP quotient for every opened column, FRI folds, the final polynomial and the constraints at the out-of-domain point. It has no memory, control-flow or transcript overhead, so it is a lower bound on execution.

A withdrawal adds 21,000, the proof's calldata at 16 gas per nonzero byte, and the part of Quantum Pools' 8.85M that is not its verifier or proof calldata (1.41M–1.48M), and pays at least the floor (experiment 01). For each design the sweep keeps three configurations within 10 s: the smallest, the cheapest by the kernel estimate, and the cheapest by either estimate among proofs of at most 140 KB.

## Results

All sizes are flat bytes. Prover times and memory are projections (Method 4), not timings, and gas is an estimate (Method 6). `python3 model.py tables` prints every table here from `results/`. Grinding is written as bits before the queries / at the out-of-domain and batching challenges / before each fold; a single number means the queries alone.

### The model against real proofs

Twenty proofs of the proxy at each point, every one verified by Plonky3's verifier. A design's LogUp columns are folded into its trace here (Method 5), so these shapes are one tree smaller than the designs' own proofs.

| Shape | Field | FRI | Flat bytes, 20 proofs (mean) | Model | Gap | Postcard bytes |
|---|---|---|---:|---:|---:|---:|
| Experiment 04's AIR: 2^9 × 2,637, 3 preprocessed, degree 3 | KoalaBear⁸ | rate 1/4, 113 queries, 16/16/0 bits | 1,613,680–1,622,768 (1,618,690) | 1,618,568 | −0.01% | 1,630,635–1,641,427 |
| `state-floor`, 128: 2^13 × 94, degree 2 | KoalaBear⁸ | rate 1/128, 29 queries, 28 bits | 116,660–120,820 (119,012) | 118,747 | −0.22% | 128,771–133,659 |
| `state-floor`, 128: 2^13 × 94, degree 2 | quintic | rate 1/256, 26 queries, 26/24/20 bits | 95,252–100,052 (98,084) | 98,033 | −0.05% | 106,490–112,234 |
| `state-floor`, 100: 2^13 × 94, degree 2 | quintic | rate 1/256, 19 queries, 26 bits | 73,184–76,544 (75,032) | 75,122 | +0.12% | 81,791–85,710 |
| `state-floor`, 100: 2^13 × 94, degree 2 | KoalaBear⁴ | rate 1/256, 19 queries, 28/24/20 bits | 69,460–72,180 (70,908) | 70,918 | +0.01% | 78,049–81,325 |
| `keccak-air-reshaped`, 128: 2^14 × (78 + 16), degree 3 | KoalaBear⁸ | rate 1/64, 34 queries, 28 bits | 154,060–157,420 (155,332) | 154,942 | −0.25% | 168,123–172,079 |
| `keccak-air-reshaped`, 128: 2^14 × (78 + 10), degree 3 | quintic | rate 1/64, 34 queries, 28/24/20 bits | 127,028–131,348 (129,145) | 128,710 | −0.34% | 140,999–146,169 |
| `keccak-air-reshaped`, 100: 2^14 × (78 + 10), degree 3 | quintic | rate 1/64, 25 queries, 26 bits | 97,968–100,848 (99,336) | 99,311 | −0.03% | 108,473–111,967 |
| `keccak-air-reshaped`, 100: 2^14 × (78 + 8), degree 3 | KoalaBear⁴ | rate 1/64, 25 queries, 28/24/20 bits | 90,356–94,036 (92,135) | 92,499 | +0.39% | 100,843–105,141 |
| `zisk-narrow`, 128: 2^14 × (110 + 16), degree 3 | KoalaBear⁸ | rate 1/64, 34 queries, 28 bits | 158,700–163,660 (161,324) | 161,342 | +0.01% | 172,518–178,473 |
| `zisk-narrow`, 128: 2^14 × (110 + 10), degree 3 | quintic | rate 1/64, 34 queries, 28/24/20 bits | 131,124–136,340 (134,591) | 134,342 | −0.19% | 144,721–150,992 |
| `zisk-narrow`, 100: 2^14 × (110 + 10), degree 3 | quintic | rate 1/64, 25 queries, 26 bits | 102,288–105,008 (103,800) | 103,791 | −0.01% | 112,780–116,146 |
| `zisk-narrow`, 100: 2^14 × (110 + 8), degree 3 | KoalaBear⁴ | rate 1/64, 25 queries, 28/24/20 bits | 94,100–98,580 (96,796) | 96,723 | −0.08% | 104,461–109,739 |

The model is within 0.39% of the measured mean everywhere, from 71 KB to 1.6 MB. Single proofs stay within 2.9% of their mean: the number of Merkle siblings depends on which queries share paths. Plonky3's postcard encoding adds 1.1% to experiment 04's wide proof and 8.7–12.7% to the narrow ones.

### Smallest proof within 10 s

The smallest proof each design reaches at any height when 8-thread Chromium is projected, optimistically, to finish within 10 s and within wasm32's memory. Time is given as optimistic–conservative.

**Profile 128**

| Design | Field | Rows × columns | Proof | Configuration | 8 threads | 1 thread | WASM memory |
|---|---|---|---:|---|---:|---:|---:|
| `state-floor` | quintic | 2^13 × 94 | **98.0 KB** | rate 1/256, 26 queries, 26/24/20 bits, arity 16, final polynomial 128 | 5.8–12.1 s | 39.6 s | 3.62 GiB |
| `keccak-air-reshaped` | quintic | 2^13 × 155 | **137.3 KB** | rate 1/128, 29 queries, 28/24/20 bits, arity 8, final polynomial 256 | 8.3–13.9 s | 55.8 s | 3.22 GiB |
| `zisk-narrow` | quintic | 2^14 × 110 | **152.3 KB** | rate 1/64, 34 queries, 28/24/20 bits, arity 16, final polynomial 256 | 7.7–12.3 s | 51.3 s | 2.67 GiB |
| `state-floor` | KoalaBear⁸ | 2^13 × 94 | 118.7 KB | rate 1/128, 29 queries, 28 bits, arity 8, final polynomial 256 | 6.6–10.5 s | 44.2 s | 2.22 GiB |
| `keccak-air-reshaped` | KoalaBear⁸ | 2^14 × 78 | 173.6 KB | rate 1/64, 34 queries, 28 bits, arity 16, final polynomial 256 | 7.6–13.0 s | 51.3 s | 3.09 GiB |
| `zisk-narrow` | KoalaBear⁸ | 2^14 × 110 | 180.0 KB | rate 1/64, 34 queries, 28 bits, arity 16, final polynomial 256 | 8.1–14.1 s | 54.4 s | 3.48 GiB |

**Profile 100**

| Design | Field | Rows × columns | Proof | Configuration | 8 threads | 1 thread | WASM memory |
|---|---|---|---:|---|---:|---:|---:|
| `state-floor` | KoalaBear⁴ | 2^13 × 94 | **70.9 KB** | rate 1/256, 19 queries, 28/24/20 bits, arity 16, final polynomial 128 | 8.5–14.3 s | 56.9 s | 3.35 GiB |
| `keccak-air-reshaped` | KoalaBear⁴ | 2^13 × 155 | **102.2 KB** | rate 1/128, 22 queries, 26/24/20 bits, arity 16, final polynomial 128 | 5.0–10.1 s | 34.1 s | 2.95 GiB |
| `zisk-narrow` | KoalaBear⁴ | 2^13 × 220 | **110.0 KB** | rate 1/128, 22 queries, 26/24/20 bits, arity 16, final polynomial 128 | 6.0–12.4 s | 40.5 s | 3.74 GiB |
| `state-floor` | quintic | 2^13 × 94 | 75.1 KB | rate 1/256, 19 queries, 26 bits, arity 16, final polynomial 128 | 5.3–11.6 s | 36.1 s | 3.62 GiB |
| `keccak-air-reshaped` | quintic | 2^13 × 155 | 104.7 KB | rate 1/128, 21 queries, 28 bits, arity 16, final polynomial 128 | 7.8–13.4 s | 52.3 s | 3.22 GiB |
| `zisk-narrow` | quintic | 2^14 × 110 | 117.4 KB | rate 1/64, 25 queries, 26 bits, arity 16, final polynomial 256 | 4.2–8.8 s | 28.3 s | 2.67 GiB |

KoalaBear⁸ at 100 gives 92.3, 135.1 and 140.4 KB (`results/model.json`).

- **At 128, nothing realistic fits.** `keccak-air-reshaped` reaches 137.3 KB only at 155 columns; with 64–128 columns it is 146.7 KB (2^14 × 78). `zisk-narrow` needs 152.3 KB. Only the floor that no AIR reaches gets near 100 KB.
- **The budget is spent on rate.** Every smallest proof at 128 sits at rate 1/64–1/256 with 26–28 bits of query grinding. Each projects to 5.8–8.3 s with 8 threads under the optimistic speedup and over 10 s under the conservative one. They need 2.2–3.6 GiB of WASM memory, against 71 MB for experiment 04's proof.
- **The quintic wins at 128 once it grinds.** Without grinding before the folds it is held to unique decoding and over 100 queries, or cannot reach 128 bits at all (Security, item 1). With 24 bits at the batching challenge and 20 before each fold, it needs the same 26–34 queries as KoalaBear⁸ and carries smaller elements, so its proofs are 15–21% smaller.
- **At 100, KoalaBear⁴ wins the same way.** With grinding at every site it reaches the Johnson regime at 19–22 queries, and gives 102–110 KB for the realistic designs (106–110 KB with 64–128 columns) and 71 KB for the floor.

**By budget.** Tighter budgets cost a few KB, because grinding and rate trade against each other:

| Design | Profile | Field | 10 s, optimistic | 10 s, conservative | 5 s, optimistic | 10 s, optimistic, at most 24 bits |
|---|---|---|---:|---:|---:|---:|
| `state-floor` | 128 | quintic | 98.0 KB (2^13, 1/256, 26 bits) | 102.8 KB (2^13, 1/128, 28 bits) | 101.2 KB (2^13, 1/256, 22 bits) | 101.2 KB (2^13, 1/256, 22 bits) |
| `keccak-air-reshaped` | 128 | quintic | 137.3 KB (2^13, 1/128, 28 bits) | 145.2 KB (2^13, 1/128, 22 bits) | 145.2 KB (2^13, 1/128, 22 bits) | 145.2 KB (2^13, 1/128, 22 bits) |
| `zisk-narrow` | 128 | quintic | 152.3 KB (2^14, 1/64, 28 bits) | 156.1 KB (2^14, 1/64, 26 bits) | 156.1 KB (2^14, 1/64, 26 bits) | 160.0 KB (2^14, 1/64, 22 bits) |
| `state-floor` | 128 | KoalaBear⁸ | 118.7 KB (2^13, 1/128, 28 bits) | 122.0 KB (2^13, 1/128, 24 bits) | 120.6 KB (2^12, 1/256, 26 bits) | 122.0 KB (2^13, 1/128, 24 bits) |
| `keccak-air-reshaped` | 128 | KoalaBear⁸ | 173.6 KB (2^14, 1/64, 28 bits) | 176.0 KB (2^13, 1/64, 28 bits) | 177.9 KB (2^14, 1/64, 24 bits) | 177.9 KB (2^14, 1/64, 24 bits) |
| `zisk-narrow` | 128 | KoalaBear⁸ | 180.0 KB (2^14, 1/64, 28 bits) | 193.4 KB (2^13, 1/64, 24 bits) | 184.4 KB (2^14, 1/64, 24 bits) | 184.4 KB (2^14, 1/64, 24 bits) |
| `state-floor` | 100 | KoalaBear⁴ | 70.9 KB (2^13, 1/256, 28 bits) | 76.8 KB (2^14, 1/128, 26 bits) | 74.1 KB (2^13, 1/256, 24 bits) | 74.1 KB (2^13, 1/256, 24 bits) |
| `keccak-air-reshaped` | 100 | KoalaBear⁴ | 102.2 KB (2^13, 1/128, 26 bits) | 106.2 KB (2^13, 1/128, 22 bits) | 106.2 KB (2^13, 1/128, 22 bits) | 106.2 KB (2^13, 1/128, 22 bits) |
| `zisk-narrow` | 100 | KoalaBear⁴ | 110.0 KB (2^13, 1/128, 26 bits) | 113.9 KB (2^14, 1/64, 24 bits) | 113.9 KB (2^14, 1/64, 24 bits) | 113.9 KB (2^14, 1/64, 24 bits) |
| `state-floor` | 100 | quintic | 75.1 KB (2^13, 1/256, 26 bits) | 78.4 KB (2^13, 1/128, 28 bits) | 78.4 KB (2^13, 1/256, 22 bits) | 78.4 KB (2^13, 1/256, 22 bits) |
| `keccak-air-reshaped` | 100 | quintic | 104.7 KB (2^13, 1/128, 28 bits) | 108.8 KB (2^13, 1/128, 24 bits) | 108.8 KB (2^13, 1/128, 24 bits) | 108.8 KB (2^13, 1/128, 24 bits) |
| `zisk-narrow` | 100 | quintic | 117.4 KB (2^14, 1/64, 26 bits) | 117.4 KB (2^14, 1/64, 26 bits) | 117.4 KB (2^14, 1/64, 26 bits) | 121.3 KB (2^14, 1/64, 24 bits) |

The bits shown are those before the queries.

### Where the bytes go

The smallest proofs within 10 s at profile 128 in the quintic, by part:

| Part | `state-floor` | `keccak-air-reshaped` | `zisk-narrow` |
|---|---:|---:|---:|
| Random-polynomial rows | 1.0 KB | 1.2 KB | 1.4 KB |
| Trace rows | 10.3 KB | 18.6 KB | 15.6 KB |
| Lookup rows | — | 1.7 KB | 2.0 KB |
| Quotient rows | 4.2 KB | 9.3 KB | 10.9 KB |
| Salts | 3.1 KB | 6.4 KB | 7.5 KB |
| **Merkle paths of the committed trees** | **41.0 KB** | **56.7 KB** | **65.5 KB** |
| FRI siblings | 11.4 KB | 8.1 KB | 15.0 KB |
| FRI salts | 1.0 KB | 1.2 KB | 1.4 KB |
| FRI Merkle paths | 18.2 KB | 20.0 KB | 20.8 KB |
| Out-of-domain values | 5.0 KB | 8.8 KB | 7.0 KB |
| Final polynomial | 2.6 KB | 5.1 KB | 5.1 KB |
| Commitments, proof-of-work witnesses, degree bits | 0.2 KB | 0.2 KB | 0.2 KB |
| **Total** | **98.0 KB** | **137.3 KB** | **152.3 KB** |

The trace's own columns are 10–19 KB. Merkle paths are 59–86 KB, because each committed tree (random polynomial, trace, lookup, quotient) pays its own multiproof at depth 21–22. Hiding FRI adds one of those trees, and the LogUp bus another. Degree 3 doubles the quotient chunks from 4 to 8. In KoalaBear⁸ every extension value takes 8 elements instead of 5, in FRI siblings, out-of-domain values, quotient chunks and the final polynomial, and the smallest proofs are 118.7, 173.6 and 180.0 KB.

**The floor is structural.** The last column below is the same proof with no trace columns at all (only the trace's random codewords remain), at the best configuration `state-floor` can afford at that height:

| Rows | `state-floor` | `keccak-air-reshaped` | `zisk-narrow` | No trace columns |
|---|---:|---:|---:|---:|
| 2^10 | 169.7 KB (750 columns, 1/256) | 278.5 KB (1,235, 1/128) | 359.5 KB (1,754, 1/128) | 61.7 KB (1/256) |
| 2^11 | 122.4 KB (375, 1/256) | 190.6 KB (618, 1/128) | 231.0 KB (877, 1/128) | 68.4 KB (1/256) |
| 2^12 | 103.9 KB (188, 1/256) | 152.2 KB (309, 1/128) | 172.5 KB (439, 1/128) | 76.8 KB (1/256) |
| 2^13 | **98.0 KB** (94, 1/256) | **137.3 KB** (155, 1/128) | 161.9 KB (220, 1/64) | 84.5 KB (1/256) |
| 2^14 | 102.9 KB (47, 1/128) | 146.7 KB (78, 1/64) | **152.3 KB** (110, 1/64) | 95.6 KB (1/128) |
| 2^15 | 110.9 KB (24, 1/128) | 150.7 KB (39, 1/64) | 172.9 KB (55, 1/32) | 107.1 KB (1/128) |
| 2^16 | 126.7 KB (12, 1/64) | 178.8 KB (20, 1/32) | 180.5 KB (28, 1/32) | 124.6 KB (1/64) |
| 2^17 | 153.8 KB (6, 1/32) | 220.8 KB (10, 1/16) | 221.8 KB (14, 1/16) | 152.6 KB (1/32) |
| 2^18 | — | — | 288.5 KB (7, 1/8) | — |

Profile 128, quintic, within 10 s (optimistic). Narrowing the AIR trades columns for rows. Taller traces cost more per query (deeper paths, more folding), and the fixed-width trees (random polynomial, quotient, random codewords) grow with the height, so less rate is affordable. Around 2^13–2^14 rows, where 64–128 columns hold the workload, a proof with no trace columns at all is already 84.5–95.6 KB (101.8–112.0 KB in KoalaBear⁸).

### Rate and grinding

The reviewer's sweep: proof size (queries) for 64–128 columns, smallest over arity, final polynomial, cap height and, in the small fields, the other grinding sites. The time column is the projection with 8 threads at 24 bits; memory does not depend on grinding.

**Profile 128, quintic**

| Design | Rows × columns | Rate | 16 bits | 20 bits | 22 bits | 24 bits | 26 bits | 28 bits | 8 threads at 24 bits | WASM memory |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `state-floor` | 2^13 × 94 | 1/4 | 244.9 KB (113) | 237.7 KB (109) | 234.0 KB (107) | 230.4 KB (105) | 226.8 KB (103) | 223.1 KB (101) | 0.8–0.9 s | 0.06 GiB |
| `state-floor` | 2^13 × 94 | 1/8 | 185.2 KB (75) | 181.0 KB (73) | 176.8 KB (71) | 174.7 KB (70) | 172.5 KB (69) | 168.3 KB (67) | 0.9–1.1 s | 0.11 GiB |
| `state-floor` | 2^13 × 94 | 1/16 | 155.9 KB (57) | 151.3 KB (55) | 148.9 KB (54) | 146.6 KB (53) | 144.2 KB (52) | 141.9 KB (51) | 0.6–1.0 s | 0.23 GiB |
| `keccak-air-reshaped` | 2^14 × 78 | 1/4 | 331.7 KB (113) | 321.6 KB (109) | 316.5 KB (107) | 311.5 KB (105) | 306.4 KB (103) | 301.3 KB (101) | 0.9–1.2 s | 0.14 GiB |
| `keccak-air-reshaped` | 2^14 × 78 | 1/8 | 251.2 KB (76) | 242.7 KB (73) | 239.9 KB (72) | 234.2 KB (70) | 231.4 KB (69) | 228.6 KB (68) | 1.1–1.6 s | 0.29 GiB |
| `keccak-air-reshaped` | 2^14 × 78 | 1/16 | 207.9 KB (57) | 201.7 KB (55) | 198.7 KB (54) | 195.5 KB (53) | 192.3 KB (52) | 189.1 KB (51) | 1.0–2.0 s | 0.57 GiB |
| `zisk-narrow` | 2^14 × 110 | 1/4 | 347.4 KB (113) | 336.8 KB (109) | 331.5 KB (107) | 326.2 KB (105) | 320.8 KB (103) | 315.5 KB (101) | 1.0–1.3 s | 0.17 GiB |
| `zisk-narrow` | 2^14 × 110 | 1/8 | 262.2 KB (76) | 253.4 KB (73) | 250.4 KB (72) | 244.5 KB (70) | 241.5 KB (69) | 238.5 KB (68) | 1.2–1.8 s | 0.33 GiB |
| `zisk-narrow` | 2^14 × 110 | 1/16 | 216.5 KB (57) | 210.1 KB (55) | 206.8 KB (54) | 203.6 KB (53) | 200.3 KB (52) | 196.9 KB (51) | 1.1–2.3 s | 0.67 GiB |

**Profile 128, KoalaBear⁸**

| Design | Rows × columns | Rate | 16 bits | 20 bits | 22 bits | 24 bits | 26 bits | 28 bits | 8 threads at 24 bits | WASM memory |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `state-floor` | 2^13 × 94 | 1/4 | 283.6 KB (113) | 275.4 KB (109) | 271.3 KB (107) | 267.1 KB (105) | 263.0 KB (103) | 258.8 KB (101) | 0.3–0.5 s | 0.07 GiB |
| `state-floor` | 2^13 × 94 | 1/8 | 214.9 KB (75) | 210.1 KB (73) | 205.3 KB (71) | 202.9 KB (70) | 200.4 KB (69) | 195.6 KB (67) | 0.4–0.7 s | 0.14 GiB |
| `state-floor` | 2^13 × 94 | 1/16 | 180.2 KB (57) | 175.0 KB (55) | 172.3 KB (54) | 169.7 KB (53) | 167.0 KB (52) | 164.4 KB (51) | 0.6–1.1 s | 0.28 GiB |
| `keccak-air-reshaped` | 2^14 × 78 | 1/4 | 392.6 KB (113) | 380.7 KB (109) | 374.8 KB (107) | 368.9 KB (105) | 362.9 KB (103) | 357.0 KB (101) | 0.5–0.8 s | 0.19 GiB |
| `keccak-air-reshaped` | 2^14 × 78 | 1/8 | 292.9 KB (75) | 286.3 KB (73) | 279.8 KB (71) | 276.6 KB (70) | 273.3 KB (69) | 266.7 KB (67) | 0.7–1.4 s | 0.39 GiB |
| `keccak-air-reshaped` | 2^14 × 78 | 1/16 | 244.6 KB (57) | 237.6 KB (55) | 234.1 KB (54) | 230.5 KB (53) | 227.0 KB (52) | 223.4 KB (51) | 1.2–2.5 s | 0.77 GiB |
| `zisk-narrow` | 2^14 × 110 | 1/4 | 409.1 KB (113) | 396.7 KB (109) | 390.6 KB (107) | 384.4 KB (105) | 378.2 KB (103) | 372.0 KB (101) | 0.5–0.9 s | 0.22 GiB |
| `zisk-narrow` | 2^14 × 110 | 1/8 | 304.5 KB (75) | 297.7 KB (73) | 291.0 KB (71) | 287.6 KB (70) | 284.2 KB (69) | 277.4 KB (67) | 0.8–1.5 s | 0.44 GiB |
| `zisk-narrow` | 2^14 × 110 | 1/16 | 254.0 KB (57) | 246.7 KB (55) | 243.0 KB (54) | 239.3 KB (53) | 235.7 KB (52) | 232.0 KB (51) | 1.3–2.8 s | 0.87 GiB |

**Profile 100, KoalaBear⁴**

| Design | Rows × columns | Rate | 16 bits | 20 bits | 22 bits | 24 bits | 26 bits | 28 bits | 8 threads at 24 bits | WASM memory |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `state-floor` | 2^13 × 94 | 1/4 | 182.0 KB (85) | 174.7 KB (81) | 171.0 KB (79) | 167.3 KB (77) | 163.6 KB (75) | 160.0 KB (73) | 0.8–0.9 s | 0.05 GiB |
| `state-floor` | 2^13 × 94 | 1/8 | 138.9 KB (57) | 132.7 KB (54) | 130.6 KB (53) | 128.6 KB (52) | 124.4 KB (50) | 122.3 KB (49) | 0.4–0.6 s | 0.11 GiB |
| `state-floor` | 2^13 × 94 | 1/16 | 116.4 KB (43) | 111.9 KB (41) | 109.6 KB (40) | 107.3 KB (39) | 104.9 KB (38) | 102.6 KB (37) | 0.6–0.9 s | 0.21 GiB |
| `keccak-air-reshaped` | 2^14 × 78 | 1/4 | 244.3 KB (85) | 234.5 KB (81) | 229.6 KB (79) | 224.6 KB (77) | 219.7 KB (75) | 214.7 KB (73) | 0.9–1.1 s | 0.13 GiB |
| `keccak-air-reshaped` | 2^14 × 78 | 1/8 | 184.8 KB (57) | 176.3 KB (54) | 173.5 KB (53) | 170.6 KB (52) | 165.0 KB (50) | 162.1 KB (49) | 1.1–1.5 s | 0.25 GiB |
| `keccak-air-reshaped` | 2^14 × 78 | 1/16 | 153.1 KB (43) | 146.9 KB (41) | 143.8 KB (40) | 140.7 KB (39) | 137.6 KB (38) | 134.5 KB (37) | 1.4–2.2 s | 0.50 GiB |
| `zisk-narrow` | 2^14 × 110 | 1/4 | 256.2 KB (85) | 245.9 KB (81) | 240.7 KB (79) | 235.5 KB (77) | 230.3 KB (75) | 225.0 KB (73) | 1.0–1.2 s | 0.15 GiB |
| `zisk-narrow` | 2^14 × 110 | 1/8 | 193.1 KB (57) | 184.3 KB (54) | 181.3 KB (53) | 178.3 KB (52) | 172.4 KB (50) | 169.4 KB (49) | 1.1–1.7 s | 0.30 GiB |
| `zisk-narrow` | 2^14 × 110 | 1/16 | 159.6 KB (43) | 153.2 KB (41) | 150.0 KB (40) | 146.7 KB (39) | 143.5 KB (38) | 140.2 KB (37) | 1.5–2.5 s | 0.60 GiB |

`python3 model.py tables` also prints the quintic at 100, which is 4–7% larger than KoalaBear⁴ here.

- **The reviewer's estimate does not hold.** Rate 1/8–1/16 with about 22 bits gives 149–250 KB at 128 bits in the quintic and 172–291 KB in KoalaBear⁸, not 100–125 KB. Even at profile 100 it gives 110–181 KB in KoalaBear⁴.
- **Grinding buys little.** Each 4 bits saves 2–4 queries at these rates, so going from 16 to 28 bits shrinks the proof by about 9% at 128 and 12% at 100.
- **Rate buys more, and the prover pays for it.** Each halving of the rate doubles the committed elements, so it doubles the prover's work and memory: 0.06, 0.11 and 0.23 GiB at rates 1/4, 1/8 and 1/16 for `state-floor` in the quintic. The smallest proofs at 128 sit at rates 1/64–1/256, which projects to 2.2–3.6 GiB and 40–56 s on one thread.

### Grinding, against experiment 03

The budget prices grinding at experiment 03's measured Keccak-256 rates in Chromium ([experiment 03](../03-whir-baseline/README.md#proving-and-grinding-on-the-client)). Its timed searches match the expectation at 20 bits and come in under it at 24 and 28 bits, where it ran only 10 and 3:

| Bits | Hashes (expected) | 8 threads: expected | 8 threads: experiment 03, mean | 1 thread: expected | 1 thread: experiment 03, mean |
|---:|---:|---:|---:|---:|---:|
| 20 | 2^20 | 16 ms | 16 ms (200 searches) | 0.10 s | 0.10 s (200) |
| 24 | 2^24 | 0.25 s | 0.21 s (10) | 1.6 s | 1.4 s (10) |
| 26 | 2^26 | 1.0 s | — | 6.5 s | — |
| 28 | 2^28 | 4.0 s | 2.2 s (3) | 26.1 s | 14.5 s (3) |

- **The reviewer's figure holds:** 20–24 bits cost under 0.3 s with 8 threads.
- **The smallest proofs grind more.** They use 26–28 bits before the queries, 1.0–4.0 s on average. In the quintic at 128 and in KoalaBear⁴, the 24 bits at the out-of-domain and batching challenges add 0.5 s, and 20 bits before each of the two folds add 31 ms.
- **The tail is long.** A search takes an exponentially distributed time, so its 95th percentile is 3.0 times its mean: 12 s at 28 bits.

### Gas

The verifier columns are execution only. The withdrawal columns add the base cost, the proof's calldata and the rest of Quantum Pools' withdrawal (Method 6), and take the calldata floor if it is higher. Each range comes from Quantum Pools' 110–114 KB. "Size" is the smallest proof within 10 s, "gas" the cheapest within 10 s by the kernel estimate. "≤ 140 KB" marks a configuration that is also the cheapest by either estimate among proofs of at most 140 KB.

**Profile 128**

| Design | Field | Chosen for | Proof | Calldata floor | Verifier: scaled | Verifier: kernels | Withdrawal: scaled | Withdrawal: kernels | Configuration |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| `state-floor` | quintic | size | 98.0 KB | 3.93M | 4.81M–4.98M | 5.44M | **7.81M–8.05M** | **8.44M–8.50M** | rate 1/256, 26 queries, 26/24/20 bits, arity 16, final polynomial 128 |
| `state-floor` | quintic | gas, ≤ 140 KB | 123.6 KB | 4.95M | 6.06M–6.28M | 2.54M | 9.47M–9.75M | **5.95M–6.01M** | rate 1/128, 29 queries, 28/24/20 bits, arity 8, final polynomial 4 |
| `state-floor` | KoalaBear⁸ | size, ≤ 140 KB | 118.7 KB | 4.76M | 5.82M–6.03M | 25.01M | 9.15M–9.43M | 28.34M–28.40M | rate 1/128, 29 queries, 28 bits, arity 8, final polynomial 256 |
| `state-floor` | KoalaBear⁸ | gas | 147.5 KB | 5.90M | 7.23M–7.50M | 5.88M | 11.02M–11.35M | 9.67M–9.73M | rate 1/128, 29 queries, 28 bits, arity 4, final polynomial 4 |
| `keccak-air-reshaped` | quintic | size, ≤ 140 KB | 137.3 KB | 5.49M | 6.73M–6.97M | 10.39M | 10.35M–10.66M | 14.01M–14.08M | rate 1/128, 29 queries, 28/24/20 bits, arity 8, final polynomial 256 |
| `keccak-air-reshaped` | quintic | gas | 182.8 KB | 7.31M | 8.96M–9.29M | 3.84M | 13.31M–13.70M | 8.19M–8.26M | rate 1/64, 34 queries, 28/24/20 bits, arity 4, final polynomial 4 |
| `keccak-air-reshaped` | KoalaBear⁸ | size | 173.6 KB | 6.94M | 8.51M–8.82M | 31.70M | 12.72M–13.09M | 35.90M–35.97M | rate 1/64, 34 queries, 28 bits, arity 16, final polynomial 256 |
| `keccak-air-reshaped` | KoalaBear⁸ | gas | 200.2 KB | 8.00M | 9.82M–10.17M | 10.24M | 14.44M–14.87M | 14.87M–14.93M | rate 1/64, 34 queries, 28 bits, arity 4, final polynomial 4 |
| `zisk-narrow` | quintic | size | 152.3 KB | 6.09M | 7.47M–7.74M | 11.39M | 11.33M–11.67M | 15.26M–15.32M | rate 1/64, 34 queries, 28/24/20 bits, arity 16, final polynomial 256 |
| `zisk-narrow` | quintic | gas | 216.6 KB | 8.66M | 10.62M–11.01M | 4.35M | 15.51M–15.96M | 9.25M–9.31M | rate 1/32, 41 queries, 28/24/20 bits, arity 4, final polynomial 4 |
| `zisk-narrow` | KoalaBear⁸ | size | 180.0 KB | 7.20M | 8.83M–9.15M | 32.94M | 13.13M–13.52M | 37.25M–37.31M | rate 1/64, 34 queries, 28 bits, arity 16, final polynomial 256 |
| `zisk-narrow` | KoalaBear⁸ | gas | 206.6 KB | 8.26M | 10.13M–10.50M | 11.48M | 14.86M–15.29M | 16.21M–16.27M | rate 1/64, 34 queries, 28 bits, arity 4, final polynomial 4 |

**Profile 100**

| Design | Field | Chosen for | Proof | Calldata floor | Verifier: scaled | Verifier: kernels | Withdrawal: scaled | Withdrawal: kernels | Configuration |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| `state-floor` | KoalaBear⁴ | size | 70.9 KB | 2.85M | 3.48M–3.60M | 2.92M | 6.04M–6.23M | 5.49M–5.55M | rate 1/256, 19 queries, 28/24/20 bits, arity 16, final polynomial 128 |
| `state-floor` | KoalaBear⁴ | gas, ≤ 140 KB | 88.3 KB | 3.54M | 4.33M–4.49M | 1.54M | 7.18M–7.40M | 4.39M–4.45M | rate 1/128, 22 queries, 26/24/20 bits, arity 8, final polynomial 16 |
| `keccak-air-reshaped` | KoalaBear⁴ | size | 102.2 KB | 4.10M | 5.01M–5.20M | 4.47M | 8.08M–8.33M | 7.54M–7.60M | rate 1/128, 22 queries, 26/24/20 bits, arity 16, final polynomial 128 |
| `keccak-air-reshaped` | KoalaBear⁴ | gas, ≤ 140 KB | 120.1 KB | 4.81M | 5.89M–6.10M | 2.29M | 9.24M–9.52M | 5.65M–5.71M | rate 1/64, 25 queries, 28/24/20 bits, arity 8, final polynomial 4 |
| `zisk-narrow` | KoalaBear⁴ | size | 110.0 KB | 4.41M | 5.40M–5.59M | 5.23M | 8.59M–8.85M | 8.42M–8.48M | rate 1/128, 22 queries, 26/24/20 bits, arity 16, final polynomial 128 |
| `zisk-narrow` | KoalaBear⁴ | gas, ≤ 140 KB | 122.2 KB | 4.89M | 5.99M–6.21M | 2.50M | 9.38M–9.66M | 5.88M–5.95M | rate 1/64, 25 queries, 28/24/20 bits, arity 8, final polynomial 4 |
| `state-floor` | quintic | size | 75.1 KB | 3.02M | 3.68M–3.82M | 4.08M | 6.32M–6.52M | 6.72M–6.78M | rate 1/256, 19 queries, 26 bits, arity 16, final polynomial 128 |
| `keccak-air-reshaped` | quintic | size | 104.7 KB | 4.19M | 5.13M–5.32M | 5.96M | 8.24M–8.49M | 9.06M–9.13M | rate 1/128, 21 queries, 28 bits, arity 16, final polynomial 128 |
| `zisk-narrow` | quintic | size | 117.4 KB | 4.70M | 5.76M–5.97M | 8.54M | 9.07M–9.34M | 11.85M–11.91M | rate 1/64, 25 queries, 26 bits, arity 16, final polynomial 256 |

- **At 128, within 140 KB, the realistic designs are over 8.85M by both estimates.** `keccak-air-reshaped` has a single configuration under 140 KB, at 10.35M–10.66M scaled and 14.0M by kernels. `zisk-narrow` has none. Scaling from Quantum Pools gives its own 110–114 KB proof about 8.85M, so by that estimate any larger proof costs more.
- **The kernel estimate falls with the final polynomial,** because the verifier evaluates that polynomial at every query (for `keccak-air-reshaped` in the quintic, 256 coefficients at each of 29 queries). A final polynomial of 4 coefficients costs folding rounds and bytes instead. It brings `keccak-air-reshaped` to 8.19M–8.26M by kernels, but at 182.8 KB and 13.3M or more scaled. `zisk-narrow` stays over 8.85M by both estimates.
- **Only the floor fits at 128,** at 98.0 KB: 7.81M–8.05M scaled and 8.44M–8.50M by kernels.
- **At 100** every design comes under 8.85M by at least one estimate. Profile 100 does not decide this experiment. `python3 model.py tables` also lists the quintic's cheapest configurations there.

### `multi-stark`: column evaluations for a narrow AIR

Experiment 04 found 92 KB of its `multi-stark` (WHIR, not zero-knowledge) proof in column evaluations: 2,637 values at the current row and 228 at the next, each 32 bytes in KoalaBear⁸. With the proxy at experiment 04's configuration (rate 1/4, 128 bits), three proofs per shape, all verified:

| Shape | Values opened | Column evaluations | Whole proof (postcard) |
|---|---:|---:|---:|
| 2^9 × 2,637, the proxy at experiment 04's width | 2,637 + 1,319 | 126,592 B | 332.8–334.6 KB |
| 2^13 × 128 | 128 + 64 | 6,144 B | 159.5–160.6 KB |
| 2^14 × 64 | 64 + 32 | 3,072 B | 156.4–156.8 KB |

The column evaluations are exactly 32 bytes per opened value: (2,637 + 228) × 32 = 91,680 B is experiment 04's 92 KB, and a narrow AIR cuts them to 3–6 KB. (The proxy reads more columns on the next row than `keccak-air` does, hence its 127 KB at full width.) What remains is mostly the WHIR opening, which keeps the whole proof at 156–161 KB at 128 bits, without zero-knowledge.

## Security

Each item follows [security.md](../../docs/security.md). The scheme is experiment 04's `uni-stark` with hiding FRI, and [experiment 04](../04-keccak-circuit/README.md#plonky3-uni-stark-hiding-fri-zk) sets out Plonky3's bound in full. This section gives the figures for the configurations above. Every configuration's terms are in `results/model.json`.

**1. Field.** KoalaBear, p = 2^31 − 2^24 + 1. Commitments are over the base field, challenges over an extension:
- **Profile 128:** the quintic X⁵ + X² − 1 (154.9 bits, of which Plonky3 counts 154) gives the smallest proofs; KoalaBear⁸ (247.9 bits) is shown alongside.
- **Profile 100:** KoalaBear⁴ (123.9 bits) gives the smallest proofs; the quintic and KoalaBear⁸ are shown alongside.
- **Why the small fields grind.** In the Johnson regime the batching term and the folding rounds' list-decoding error are divided by the field size, and in the quintic at 128 and KoalaBear⁴ at 100 they fall short of the profile. Plonky3's report credits grinding at both. Take 2^13 rows × 94 columns at degree 2, folding arity 8, a final polynomial of 64 coefficients and 28 bits before the queries:
  - **Quintic, 128 bits.** With 24 bits at the batching challenge alone, the report falls back to unique decoding: 102 queries at rate 1/128. With 20 bits before each fold as well, the Johnson regime needs 29. Without the batching grinding, 128 bits is out of reach at rates 1/64 and 1/128.
  - **KoalaBear⁴, 100 bits.** With 24 bits at the batching challenge alone it needs 74 queries at rate 1/64, and cannot reach 100 bits at rate 1/128. With 20 bits before each fold as well it needs 25 and 22.
  - KoalaBear⁸, and the quintic at 100, reach their profiles in the Johnson regime without either.
- **Domains.** The smallest configurations evaluate over 2^21 or 2^22 points, because hiding FRI doubles the trace before the low-degree extension.

**2. Error terms.** These come from Plonky3's `proven_security_report` at `0d80373`. It takes the better of unique decoding and Johnson-regime list decoding, and each regime's figure is its weakest term. Figures are in bits, for the smallest configuration within 10 s; query grinding is in brackets, and the batching term includes its own grinding.

| Design | Profile | Field | Regime | AIR composition | DEEP-ALI | Low-degree test | Batch combination | Weakest | Union | Fiat–Shamir |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| `state-floor` | 128 | quintic | Johnson, m = 11 | 139.92 | 154.15 | 128.11 (26) | 128.07 | 128.07 | 127.09 | 127.34 |
| `keccak-air-reshaped` | 128 | quintic | Johnson, m = 14 | 139.37 | 153.47 | 128.03 (28) | 128.27 | 128.03 | 127.14 | 127.32 |
| `zisk-narrow` | 128 | quintic | Johnson, m = 20 | 139.86 | 152.47 | 128.61 (28) | 128.11 | 128.11 | 127.34 | 127.35 |
| `state-floor` | 128 | KoalaBear⁸ | Johnson, m = 1,000 | 226.98 | 217.21 | 129.48 (28) | 179.54 | 129.48 | 129.48 | 127.74 |
| `keccak-air-reshaped` | 128 | KoalaBear⁸ | Johnson, m = 1,000 | 227.75 | 215.86 | 129.98 (28) | 180.25 | 129.98 | 129.98 | 127.82 |
| `zisk-narrow` | 128 | KoalaBear⁸ | Johnson, m = 1,000 | 227.25 | 215.86 | 129.98 (28) | 180.00 | 129.98 | 129.98 | 127.82 |
| `state-floor` | 100 | KoalaBear⁴ | Johnson, m = 4 | 110.28 | 124.51 | 100.77 (28) | 101.20 | 100.77 | 99.97 | 100.77 |
| `keccak-air-reshaped` | 100 | KoalaBear⁴ | Johnson, m = 6 | 109.52 | 123.63 | 100.46 (26) | 100.82 | 100.46 | 99.63 | 100.46 |
| `zisk-narrow` | 100 | KoalaBear⁴ | Johnson, m = 6 | 109.02 | 123.63 | 100.46 (26) | 100.42 | 100.42 | 99.44 | 100.42 |
| `state-floor` | 100 | quintic | Johnson, m = 21 | 139.02 | 129.25 | 101.36 (26) | 101.36 | 101.36 | 100.36 | 101.36 |
| `keccak-air-reshaped` | 100 | quintic | Johnson, m = 30 | 138.29 | 128.40 | 101.00 (28) | 101.05 | 101.00 | 100.02 | 101.00 |
| `zisk-narrow` | 100 | quintic | Johnson, m = 45 | 138.71 | 127.32 | 100.60 (26) | 100.66 | 100.60 | 99.63 | 100.60 |

- **The 128 profile.** Plonky3's report also carries a commitment-collision term of 128 bits for 256-bit digests, so with it the weakest term is exactly 128. The profile counts the IOP's round-by-round soundness with 256-bit digests ([charter decision 10](../../docs/charter.md#decisions)). Every IOP term is at least 128.03 bits, so the profile is met.
- **Weakest term against union.** The profile and the Fiat–Shamir figure use the weakest term, as experiment 04 does for the same report. The union of the terms, the protocol's overall soundness error, is lower where two terms sit together. That happens in the small fields, where grinding has been set just high enough for the batching term to match the low-degree test: 127.1–127.3 bits at 128 in the quintic, 99.4–100.4 at 100. Meeting the profiles by union would take slightly more grinding or another query. That only adds to the proofs, so the sizes here are lower bounds under the stricter reading. In KoalaBear⁸ the other terms are 50 or more bits higher, and the two readings agree.
- **Fiat–Shamir figure.** As [security.md](../../docs/security.md#the-fiatshamir-figure) defines it: t·ε + t²/2^256 = 1, with ε the weakest IOP term and the constants taken as 1. The result is 127.3 bits in the quintic at 128, the profile floor's figure. KoalaBear⁸ gives 127.7–127.8, because its IOP has 1.5–2 bits to spare. At 100 the collision term is negligible, and the figure is the IOP's own. With ε the union instead, the figures are 126.8–127.0 in the quintic at 128 and the union column at 100.

**3. Digests.** Keccak-256, 32 bytes, for salted Merkle leaves, Merkle nodes and the Fiat–Shamir transcript. That bounds binding at 128 classical and 85.3 quantum bits, and meets the 128 profile's digest rule.

**4. Grinding.** One Keccak-256 per attempt.
- **Where.** KoalaBear⁸ grinds only before the queries. The quintic at 128 and KoalaBear⁴ also grind 24 bits at the out-of-domain and batching challenges and 20 bits before each fold. The quintic at 100 needs only the queries.
- **How much.** The smallest proofs at 128 grind 2^26–2^28 hashes before the queries, plus 2^25 and 2 × 2^20 at the other sites in the quintic. That is 1.5–4.5 s on average with 8 threads in Chromium, and about 3 times as long at the 95th percentile (Results, Grinding).
- **Quantum value.** About z/2 against a quantum attacker ([security.md](../../docs/security.md#what-every-candidate-must-state), item 4). It is part of ε, so item 5 already counts it.

**5. Quantum soundness.** This uses the QROM bound of Chiesa, Manohar and Spooner (2019), Theorem 8.6(1), read as experiments 03 and 04 read it. With κ the weakest IOP term and λ = 256:
- **Constants taken as 1:** min{κ/2, λ/3}. That is 64.0–65.0 bits at 128 and 50.2–50.7 at 100.
- **With CMS19's constants:** min{(κ − log₂6)/2, (λ − log₂24)/3}. That is 62.7–63.7 bits at 128 and 48.9–49.4 at 100.

With the union as κ, each figure is up to 0.5 bits lower. Experiment 03's caveats apply unchanged: the metric, the hash chain and ε ([experiment 03](../03-whir-baseline/README.md#security), item 5).

**6. Zero-knowledge.** Plonky3's `HidingFriPcs`, as in experiment 04:
- The trace is extended to twice its height with random rows.
- Every committed matrix carries as many random codewords as the extension degree, and a random polynomial is committed in its own tree.
- Every opened row of every matrix carries 5 KoalaBear elements of salt (155 bits).
- The masks and salts come from `StdRng` (ChaCha12, a CSPRNG), seeded from the operating system for every proof (`os_seed` in [`prover/src/lib.rs`](prover/src/lib.rs)), never reused.

This is statistical honest-verifier zero-knowledge compiled with Fiat–Shamir. We take that from Plonky3's design and did not re-prove it. The proxy has no secret, but the mechanism and the proof's shape are the same for any AIR.

**7. Canonical encodings.** Not tested, because no verifier was written. A Solidity verifier would need the x < p check on every element (9,659–23,395 in the smallest proofs at 128) and on the proof-of-work witnesses.

**8. Assumptions.**
- Keccak-256 is modelled as a random oracle, classical or quantum, for the Merkle trees, Fiat–Shamir (`SerializingChallenger32`) and grinding. The challenger is modelled as the BCS/CMS19 hash chain.
- The FRI and DEEP terms are Plonky3's proven, Johnson-regime bounds at `0d80373`. Experiment 04 lists the results behind them, and they were not re-derived here. No conjecture is used.
- The report reads only the AIR's shape: width, height, degree, constraint count and next-row columns. The prover's tests check that the report from the shape alone equals the one Plonky3 derives from the proxy AIR. The constraint count enters only the AIR-composition term, logarithmically. The model takes one constraint per column. That term is at least 8.6 bits above the weakest (`zisk-narrow`, KoalaBear⁴), so it would take about 390 times as many constraints to bind.

## Not measured

- **No Keccak AIR was built.** Sizes come from a proxy with the same shape, checked against real proofs. The designs' cell counts are published figures (ZisK, Plonky3's `keccak-air`) or a floor; a real narrow layout's width, degree and bus are assumptions, chosen in the candidate's favour.
- **No prover was timed.** Prover time and memory are projections from experiments 03 and 04. The stop rests on size and gas, under the optimistic projection; the conservative one only makes it firmer.
- **No verifier was written.** Gas is an estimate. Non-canonical encodings and mutated proofs were not tested on chain.
- **The rest of the withdrawal.** Value conservation, the nullifier and the change note add rows and columns to a real AIR. Leaving them out favours the candidate.
- **Other provers.** wasm64 (Memory64) or a streaming prover could lift the 4 GiB limit. Time still bounds the rate: the smallest proofs at 128 already project to 5.8–8.3 s with 8 threads at rates 1/64–1/256.

## Judgement calls

- **A proxy instead of a Keccak AIR.** Under hiding FRI the proof depends on the AIR only through its shape (Method 1), and the model reproduces 260 real proofs to within 0.39% of their means. That let the experiment cover three designs, nine heights and five field–profile pairs without building any of them. A proxy cannot give prover time, so time is projected.
- **Flat bytes.** Sizes are 4 bytes per element and 32 per digest, as a fixed-layout verifier would read them. Plonky3's postcard encoding is 8.7–12.7% larger for these proofs. The flat figure favours the candidate.
- **Designs in the candidate's favour.** `state-floor` is not an AIR. The two realistic designs assume reshaping at no cost, the smallest possible bus, no preprocessed columns and nothing of the withdrawal beyond the permutations. The verdict rests on the realistic designs; the floor shows how far any design would have to go.
- **A budget in the candidate's favour.** The verdict uses the optimistic 8-thread speedup (6.9×). It projects time linearly from experiment 04's prover, whose 47.2 ns per committed element includes `keccak-air`'s constraint evaluation over 2,792 committed columns; a narrow AIR with a bus has more constraint work per column. Memory is extrapolated from 71 MB to 2–3.7 GiB, close to wasm32's 4 GiB.
- **Grinding counted at its mean.** The budget allows up to 28 bits at each site and counts the expected time. At 28 bits one proof in five grinds for over 6 s with 8 threads, and the 95th percentile is 12 s. Capping grinding at 24 bits adds 3–8 KB to the smallest proofs at 128 (By budget).
- **Grinding steps in the small fields.** The sweep tries 0, 20 or 24 bits at the out-of-domain and batching challenges and 0 or 20 before each fold. A finer search could save a query here and there, about 4 KB each, and would not change the verdict.
- **The weakest term, not the union.** The profiles are met by Plonky3's report, as in experiment 04. By union, the small-field configurations fall up to 1 bit short and would need slightly larger proofs (Security, item 2), which only strengthens the stop.
- **"About 140 KB and 8.85M gas".** The roadmap's stop asks for both. `keccak-air-reshaped` fits the size at 137.3 KB but not the gas by either estimate, and only at 155 columns and the optimistic projection.
- **No result records.** The comparison table takes records from candidates. This experiment stops before there is one, so it adds none; `results/` holds the model and the proxy's measured proofs.

## Reproduce

```bash
./run.sh
```

`run.sh` builds and tests the prover, runs the sweep (`results/model.json`), proves the proxy (`results/measured.jsonl`, `results/multi_evals.jsonl`), checks the model against the proofs and prints the tables above. The sweep is deterministic; measured proofs use fresh OS randomness, so their sizes move within the spread shown.
