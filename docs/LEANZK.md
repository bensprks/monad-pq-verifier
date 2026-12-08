# LeanZK: full zero knowledge without `HidingFriPcs`'s overhead

LeanZK is a zero-knowledge layout for Plonky3 uni-stark that keeps Plonky3's FRI PCS, its
proven soundness report and its constraint code, and moves zero knowledge from the PCS
into the STARK. Under the same proven soundness, full statistical zero knowledge, Keccak-256
commitments and browser budget, it makes proofs 34–36% smaller than `HidingFriPcs`, and PCS
verification on Monad 25–40% cheaper (33–40% for the two Keccak AIRs). Experiment 12, below,
has the measurements.

`HidingFriVerifier` verifies both layouts: deploy it with `randomCodewords = 0` and
`traceDoubling = false` for LeanZK. The STARK-side changes (random rows, masked quotient
chunks, the extra vanishing factor) belong to the application's prover and constraint
verifier.

---

## 1. Where `HidingFriPcs` spends bytes

Plonky3's `HidingFriPcs` makes any STARK zero knowledge at the PCS layer:

- the trace is **doubled** with interleaved random rows, so every committed polynomial has
  degree < 2n and FRI runs over a domain twice the trace height;
- **every committed matrix gets `ext` random codewords** (5 columns for `KoalaBear⁵`), opened
  and sent at every query;
- each matrix carries **its own salt**, and a **separate Merkle tree** holds the FRI
  randomizer, so each query opens one more tree;
- the quotient is cut into `2·next_pow2(d)` chunks (8 for a degree-3 AIR).

Each of these costs Merkle paths, opened columns or both. Digests are already 62–69% of every
proof, so an extra tree or a doubled domain is expensive.

## 2. The LeanZK layout

| | `HidingFriPcs` | LeanZK |
|---|---|---|
| Trace hiding | trace doubled to 2n with random rows | last `r_T` rows of the trace are random |
| Degree bound FRI tests | < 2n | < n (exact) |
| Random codewords | `ext` per matrix | none |
| FRI randomizer | own tree | one column block `R` in the quotient tree |
| Quotient | `2·next_pow2(d)` chunks | `d` chunks, telescoping masks |
| Salts | one per matrix per leaf | one per leaf |
| Trees opened per query (degree 3, with lookup) | 4 | 3 |

**Random trace rows.** The last `r_T = 2·(Q + 2·ext)` rows of the trace are uniformly random
(`Q` = FRI queries). Constraints are enforced on every other row: the prover divides the
folded constraint polynomial by `Z_H / Z_S`, where `S` is the random rows and the one before
them, and the verifier multiplies the claimed quotient by `Z_S(ζ)⁻¹`. Every committed
polynomial still has degree < n, so FRI's degree bound is exact and Plonky3's proven report
applies as is.

**Quotient split by powers of X.** `q = C·Z_S / Z_H` has degree < `(d−1)n + r_T + 2 − d`. It
is split as `q = Σ_j X^{jM} q_j` with `M = n − r_q`, `r_q = 2·(Q + ext)`, into `c = d` chunks
(for `n ≥ 2^13`). Chunk `j` is committed as `q_j' = q_j − s_j + X^M s_{j+1}` with uniformly
random `s_j` of degree < `r_q` and `s_0 = s_c = 0`. The masks telescope away in
`Σ_j ζ^{jM} q_j'(ζ) = q(ζ)`, and every committed chunk has degree < n (ePrint 2024/1037 §4.2).

**One FRI mask.** A uniformly random `R` of degree < n is committed in the quotient tree and
opened at `ζ`, so the batched FRI polynomial carries `(R − R(ζ))/(X − ζ)`.

**Salts.** Each tree commits one matrix, so one 155-bit salt per leaf.

**AIR requirement.** Constraints are not enforced on the last `r_T + 1` rows. Boundary and
"last row" constraints must sit on an enforced row, and a workload has `n − r_T − 1` rows.

**Verifier cost.** The constraint verifier evaluates `Z_S(ζ)`: `r_T + 1` extension-field
multiplications, about 50k gas. The PCS verifier is unchanged apart from the layout flags.

## 3. Zero knowledge

This is our argument. It has not been externally reviewed.

- **Trace and lookup columns.** With the last `r` rows uniformly random, the trace polynomial
  is `T = T_w + (Z_H / Z_R)·P`, with `P` uniform of degree < `r`. Each opened value (at a
  query point, or one of the `ext` base-field coordinates of `T(ζ)` and `T(gζ)`) is a linear
  function of `P` plus a witness term, the same structure as the `Z_H·m` mask that
  `HidingFriPcs` uses. By the Chinese remainder theorem the `Q + 2·ext` opened values are
  jointly uniform whenever `r ≥ Q + 2·ext`, unless `ζ` falls in a proper subfield or `gζ` is
  a conjugate of `ζ` (probability negligible in `|F^5| ≈ 2^155`). We keep Plonky3's 2× budget
  anyway: `r_T = 2·(Q + 2·ext)`.
- **Quotient chunks.** Each chunk is opened at `Q` query points and at `ζ`: `Q + ext` values,
  hidden by its masks of degree < `r_q = 2·(Q + ext)`. Their sum at `ζ` is fixed by the
  constraint identity, which is exactly what the verifier checks.
- **FRI.** The batched polynomial is masked by `R`, uniform of degree < n, far above the
  number of evaluations FRI reveals.
- **Merkle trees.** Every leaf is salted with 155 bits, as in `HidingFriPcs`.

## 4. Soundness accounting

FRI parameters are solved with Plonky3's proven report (`p3-security`, Johnson regime), with
conservative inputs:

- `log_trace_length = log2(n)`; constraint degree `d + 1`, which covers the `Z_S` factor;
- quotient chunks rounded up to a power of two for the DEEP-ALI term, as `(c + 1)·k`;
- batched functions = Σ over trees of (width × opening points).

## 5. 25-byte Merkle digests for the 100-bit profile

Plonky3's report takes commitment collision resistance as one more term of its minimum, so a
100-bit profile needs 200-bit digests, not 256. `HidingFriVerifier` takes `digestBytes`
(25–32): leaves and nodes are the first `digestBytes` bytes of the same Keccak-256 hashes,
siblings are `digestBytes` bytes in calldata, commitments stay `bytes32` (left-aligned,
zero-padded) and the transcript keeps full Keccak-256. The exporter's `--digest-bytes 25`
produces such proofs. At the same FRI parameters this removes a further 13–17% of the proof
and 2–4% of the verification gas (§6.2).

Under quantum attack the weakest link is unchanged. Grover-style search against the
Fiat–Shamir transcript leaves the 100-bit profile at about 50 bits in the QROM (CMS19), with
full or truncated digests. The digest's own QROM collision term drops from about 85 to about
67 bits (BHT; about 80 bits for the low-memory CNS algorithm), still above that floor. The
128-bit profile keeps 32-byte digests.

## 6. Results (experiment 12)

**Setup.** The three AIR shapes of experiment 10, each proving the 20 Keccak-f permutations of
a Quantum Pools withdrawal:

- `keccak-air-reshaped`: Plonky3's Keccak AIR folded into fewer columns, degree 3, one LogUp lookup;
- `zisk-narrow`: ZisK's narrowest Keccak-f layout, degree 3, the same lookup;
- `state-floor`: a lower bound no real AIR reaches, the 1,600-bit state once per round, degree 2, no lookup.

For each layout a sweep searched trace height, rate, fold arity, final polynomial and grinding,
solved the proven query count with Plonky3's report, and kept configurations that prove in at
most 15 s on an average modern device and fit in wasm32's 4 GiB. Each design, profile and
layout has two picks: the smallest proof, and the lowest estimated withdrawal gas.

What was measured:

- **Proof size:** every pick was proved with a proxy AIR of the same shape. Measured sizes are
  within 2% of the model.
- **Gas:** production-shaped openings from this repo's exporter, verified by
  `HidingFriVerifier` on `anvil --network monad`.
- **Prover:** native, and as wasm32 under V8 (the engine Chromium uses).

`HidingFriVerifier` supports fold arity up to 8, so the deployable tables below are limited to
it. Allowing arity 16 saves at most 1.8% of the proof.

### 6.1 Proof size

Smallest proof within the budget (model):

| Design | Profile | `HidingFriPcs` | LeanZK | LeanZK, 25-byte digests |
|---|---|---:|---:|---:|
| `keccak-air-reshaped` | 128 | 141.2 KB | 91.2 KB (−35%) | — |
| `keccak-air-reshaped` | 100 | 109.3 KB | 70.6 KB (−35%) | 60.5 KB (−45%) |
| `zisk-narrow` | 128 | 155.8 KB | 99.0 KB (−36%) | — |
| `zisk-narrow` | 100 | 117.6 KB | 77.4 KB (−34%) | 66.8 KB (−43%) |
| `state-floor` | 128 | 104.9 KB | 69.2 KB (−34%) | — |
| `state-floor` | 100 | 81.2 KB | 52.3 KB (−36%) | 44.8 KB (−45%) |

The same frontier, one layout step at a time:

| Design | Profile | `HidingFriPcs` | + salt per leaf | + one mask | LeanZK | + next row per column | LeanZK, 25 B |
|---|---|---:|---:|---:|---:|---:|---:|
| `keccak-air-reshaped` | 128 | 141.2 KB | 137.0 KB | 113.9 KB | 91.2 KB | 90.5 KB | — |
| `keccak-air-reshaped` | 100 | 109.3 KB | 106.2 KB | 87.3 KB | 70.6 KB | 69.8 KB | 60.5 KB |
| `zisk-narrow` | 128 | 155.8 KB | 151.5 KB | 124.3 KB | 99.0 KB | 97.9 KB | — |
| `zisk-narrow` | 100 | 117.6 KB | 114.5 KB | 95.6 KB | 77.4 KB | 76.3 KB | 66.8 KB |
| `state-floor` | 128 | 104.9 KB | 103.4 KB | 78.5 KB | 69.2 KB | 68.7 KB | — |
| `state-floor` | 100 | 81.2 KB | 80.0 KB | 61.0 KB | 52.3 KB | 51.7 KB | 44.8 KB |

What each step does:

- **Salt per leaf:** one salt per leaf instead of one per matrix.
- **One mask:** no per-matrix random codewords; `R`, committed in the quotient tree, is the only
  FRI mask.
- **LeanZK:** adds random trace rows instead of doubling, and `d` masked quotient chunks.
- **Next row per column:** opens `T(gζ)` only for the columns the constraints read there,
  assumed to be half. It is worth about 1% and is not implemented.

Dropping the random codewords and the extra tree saves 17–24%, and removing the doubling saves
another 12–20%.

### 6.2 Monad gas

Each configuration was measured on `anvil --network monad` with its own `HidingFriVerifier`
deployment. "PCS verification gas" is the `gas_used` of the `verifyOpening` transaction,
intrinsic gas and calldata included; the calldata floor never binds. It covers the PCS opening
only, not constraint evaluation at `ζ` (plus about 50k for LeanZK's `Z_S(ζ)`) or the
application. Every opening was also mutated 8 times, and every mutation was rejected.

Openings mirror each layout's committed matrices (widths, opening points, trees). The
`HidingFriPcs` openings put all quotient chunks in one matrix, which saves their per-chunk
salts and slightly flatters the baseline.

Gas-cheapest picks:

| Design | Profile | Layout | PCS calldata | PCS verification gas | Execution |
|---|---|---|---:|---:|---:|
| `keccak-air-reshaped` | 128 | `HidingFriPcs` | 174.6 KB | 11.86M | 9.06M |
| `keccak-air-reshaped` | 128 | LeanZK | 111.7 KB | **7.72M** (−35%) | 5.92M |
| `keccak-air-reshaped` | 100 | `HidingFriPcs` | 131.9 KB | 8.88M | 6.76M |
| `keccak-air-reshaped` | 100 | LeanZK | 86.6 KB | **5.87M** (−34%) | 4.47M |
| `zisk-narrow` | 128 | `HidingFriPcs` | 179.6 KB | 12.53M | 9.65M |
| `zisk-narrow` | 128 | LeanZK | 115.2 KB | **8.04M** (−36%) | 6.19M |
| `zisk-narrow` | 100 | `HidingFriPcs` | 149.6 KB | 10.22M | 7.82M |
| `zisk-narrow` | 100 | LeanZK | 88.4 KB | **6.08M** (−40%) | 4.66M |
| `state-floor` | 128 | `HidingFriPcs` | 117.7 KB | 8.12M | 6.23M |
| `state-floor` | 128 | LeanZK | 86.3 KB | **5.77M** (−29%) | 4.37M |
| `state-floor` | 100 | `HidingFriPcs` | 89.5 KB | 6.15M | 4.70M |
| `state-floor` | 100 | LeanZK | 64.7 KB | **4.29M** (−30%) | 3.24M |

Smallest-proof picks (fold arity ≤ 8), PCS calldata and verification gas:

| Design | Profile | `HidingFriPcs` | LeanZK | LeanZK, 25-byte digests |
|---|---|---:|---:|---:|
| `keccak-air-reshaped` | 128 | 138.4 KB, 13.22M | 92.5 KB, 8.79M (−34%) | — |
| `keccak-air-reshaped` | 100 | 107.3 KB, 10.17M | 72.2 KB, 6.72M (−34%) | 60.0 KB, 6.49M (−36%) |
| `zisk-narrow` | 128 | 155.0 KB, 14.92M | 99.7 KB, 9.66M (−35%) | — |
| `zisk-narrow` | 100 | 115.7 KB, 11.16M | 78.5 KB, 7.47M (−33%) | 67.5 KB, 7.29M (−35%) |
| `state-floor` | 128 | 103.5 KB, 9.27M | 70.6 KB, 6.93M (−25%) | — |
| `state-floor` | 100 | 79.6 KB, 7.17M | 52.6 KB, 5.11M (−29%) | 45.9 KB, 5.03M (−30%) |

25-byte digests at the FRI parameters of the 32-byte gas-cheapest pick, 100-bit profile:

| Design | Layout | 32-byte digests | 25-byte digests | Calldata | Gas |
|---|---|---:|---:|---:|---:|
| `keccak-air-reshaped` | `HidingFriPcs` | 131.9 KB, 8.88M | 109.9 KB, 8.52M | −17% | −4% |
| `keccak-air-reshaped` | LeanZK | 86.6 KB, 5.87M | **72.6 KB, 5.62M** | −16% | −4% |
| `zisk-narrow` | `HidingFriPcs` | 149.6 KB, 10.22M | 130.5 KB, 9.99M | −13% | −2% |
| `zisk-narrow` | LeanZK | 88.4 KB, 6.08M | **74.9 KB, 5.87M** | −15% | −3% |
| `state-floor` | `HidingFriPcs` | 89.5 KB, 6.15M | 77.2 KB, 5.96M | −14% | −3% |
| `state-floor` | LeanZK | 64.7 KB, 4.29M | **54.7 KB, 4.14M** | −15% | −4% |

The sweep also picked separate gas-cheapest configurations for 25-byte digests. Its gas
estimate preferred fold arity 4 for them, but they measured worse on both counts than the
32-byte parameters with shorter digests (for example 80.0 KB and 5.70M against 72.6 KB and
5.62M for `keccak-air-reshaped`). The raw results keep both.

**What the measurements show.**

- **LeanZK gas.** LeanZK cuts PCS verification gas by 33–40% on the two Keccak AIRs and by
  25–30% on `state-floor`, for both picks. Calldata falls by about the same share.
- **Execution, not calldata, sets the gas.** Execution is 76–85% of `gas_used`. The
  smallest-proof picks use large final polynomials (128–256 coefficients, evaluated at every
  query) and high rates. They are 11–29% smaller than the gas-cheapest picks but cost 9–28%
  more gas, so the choice between them is calldata and chain history against gas.
- **25-byte digests.** At the same FRI parameters, 25-byte digests cut calldata by 13–17% but
  gas by only 2–4%: they shrink siblings and roots, not execution. Their value is bytes, that
  is chain history and calldata, at the 100-bit profile.
- **Experiment 10's gas estimates were low.** Measured execution is 1.8–2.6× experiment 10's
  kernel count, which left out memory, control flow and transcript work. Its absolute gas
  estimates were therefore low; the measurements here supersede them. Relative comparisons
  between layouts hold up: at the gas-cheapest picks the model estimated LeanZK savings of
  25–36%, and the measured PCS savings are 29–42%.

### 6.3 Prover

Measured for the gas-cheapest picks on an AMD EPYC 4584PX (Zen 4). "Average device" is
single-thread V8 time plus projected grinding, divided by 2.8 for threads:

| Design | Profile | Layout | Proof (measured / model) | V8, 1 thread | Average device | WASM memory | Native, 8 threads |
|---|---|---|---:|---:|---:|---:|---:|
| `keccak-air-reshaped` | 128 | `HidingFriPcs` | 158.3 / 158.0 KB | 23.3 s | 12.0 s † | 2.31 GiB | 2.9 s |
| `keccak-air-reshaped` | 128 | LeanZK | 111.9 / 112.4 KB | 22.0 s | 11.5 s † | 2.45 GiB | 2.2 s |
| `keccak-air-reshaped` | 100 | `HidingFriPcs` | 116.5 / 118.0 KB | 22.9 s | 11.9 s † | 2.31 GiB | 2.9 s |
| `keccak-air-reshaped` | 100 | LeanZK | 85.6 / 85.4 KB | 21.9 s | 9.7 s | 2.45 GiB | 2.2 s |
| `zisk-narrow` | 128 | `HidingFriPcs` | 162.1 / 163.7 KB | 26.2 s | 13.1 s † | 2.56 GiB | 3.1 s |
| `zisk-narrow` | 128 | LeanZK | 113.8 / 114.9 KB | 23.9 s | 12.2 s † | 2.70 GiB | 2.3 s |
| `zisk-narrow` | 100 | `HidingFriPcs` | 138.2 / 138.3 KB | 21.4 s | 11.4 s † | 2.13 GiB | 2.8 s |
| `zisk-narrow` | 100 | LeanZK | 87.2 / 87.4 KB | 23.9 s | 10.4 s † | 2.70 GiB | 2.3 s |
| `state-floor` | 128 | `HidingFriPcs` | 120.2 / 118.8 KB | 29.5 s | 14.2 s † | 3.18 GiB | 3.5 s |
| `state-floor` | 128 | LeanZK | 85.7 / 85.5 KB | 26.6 s | 13.1 s † | 3.29 GiB | 2.8 s |
| `state-floor` | 100 | `HidingFriPcs` | 89.8 / 90.3 KB | 29.4 s | 12.4 s † | 3.18 GiB | 3.5 s |
| `state-floor` | 100 | LeanZK | 65.0 / 64.6 KB | 26.4 s | 13.1 s † | 3.29 GiB | 2.8 s |

† Over 10 s on the average device, within the 15 s budget.

Notes:

- The `HidingFriPcs` proxy commits no lookup tree. Its sizes are compared with the model without
  one, and its time and memory are slightly low, which flatters the baseline.
- The size-optimised picks took 10.1–14.0 s on the average device. The largest used 3.97 GiB:
  `state-floor` at 100 bits under LeanZK, at the wasm32 limit.
- 25-byte digests change only the hash output length, so prover cost is unchanged.
- The model is fitted to 12 native runs (memory) and 10 V8 runs (time). On the 24 picks it was
  within 15% (time) and 12% (memory), and it under-predicted the gas-cheapest picks. Treat the
  15 s budget as approximate: every pick measured at most 14.2 s.

## 7. Reproduce

The proxy-AIR prover, size model, measurement scripts and raw results are in
[`research/lean-zk`](../research/lean-zk). Production-shaped openings for gas come from this
repo's exporter (`prover/`, `--pcs lean`, `--digest-bytes 25`) and are measured with
`scripts/monad_bench.py` on `anvil --network monad`. `research/lean-zk/report.py` prints the
tables above from the raw results.
