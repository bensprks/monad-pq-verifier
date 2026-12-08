# LeanZK: a candidate zero-knowledge layout without `HidingFriPcs`'s overhead

LeanZK is a **candidate** zero-knowledge layout for Plonky3 uni-stark that keeps Plonky3's FRI
PCS, its soundness model, and its constraint code, and moves zero knowledge from the PCS into the
STARK. Under the same modeled Johnson-regime soundness parameters, standard 32-byte Keccak-256
commitments, and Experiment 12's projected 15 s desktop WASM selection cap, proofs are 34–36%
smaller than `HidingFriPcs`, and PCS verification on Monad is 25–40% cheaper (33–40% for the two
Keccak AIRs). Experiment 12, below, has the measurements.

> **Status:** LeanZK is a **documented research candidate—not merged into `src/`**. This
> repository maintains one canonical, general, proven PCS verifier on `main` (`HidingFriVerifier`
> for Plonky3's `HidingFriPcs`, `21.9 KB`). A draft statistical zero-knowledge proof for LeanZK,
> [LEANZK_HVZK.md](LEANZK_HVZK.md), has **not been externally reviewed**; until it is, LeanZK must
> not be used for production privacy. The STARK-side changes (random rows, masked quotient chunks,
> the extra vanishing factor) belong to the application's prover and constraint verifier. Experiment
> 12's prototype verifier, proxy-AIR prover, sweeps, and raw data are archived at git tag
> [`research-archive-exp12`](https://github.com/bensprks/monad-pq-verifier/tree/research-archive-exp12).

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
(`Q` = FRI queries; the draft proof needs `r_T ≥ 2·(Q + ext)`, §3). Constraints are enforced on
every other row: the prover divides the folded constraint polynomial by `Z_H / Z_S`, where `S` is
the random rows and the one before them, and the verifier multiplies the claimed quotient by
`Z_S(ζ)⁻¹`. Every committed polynomial still has degree < n, so FRI's degree bound is exact and
Plonky3's proven report applies as is.

**Quotient split by powers of X.** `q = C·Z_S / Z_H` has degree < `(d−1)n + r_T + 2 − d`. It
is split as `q = Σ_j X^{jM} q_j` with `M = n − r_q`, `r_q = 2·(Q + ext)` (the proof needs
`Q + ext`), into `c = d` chunks (for `n ≥ 2^13`). Chunk `j` is committed as
`q_j' = q_j − s_j + X^M s_{j+1}` with uniformly random `s_j` of degree < `r_q` and
`s_0 = s_c = 0`. The masks telescope away in `Σ_j ζ^{jM} q_j'(ζ) = q(ζ)`, and every committed chunk
has degree < n. This is the canonical-decomposition randomization of ePrint 2024/1037 §4.1;
`HidingFriPcs` uses the Lagrange decomposition of §4.2.

**One FRI mask.** A uniformly random `R` of degree < n is committed in the quotient tree and
opened at `ζ`, so the batched FRI polynomial carries `(R − R(ζ))/(X − ζ)`.

**Salts.** Each tree commits one matrix, so one 155-bit salt per leaf.

**AIR requirement (critical soundness check).** Constraints are not enforced on the last
`r_T + 1` rows (`n − r_T − 1` through `n − 1`). Because `Z_S` zeroes every constraint on those
rows, Plonky3's stock `when_last_row()` selector (`L_{n-1}(X)`) is **silently disabled** under
LeanZK. Every boundary check and LogUp grand-sum balance check MUST be relocated to an enforced
row (`≤ n − r_T − 2`), and transition constraints on the last enforced row must not depend on an
unconstrained trailing row. A workload has `n − r_T − 1` usable rows.

**Verifier cost.** The constraint verifier evaluates `Z_S(ζ)`: `r_T + 1` extension-field
multiplications, about 50k gas. The PCS verifier is unchanged apart from the layout flags.

## 3. Zero knowledge (draft proof, not externally reviewed)

[LEANZK_HVZK.md](LEANZK_HVZK.md) is a draft proof that the LeanZK polynomial layout (with truly
uniform, independent masks and salts and a single random oracle instantiated by padded Keccak-256)
is statistically zero knowledge in the programmable random-oracle model. It has **not been
externally reviewed**, so LeanZK must not be used for production privacy yet. (The archived
Experiment 12 prototype draws masks from a 256-bit `StdRng` seed—making it computational w.r.t. the
PRG rather than statistical—and uses overwrite-mode `PaddingFreeSponge` for leaves/compression;
see LEANZK_HVZK.md §11.1, §11.4.) The simulator samples every opened value and programs the random
oracle only at opened input Merkle leaves; challenges and proof-of-work witnesses are computed
honestly. Against `q_A` oracle queries the advantage is at most
`2·p^-4 + (q_A + E[q_P] + N_in)·N_in·p^-5 + 4·(q_A + E[q_P])·2^-225`, where `N_in` is the number of
input-tree leaves and `E[q_P]` the expected non-input-leaf queries made producing the proof: about
`2^-67` at `q_A = 2^64` for Experiment 12's picks, dominated by the 155-bit salts as for
`HidingFriPcs`. The conditions, with `ext = 5`:

- **Trace and lookup columns.** With the last `r_T` rows uniform, each column is
  `T = T_w + (Z_H / Z_R)·P` with `P` uniform of degree < `r_T`. The verifier sees `T` at the 5
  conjugates of `ζ` and of `gζ` (opening a base-field column at `ζ ∈ F_{p^5}` fixes it at every
  conjugate), at the `Q` query points, and, through the quotient row at `x_k` where the telescoping
  masks cancel, at `g·x_k`. That is at most `2Q + 2·ext` points (`gζ` is never a conjugate of
  `ζ`, because `5 ∤ p − 1`), so the values are jointly uniform when **`r_T ≥ 2·(Q + ext)`**. An
  AIR reading `k` rows (opened at those `k` rotations including `ζ`) needs `k·(Q + ext)` and
  `r_T + k − 1 < n`. The configured `r_T = 2·(Q + 2·ext)` is Plonky3's `check_hiding_budget` rule,
  which counts `gζ` as a second opening point on top of the factor 2 that already covers it. It
  leaves `2·ext` rows of slack, which we keep.
- **Quotient chunks.** Each chunk is committed as `ext` base-field columns, and each column is
  opened at `ζ`, which reveals the chunk at all 5 conjugates of `ζ`. With the `Q` query rows that
  is `Q + ext` points per mask, so **`r_q ≥ Q + ext`** (configured `2·(Q + ext)`). At every point
  the chunks satisfy only `Σ_j x^{jM} q_j'(x) = q(x)`.
- **FRI mask `R`.** `R` is `ext` uniform base-field columns of degree < `n`, adjacent in the
  quotient matrix and opened only at `ζ`. FRI batches them as `α^K·Σ_e α^e R_e`. When `α ∉ F_p`
  (failure probability `p^-4 ≈ 2^-124`; this relies on `ext` being prime), that sum is a uniform
  polynomial of degree < `n`, and the batched FRI polynomial is uniform on an affine space fixed by
  the simulated openings. FRI's commitments, siblings and final polynomial are then simulated
  honestly, so no condition on `L`, fold arity or `Q` is needed beyond `n > ext`. All committed
  matrices must have height `n`.
- **Bad events.** Only `ζ ∈ F_p` or `α ∈ F_p` (each `p^-4`), plus negligible 256-bit challenger
  collisions (`≤ 4·(q_A + E[q_P])·2^-225`) without domain separation.
- **Merkle trees.** One 155-bit salt per leaf of each input tree. The proof holds even with
  unsalted FRI commit-phase trees because FRI runs honestly on `B̃` without programming commit-phase
  leaves (flagged for external review confirmation). In the quantum random-oracle model the
  salt-only bound becomes vacuous near `2^66` queries, as it does for `HidingFriPcs`
  (LEANZK_HVZK.md §11.3).
- **Prover.** Fresh uniform masks, salts and `R` for every proof (computational w.r.t. the PRG if
  expanded from a fixed-size seed); random rows of every column, real LogUp columns included,
  uniform and independent of all other rows; no lookup terminals or other witness-dependent values
  released outside the proof.

LEANZK_HVZK.md §8 lists what changed from the earlier version of this section, which treated
`2·(Q + 2·ext)` as the minimum for `r_T`, gave `k·Q + 2·ext` for `k` rows, counted `gζ` being a
conjugate of `ζ` as a bad event, and required `5 + Q + L + Q·Σ_r (a_r − 1) ≤ n`.

## 4. Modeled soundness accounting

Experiment 12 solved FRI parameters using Plonky3's proven Johnson-regime report (`p3-security`)
over **proxy AIRs** with the following modeled inputs:

- `log_trace_length = log2(n)`;
- `max_constraint_degree = max(d + 1, c + 1)` (equals `d + 1` whenever `c ≤ d`, covering both the
  `Z_S` factor and a malicious prover's reconstructed quotient `Z_H·Σ_j X^{jM} q_j'` of degree
  `< (c + 1)·n`);
- quotient chunks rounded up to a power of two for the DEEP-ALI term, as `(c + 1)·k`;
- batched functions = Σ over trees of (width × opening points);
- out-of-domain grinding (`ood_pow_bits = 24`) credited at the STARK OOD challenge site.

**What the application verifier must enforce to inherit these modeled bounds:**
1. Enforce the credited **`ood_pow_bits` grinding** before sampling `ζ` (checked by `IStarkVerifier`,
   not by `HidingFriVerifier`).
2. Implement real **LogUp lookup constraints** (Experiment 12's proxy prover used unconstrained
   `aux` columns as size stand-ins).
3. Relocate all boundary and LogUp sum checks off the `r_T + 1` skipped rows onto enforced rows
   (`≤ n − r_T − 2`) and enforce `Z_S(ζ) ≠ 0` and exact masked quotient recomposition.

## 5. Truncated 25-byte Merkle digests (evaluated and rejected for production)

Experiment 12 also tested truncating Keccak-256 Merkle digests to 25 bytes (200 bits) for the
100-bit profile while keeping full Keccak-256 in the Fiat–Shamir transcript. **We rejected
truncated digests for the production verifier** due to an asymmetric security-vs-gas trade-off:

- **Small gas gain:** at the same FRI parameters, 25-byte digests cut calldata by 13–17%
  (e.g., 86.6 → 72.6 KB for `keccak-air-reshaped`) but **Monad verification gas by only 2–4%**
  (5.87M → 5.62M gas), because EVM execution—not calldata—dominates.
- **Large security regression:** truncating from 32 to 25 bytes cuts classical Merkle collision
  resistance by **`2^28×`** (128 → 100 bits; ~99 bits under a strict union bound with a 100-bit
  IOP error) and drops quantum BHT collision resistance from **~85 → ~67 bits**. While the 100-bit
  profile's CMS19 QROM Fiat–Shamir lower bound is ~50 bits, those attacks are not comparable:
  Grover against FRI requires `~2^50` *sequential* coherent quantum evaluations of the prover hash
  chain, whereas finding a 200-bit Keccak prefix collision is **offline, circuit-independent, and
  parallelizable** (classical or quantum).
- **Extra complexity:** non-standard truncated Keccak adds deploy-time misconfiguration surface
  and per-node masking overhead.

Production `HidingFriVerifier` therefore uses standard **32-byte Keccak-256** exclusively.

## 6. Results (experiment 12)

**Setup.** The three AIR shapes of experiment 10, each proving the 20 Keccak-f permutations of
a Quantum Pools withdrawal:

- `keccak-air-reshaped`: Plonky3's Keccak AIR folded into fewer columns, degree 3, one LogUp lookup;
- `zisk-narrow`: ZisK's narrowest Keccak-f layout, degree 3, the same lookup;
- `state-floor`: a lower bound no real AIR reaches, the 1,600-bit state once per round, degree 2, no lookup.

For each layout a sweep searched trace height, rate, fold arity, final polynomial and grinding,
solved the modeled query count with Plonky3's report, and kept configurations whose **projected**
desktop WASM proving time (extrapolated from single-thread EPYC V8 runs plus projected grinding,
divided by 2.8 for threads) was ≤15 s and whose projected memory fit within wasm32's 4 GiB. Each
design, profile and layout has two picks: the smallest proof, and the lowest estimated withdrawal
gas.

What was measured:

- **Proof size:** every pick was proved with a proxy AIR of the same shape. Measured sizes are
  within 2% of the model.
- **Gas:** production-shaped openings from this repo's exporter, verified by
  `HidingFriVerifier` on `anvil --network monad`.
- **Prover:** native, and as wasm32 under V8 (the engine Chromium uses).

`HidingFriVerifier` supports fold arity up to 8, so the deployable tables below are limited to
it. Allowing arity 16 saves at most 1.8% of the proof.

### 6.1 Proof size

Smallest proof within the budget (model, standard 32-byte Keccak-256 digests):

| Design | Profile | `HidingFriPcs` | LeanZK |
|---|---|---:|---:|
| `keccak-air-reshaped` | 128 | 141.2 KB | **91.2 KB** (−35%) |
| `keccak-air-reshaped` | 100 | 109.3 KB | **70.6 KB** (−35%) |
| `zisk-narrow` | 128 | 155.8 KB | **99.0 KB** (−36%) |
| `zisk-narrow` | 100 | 117.6 KB | **77.4 KB** (−34%) |
| `state-floor` | 128 | 104.9 KB | **69.2 KB** (−34%) |
| `state-floor` | 100 | 81.2 KB | **52.3 KB** (−36%) |

The same frontier, one layout step at a time:

| Design | Profile | `HidingFriPcs` | + salt per leaf | + one mask | LeanZK | + next row per column |
|---|---|---:|---:|---:|---:|---:|
| `keccak-air-reshaped` | 128 | 141.2 KB | 137.0 KB | 113.9 KB | 91.2 KB | 90.5 KB |
| `keccak-air-reshaped` | 100 | 109.3 KB | 106.2 KB | 87.3 KB | 70.6 KB | 69.8 KB |
| `zisk-narrow` | 128 | 155.8 KB | 151.5 KB | 124.3 KB | 99.0 KB | 97.9 KB |
| `zisk-narrow` | 100 | 117.6 KB | 114.5 KB | 95.6 KB | 77.4 KB | 76.3 KB |
| `state-floor` | 128 | 104.9 KB | 103.4 KB | 78.5 KB | 69.2 KB | 68.7 KB |
| `state-floor` | 100 | 81.2 KB | 80.0 KB | 61.0 KB | 52.3 KB | 51.7 KB |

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

**Historical Experiment 12 comparison (archived `22,677 B` prototype verifier, 1 opening per
configuration, seed 7, 32-byte Keccak-256):** Each configuration below was measured on
`anvil --network monad` with its own `HidingFriVerifier` deployment. "PCS verification gas" is
`gas_used` (`== charged_gas` at `0%` headroom) of `verifyOpening`, intrinsic gas and calldata
included; the calldata floor never binds. It covers the PCS opening only, not constraint
evaluation at `ζ` (plus about 50k for LeanZK's `Z_S(ζ)`) or the application. Every opening was
also mutated 8 times, and every mutation was rejected.

Openings mirror each layout's committed matrices (widths, opening points, trees). The
`HidingFriPcs` openings put all quotient chunks in one matrix, which saves their per-chunk
salts and slightly flatters the baseline.

Gas-cheapest picks (selected under Experiment 12's projected 15 s desktop WASM criterion):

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

| Design | Profile | `HidingFriPcs` | LeanZK |
|---|---|---:|---:|
| `keccak-air-reshaped` | 128 | 138.4 KB, 13.22M | **92.5 KB, 8.79M** (−34%) |
| `keccak-air-reshaped` | 100 | 107.3 KB, 10.17M | **72.2 KB, 6.72M** (−34%) |
| `zisk-narrow` | 128 | 155.0 KB, 14.92M | **99.7 KB, 9.66M** (−35%) |
| `zisk-narrow` | 100 | 115.7 KB, 11.16M | **78.5 KB, 7.47M** (−33%) |
| `state-floor` | 128 | 103.5 KB, 9.27M | **70.6 KB, 6.93M** (−25%) |
| `state-floor` | 100 | 79.6 KB, 7.17M | **52.6 KB, 5.11M** (−29%) |

**Prototype `22,474 B` verifier 20-proof measurement (32-byte Keccak-256, `Layout.LeanZk`):**
Measured with `scripts/monad_bench.py` (`headroom_pct = 0.0`, so `charged_gas == gas_used`,
`mutations = 32`) on `keccak-air-reshaped` 100-bit LeanZK openings generated with the Experiment 12
prototype exporter (`--pcs lean --log-height 15 --widths 39,10,20 --points 2,2,1 --log-blowup 7 --max-log-arity 3 --log-final-poly 3 --queries 22 --batch-pow 24 --commit-pow 20 --query-pow 24 --seed {1..20}`):

| Metric | Value |
|---|---|
| Deployed runtime / deploy gas | `22,474 B` / `5,215,077` gas |
| Proof size (min / max raw) | `80,486` / `85,126 B` (`87,940 B` max calldata) |
| Charged gas (`0%` headroom, min / med / max) | `5,733,889` / `5,790,869` / **`5,846,791`** (`5.85M`) |
| Charged-gas spread across 20 proofs | **`112,902` (`1.93%`)** |
| Execution gas (max) | `4,435,716` (`4.44M`) |
| Random calldata mutations rejected | `32 / 32` |

**What the measurements show.**

- **LeanZK gas.** LeanZK cuts PCS verification gas by 33–40% on the two Keccak AIRs and by
  25–30% on `state-floor`, for both picks. Calldata falls by about the same share.
- **Execution, not calldata, sets the gas.** Execution is 76–85% of `gas_used` (e.g., 4.44M
  execution vs 3.52M calldata floor on `keccak-air-reshaped` 100-bit LeanZK), leaving significant
  headroom for EVM/Yul verifier optimization before the EIP-7623 floor binds. The smallest-proof
  picks use large final polynomials (128–256 coefficients, evaluated at every query) and high
  rates: 11–29% smaller, but 9–28% more gas.
- **Experiment 10's gas estimates were low.** Measured execution is 1.8–2.6× experiment 10's
  kernel count, which left out memory, control flow and transcript work. Because `lean_model.py`
  selected its "gas-cheapest" picks using Experiment 10's kernel formula, re-sweeping against a
  real measured-gas model (and adding `cap_height > 0`) may find cheaper points (not yet tested).
- **25-byte digests were rejected.** Measuring them at the same FRI parameters cut calldata by
  13–17% but gas by only 2–4% (§5)—not worth the collision-resistance regression.

### 6.3 Prover

Measured for the gas-cheapest picks on an AMD EPYC 4584PX (Zen 4). "Projected 2.8× desktop" is
single-thread V8 time plus projected grinding (24–26 bits, extrapolated from Experiment 03 rather
than ground live in WASM), divided by 2.8 for Web Worker threads:

| Design | Profile | Layout | Proof (measured / model) | V8, 1 thread | Projected 2.8× desktop | WASM memory | Native, 8 threads |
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

† Exceeds the repo's 10 s desktop target (falls within Experiment 12's relaxed 15 s sweep cap).

Notes and caveats:

- **Mobile browser RAM caveat:** 2.45–3.29 GiB WASM memory (and up to 3.97 GiB for size-optimal
  picks) fits within desktop wasm32's 4 GiB cap, **but will OOM-crash mobile browsers** (iOS
  Safari and mobile Chrome kill tabs well below 1–1.5 GiB). Streaming/chunked LDE Merkle
  construction is required to bring browser RAM down to <400 MiB for phones.
- **Projected grinding:** measured WASM runs ground 1 bit at each site; 24–26-bit grinding time is
  projected from Experiment 03's browser hash rate and has not been measured end-to-end in WASM.
- The `HidingFriPcs` proxy commits no lookup tree. Its sizes are compared with the model without
  one, and its time and memory are slightly low, which flatters the baseline.
- The model is fitted to 12 native runs (memory) and 10 V8 runs (time). On the 24 picks it was
  within 15% (time) and 12% (memory), and it under-predicted the gas-cheapest picks.

## 7. Reproduce

To keep `main` focused on one canonical `HidingFriPcs` verifier (`21.9 KB`) and lightweight for
`forge install` consumers, Experiment 12's prototype `HidingFriVerifier` layout extension,
sweep scripts, proxy-AIR crate, and raw JSON dumps are kept out of `main` and archived
permanently at git tag
[`research-archive-exp12`](https://github.com/bensprks/monad-pq-verifier/tree/research-archive-exp12/research/lean-zk).
