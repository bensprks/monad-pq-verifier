# Proximity gaps beyond Johnson for KoalaBear STARKs: what is proven, and what it buys

This note collects the proven results about proximity gaps beyond the Johnson radius that could
shorten a hash-based polynomial commitment over KoalaBear. It checks which of them apply to the
setting this repository verifies on Monad, and prices the ones that do with the measured
verifier-gas model. It backs [Experiment 19 in `RESEARCH.md`](RESEARCH.md); code and data are on
branch [`research/exp19-capacity-codes`](https://github.com/bensprks/monad-pq-verifier/tree/research/exp19-capacity-codes/research/exp19-capacity-codes).

> **Status: unreviewed research note.** The lemmas marked *proven here* are short arguments that no
> external reviewer has checked. Nothing in this note changes `src/` or the security model of
> [`RESEARCH.md` §5](RESEARCH.md#5-explicit-security-model). Any proximity bound beyond the Johnson
> radius departs from the "Johnson / unique-decoding regime" wording of `AGENTS.md`; no parameter
> set here would be adopted without that rule being changed explicitly.

Labels used throughout:

| Label | Meaning |
|---|---|
| **[lit]** | Proven in the cited paper (not re-proven here). |
| **[here]** | Proven in this note; unreviewed. |
| **[Lean]** | Machine-checked: tool, repository, commit and theorem name are given. Only the statement shown is checked, and its faithfulness to the paper is a separate question. |
| **[measured]** | Measured on `anvil --network monad` or in a browser. |
| **[estimate]** | Computed from a model fitted to measurements; the model and its error are stated. |
| **[conjecture]** | Not proven. Never used to set parameters; shown only to size what a proof would be worth. |

---

## 1. Setting and notation

- `p = 2^31 − 2^24 + 1` (KoalaBear), `F = F_{p^5} = F_p[X]/(X^5 + X^2 − 1)`, `|F| ≈ 2^155`.
  Folding, batching and out-of-domain challenges are drawn from `F`.
- `D = ⟨γ⟩ ⊂ F_p^×` with `|D| = N = 2^m`, `m ≤ 24`. `p − 1 = 127 · 2^24`, and `(p^5 − 1)/(p − 1)` is
  odd, so every subgroup of `F^×` of 2-power order already lies in `F_p`: FFT-friendly domains
  are subgroups (or cosets) of `F_p^×`, whatever extension the challenges come from.
- Reed–Solomon code `RS(D, k) = {(f(x))_{x∈D} : f ∈ F[X], deg f < k}`, rate `ρ = k/N`.
- Folded Reed–Solomon code with folding parameter `s | N` and `n = N/s` symbols:
  `FRS(γ, s, k) = {(f(γ^{si}), f(γ^{si+1}), …, f(γ^{si+s−1}))_{i<n} : deg f < k} ⊆ (F^s)^n`, rate `ρ`.
  Distances are counted in symbols. A word that is `δ`-far in symbols is between `δ/s` and `δ` far
  in points.
- Per-query soundness at proximity radius `δ` is `−log2(1 − δ)` bits. Johnson: `δ_J = 1 − √ρ`
  (up to the slack `η`), `log2(1/√ρ)` bits. Capacity: `δ → 1 − ρ`, `log2(1/ρ)` bits, twice Johnson's.
- MCA (mutual correlated agreement) along lines with error `ε` at radius `δ`, as in [GG25] and
  ArkLib's `mcaError`: for all words `u0, u1`, at most an `ε` fraction of `z ∈ F` have
  `u0 + z·u1` agreeing with the code on a `(1 − δ)` fraction of coordinates without `u0, u1`
  agreeing jointly with codewords on those same coordinates. FRI's commit-phase soundness consumes
  exactly this property; its query phase consumes the radius `δ`.

## 2. Results at a glance

| # | Statement | Status |
|---|---|---|
| L1 | The folded Wronskian of linearly independent polynomials of degree `< k` is nonzero whenever `ω^a ≠ ω^b` for `0 ≤ a < b < k`, for example `ord(ω) ≥ k`. | **[here]** (§3); **[Lean]** `Polynomial.foldedWronskian_ne_zero_of_linearIndependent_of_injOn`. [GR08], [KRSW23], [Tam24], [CZ25] and ArkLib assume `ω` generates `F^×`. |
| C1 | `FRS(γ, s, k)` over a two-adic `D` is a `τ`-subspace design over `F`, with `τ(r) = (k − 1)/(n(s − r + 1))` for `1 ≤ r ≤ s`. | **[here]** from L1 and the [GK16] argument (§3); **[Lean]** `CodingTheory.isSubspaceDesign_frsCode_cyclic`. |
| C2 | Hence FRS has MCA along lines at radius `1 − τ(2t) − 3/(2t)` with error `(t·n + 4t³)/|F|` (`2t ≤ s`). | **[lit]** [GG25] Thm 4.8; **[Lean]** end to end for this domain: `exp19_frsCode_cyclic_mcaError_le`, from C1 and ArkLib's `subspace_design_mcaError_le`. |
| C3 | Univariate multiplicity codes over `D` (any domain, `char F ≥ k`) satisfy the same MCA bound. | **[Lean]** ArkLib `isSubspaceDesign_umCode` + `subspace_design_mcaError_le`. |
| L2 | FRI folding maps `FRS(γ, s, k)` onto `FRS(γ², s, ⌈k/2⌉)`; each query-round must read every element of `2^a` symbols. | **[here]** (§4) |
| L3 | No tester that reads part of a symbol, or a linear compression of it, keeps the symbol-metric soundness. | **[here]** (§4) |
| P1 | On the measured verifier-gas model, FRI over FRS at the proven radius costs 9–34× the gas of FRI over RS at Johnson. Granted the full capacity radius, it would still lose for every `s ≥ 4`. | **[estimate]** (§5) |
| D1 | RS beyond Johnson on any domain: radius `1 − a₁(ρ) − η`, `a₁(ρ) = (3ρ + 2√(ρ(5−ρ)(2−ρ)))/(8−ρ)`, at most 4% more bits per query at our rates; MCA error only `2^-59…2^-75` at `n = 2^24`, `|F| = p^5`. | **[lit]** [DKT26]; **[Lean]** ArkLib `automaticFirstOrder_hybrid_mcaError_le` (§6) |
| N1 | Every other beyond-Johnson Reed–Solomon result is inapplicable to this setting (prime-field or characteristic thresholds of `2^72` and above, random or non-FFT evaluation points, or block lengths `≥ 2^36`), and lower bounds rule out RS capacity near `1 − ρ` for `F_p` domains. | **[lit]** (§6) |

**Conclusion.** Proven capacity-regime proximity gaps exist for folded codes over exactly this
field and domain, but every one of them makes the verifier read whole `s`-element symbols. That
read cost grows faster than the soundness gained per query, so none of them shortens a proof or
lowers gas. For plain Reed–Solomon codes on two-adic KoalaBear domains, the only proven gain beyond
Johnson is DKT26's first-order radius. It is worth 0–3 queries (at most 6% of gas), and only if
several more PoW slots each grind 25 or more bits. Under proven bounds, the PCS floor stays where Johnson puts it.

## 3. Two-adic FRS codes are subspace designs

**Lemma 1 (folded Wronskian criterion without a generator)** [here]. Let `F` be any field, and let
`ω ∈ F^×` satisfy `ω^a ≠ ω^b` for `0 ≤ a < b < k`. Let `f_1, …, f_r ∈ F[X]` have degree `< k` and be
linearly independent over `F`. Then

```text
W_ω(f_1, …, f_r)(X) := det[ f_j(ω^i X) ]_{0 ≤ i < r, 1 ≤ j ≤ r}  ≠ 0.
```

*Proof.* Column `j` is the image of `f_j` under the `F`-linear map `f ↦ (f(ω^i X))_{i<r}`, so `W` is
multilinear and alternating in `(f_j)`. For an invertible `A ∈ F^{r×r}`, `W(f·A) = det(A)·W(f)`.
Gaussian elimination on coefficient vectors gives such an `A` with `g = f·A` of pairwise distinct
degrees `d_1 > … > d_r`, all `< k`, and leading coefficients `c_j ≠ 0`. Each entry is
`g_j(ω^i X) = c_j ω^{i·d_j} X^{d_j} + (lower terms)`, so every Leibniz term of `W(g)` has degree at most
`d := Σ d_j`. The coefficient of `X^d` is

```text
Σ_σ sgn(σ) Π_j c_j ω^{σ(j)·d_j} = (Π_j c_j) · det[(ω^{d_j})^i] = ±(Π_j c_j) · Π_{j<j'} (ω^{d_j'} − ω^{d_j}),
```

a Vandermonde determinant in the elements `ω^{d_j}`. These are pairwise distinct because the `d_j`
are distinct and lie in `[0, k)`. So the coefficient is nonzero, and `W(f) = W(g)/det(A) ≠ 0`. ∎

The converse (dependent polynomials give `W = 0`) needs no hypothesis on `ω`; ArkLib proves it as
`foldedWronskian_eq_zero_of_not_linearIndependent`. The forward direction in
[GR08], [KRSW23], [Tam24], [CZ25] and ArkLib's `foldedWronskian_ne_zero_of_linearIndependent`
assumes `ω` generates `F^×`. That proof maps the matrix to a Moore matrix through Frobenius, which
needs `X^{q−1} − ω` to be irreducible. [AGG26b] §1.2 summarizes [GK16] as using an element "of
sufficiently high order", so the criterion itself is likely known in this form. The proof above is
included because the papers whose list-decoding and MCA results we use state the generator
hypothesis. **Here `ω = γ ∈ F_p` has order `N = sn`, while `p^5 − 1` has two-adic valuation 24, so `γ`
never generates `F^×`.** L1 needs only `k ≤ N`, which always holds.

**Corollary 1 (subspace design)** [here]. Let `γ ∈ F_p` have order `N = sn` and `k ≤ N`. For an
`F`-subspace `V ⊆ F[X]_{<k}` of dimension `r ≤ s`, let `H_i = {f : f(γ^{si+e}) = 0 for 0 ≤ e < s}`.
Then `Σ_{i<n} dim(V ∩ H_i) ≤ r(k − 1)/(s − r + 1)`, so `τ(r) = (k − 1)/(n(s − r + 1))`. This matches
ArkLib's `τ r = (s·ρ − 1/n)/(s − r + 1)`.

*Proof* (the [GK16] argument). Let `W = W_γ(f_1, …, f_r)` for a basis of `V`. By L1, `W ≠ 0`, and
`deg W ≤ r(k − 1)`. Fix `i`, let `t_i = dim(V ∩ H_i)`, and change basis so that `f_1, …, f_{t_i}`
span `V ∩ H_i` (this multiplies `W` by a nonzero constant). For `0 ≤ e ≤ s − r`, at `X = γ^{si+e}` the
first `t_i` columns vanish entirely: their entries are `f_j(γ^{si+e+i'})` with `e + i' ≤ s − 1`. So
`(X − γ^{si+e})^{t_i}` divides `W`. The points `γ^{si+e}` (`i < n`, `0 ≤ e ≤ s − r`) are pairwise
distinct because `ord(γ) = sn`. Counting roots with multiplicity gives
`Σ_i t_i(s − r + 1) ≤ deg W ≤ r(k − 1)`. ∎

**Corollary 2 (MCA up to capacity)** [lit] given C1; [Lean] for the cyclic domain. [GG25] Thm 4.8 with `ℓ = 1` (lines), formalized
in ArkLib as `subspace_design_mcaError_le` for any `IsSubspaceDesign` code, gives

```text
mcaError(lines, FRS(γ, s, k), 1 − τ(2t) − 3/(2t)) ≤ (t·n + 4t³)/|F|,   1 ≤ t ≤ s/2.
```

At `|F| = p^5`, `n ≤ 2^24` and `t ≤ 64` the error is below `2^-110`, so the MCA error never binds;
only the radius does. Lean status: upstream ArkLib proves `IsSubspaceDesign` for FRS
(`isSubspaceDesign_frsCode_sub_one`) only under `orderOf ω = card F − 1`. Replacing that hypothesis
by L1 was the one missing lemma, since everything downstream consumes `IsSubspaceDesign` alone.

**Machine-checked** [Lean]: Lean `v4.36.0`, ArkLib `30b8a9bbe53b` plus the patch in `lean/` on the
research branch. Each theorem's `#print axioms` lists only `propext`, `Classical.choice` and
`Quot.sound`.

- `Polynomial.foldedWronskian_ne_zero_of_linearIndependent_of_injOn` is L1, over any field, assuming
  only that `ω^a` (`a < k`) are pairwise distinct.
- `CodingTheory.isSubspaceDesign_frsCode_sub_one_of_orderOf` is ArkLib's FRS subspace-design
  theorem with the generator hypothesis replaced by `ω ≠ 0` and `s·n ≤ orderOf ω`.
- `CodingTheory.isSubspaceDesign_frsCode_cyclic` is C1 for the domain `i ↦ γ^{si}` (`i < n`)
  with `orderOf γ = s·n`, in ArkLib's profile `τ r = (s·ρ − 1/n)/(s − r + 1)`.
- `exp19_frsCode_cyclic_mcaError_le` (`lean/Exp19Mca.lean`) is C2 for that code, for every finite
  challenge field containing `γ`. It composes C1 with `subspace_design_mcaError_le`.

What is checked is these statements over ArkLib's definitions of `frsCode`, `IsSubspaceDesign` and
`mcaError`. Whether those definitions match the codes and the MCA notion that a FRI soundness proof
consumes is a review question (§8).

**Univariate multiplicity codes** [Lean]. ArkLib's `isSubspaceDesign_umCode` needs only
`ringChar F = 0 ∨ k ≤ ringChar F` and any domain, so C2's bound already holds, machine-checked, for
multiplicity codes over `D` with `F = F_{p^5}` (`p > k`). Their symbols are also `s` field elements
(`f` and its first `s − 1` Hasse derivatives), so §4–5 apply to them unchanged.

**Proven radii.** The table gives `δ` (per-query bits `= −log2(1 − δ)`) at rate `ρ = 2^-b`. "GG" is
C2 at the best `t`. "CZ" is the [CZ25] list-decoding radius
`max_L L/(L+1)·(1 − sρ/(s − L + 1))`: the ceiling of this proof route, not itself an MCA bound.

| b | Johnson | DKT26 first order (η = 0.01) | GG s=16 | GG s=64 | GG s=256 | GG s=1024 | CZ s=64 | capacity |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 3 | 0.644 | 0.671 | 0.414 | 0.680 | 0.788 | 0.834 | 0.788 | 0.875 |
| 4 | 0.748 | 0.772 | 0.557 | 0.786 | 0.872 | 0.908 | 0.868 | 0.938 |
| 5 | 0.822 | 0.840 | 0.650 | 0.848 | 0.919 | 0.947 | 0.914 | 0.969 |
| 6 | 0.874 | 0.886 | 0.702 | 0.885 | 0.946 | 0.968 | 0.940 | 0.984 |
| 8 | 0.937 | 0.939 | 0.765 | 0.923 | 0.971 | 0.986 | 0.966 | 0.996 |

The proven FRS radius passes Johnson only from `s = 64` (b = 3–6) or `s = 128` (b = 7–8). The CZ
ceiling passes it from `s = 16` (`s = 32` at b = 7–8). Approaching capacity needs `s` in the
thousands: at `ρ = 1/64`, `s = 1024` gives 5.0 bits per query against Johnson's 2.99.

## 4. FRI over FRS, and why every symbol must be read whole

**Lemma 2 (folding)** [here]. Let `n` be even. Since `γ^{N/2} = −1`, symbol `i + n/2` holds the
values at the negated points of symbol `i`: `γ^{s(i+n/2)+e} = −γ^{si+e}`. Write
`f(X) = f_e(X²) + X·f_o(X²)` and `g = f_e + β·f_o`. Then for `x = γ^{si+e}`,

```text
g(x²) = (f(x) + f(−x))/2 + β·(f(x) − f(−x))/(2x),
```

and `x² = (γ²)^{si+e}`. So symbols `i` and `i + n/2` of `f` determine symbol `i` of
`g ∈ FRS(γ², s, ⌈k/2⌉)`: `n/2` symbols, same `s`, same rate. A fold of arity `2^a` combines symbols
`i + c·n/2^a`, `c < 2^a`. FRI over FRS is therefore FRI whose leaves hold `2^a` whole symbols
(`2^a·s` field elements), with every round in the symbol metric. The standard round-by-round FRI
analysis uses only MCA of each fold (C2, applied to lines; an arity-`2^a` fold is `a` line folds)
and per-query rejection `≥ δ` in the code's own metric. It therefore carries over with C2's radius,
the input trees committed in `s`-row leaves, and DEEP quotients evaluated at all `s` points of each
queried symbol. [here; standard argument, not machine-checked.]

**Lemma 3 (no shortcut through partial reads)** [here].

1. *Reading part of a symbol.* Let `u` be a codeword, and let `w` differ from `u` in exactly one,
   uniformly random coordinate of each symbol in a set of `δn` symbols, with `δ < (1 − ρ)/2`. Then
   `w` is `δ`-far from the code in symbols (its nearest codeword is `u`), but only `δ/s`-far in
   points. A query that reads `c < s` coordinates of a random symbol rejects with probability at
   most `δ·c/s`. Matching whole-symbol soundness takes about `s/c` times more queries, so at least
   as many field elements are read in total.
2. *Compressing a symbol.* Replacing each symbol by `⟨r, symbol⟩` for a random `r ∈ F^s` maps
   `FRS(γ, s, k)` to an `F`-linear code of length `n` and dimension up to `k = sρn`, i.e. rate up to
   `sρ`. For `sρ ≥ 1` it has no redundancy at all. Otherwise it is no better than RS at rate `sρ`,
   whose Johnson radius `1 − √(sρ)` is below RS at rate `ρ`.

So the extra radius of a folded code is paid for by reading `s` elements per symbol, in every round.
The same holds for STIR and WHIR with a folded first round. There, the `t0` shift queries of round 0
become `t0·s` point constraints on the next function. STIR then evaluates a degree-`t0·s` quotient
at every later query. WHIR adds `t0·s` equality-weight terms, each `O(log N)` extension
multiplications in the final check. At `t0 = 15`, `s = 64` and `log N = 18` that is
`~17k × 725 ≈ 12.5M` gas [estimate].

## 5. Cost: the break-even point (estimate)

`research/exp19-capacity-codes/scripts/capmodel.py` prices FRI over RS and over FRS with the
per-component execution-gas model fitted to `HidingFriVerifier` after #24 (branch
`research/verifier-gas-data` at `61e494b`). That model has a held-out error of at most 2% on
execution gas and 4.3% on charged gas, and with `s = 1` the script reproduces it exactly. For
`s > 1` it multiplies every per-query term that touches a domain point by `s` and shortens trees by
`log2 s`. That makes the FRS rows **estimates** of a verifier that was not built. They are
generous to FRS in one respect: arity-4 and arity-8 folds are priced at C2's line radius, although a
proven arity-`2^a` fold needs `a` line folds or a curve bound.

Charged Monad gas (EIP-7623 floor included) at the cheapest blowup, arity and final-polynomial
size, 26-bit query PoW, at 100 bits:

| Shape | RS, Johnson (proven) | RS, DKT26 first order (proven; see §6) | FRS at proven radius (cheapest `s`) | FRS at capacity, s=2 (hypothetical) | FRS at capacity, s=4 (hypothetical) | RS at capacity (conjecture) |
|---|---:|---:|---:|---:|---:|---:|
| `register-file` Keccak AIR (441 + 40 cols, `HidingFriPcs`) | 5.11M, 108 KB | 5.11M, 108 KB | 71.7M (s=16) | 5.24M | 8.03M | 3.79M, 77 KB |
| `state-floor` (Experiment 12) | 3.33M, 78 KB | 3.33M, 78 KB | 34.7M (s=16) | 3.01M | 4.27M | 2.31M, 53 KB |
| one stacked column of 2^22 cells | 4.68M, 107 KB | 4.54M, 104 KB | 44.2M (s=16) | 3.85M | 5.47M | 2.83M, 67 KB |

All rows (100 and 128 bits, 20- and 26-bit PoW, and log blowup capped at 6 for browser provers)
are in `results/capmodel.md`; the ranges below cover all of them. The cheapest proven FRS is
`s = 16`, where C2's radius is still *below* Johnson's. At `s = 64`, the first `s` where it passes
Johnson at these rates, `register-file` costs 154M.

**Proposition (break-even)** [estimate]. On all three shapes, at 100 and 128 bits, with 20- or
26-bit query PoW and with or without the browser blowup cap:

- FRI over FRS at the proven radius costs 9–15× the gas of FRI over RS at Johnson at the cheapest
  `s`, and 20–34× at `s = 64`;
- even granted the full capacity radius `1 − ρ − 0.01` at every `s`, FRS costs 13–67% more at
  `s = 4`. At `s = 2` it ranges from 21% cheaper to 6% dearer, but no proof route reaches beyond
  Johnson there: the CZ ceiling at `s = 2` is 0.646 at `ρ = 1/64`, against Johnson's 0.874;
- for comparison, RS at the (conjectured) capacity radius would cost 0.58–0.74× the gas and
  0.58–0.72× the bytes of RS at Johnson. That is the whole prize the capacity programme could pay
  out on this verifier.

The gap is a factor of `s` in read cost against at most a factor of 2 in bits per query (capacity
against Johnson), with `s ≥ 64` needed for the proven bound to help at all. That is why no
measured prototype was built: the model's error is a few percent, and the gap is an order of
magnitude or more.

## 6. Other beyond-Johnson results and their applicability

| Result | What it proves | Applies here? |
|---|---|---|
| [DKT26] first order; **[Lean]** ArkLib `automaticFirstOrder_hybrid_mcaError_le` (ArkLib `30b8a9bbe53b`) | RS on any `n` distinct points, one field for domain and challenges, `char F > max(k − 1, M)` (`M ≤ ~650`): MCA at `1 − a₁(ρ) − η` with error `E/|F|`, `E = O(n²/η⁵)` explicit, list `O(n/η³)` | **Types and hypotheses: yes** (`F = F_{p^5}`, `p > k`). **Numbers: weak.** At `n = 2^24`, `η = 0.01` the error is `2^-59…2^-75` per fold (vs `2^-99…2^-104` for ArkLib's Johnson-range bound), list sizes `2^43…2^55`. Gain: 3.13 vs 3.00 bits/query at `ρ = 1/64`, +1% at `ρ = 1/256`. Using it needs ≥ 25 extra PoW bits per fold round, and the larger list enters the DEEP/ALI terms. Net on the model: 0–3 queries fewer, 0–6% gas. |
| [DKT26] uniform 6/25 variant (ArkLib `exists_uniformFirstOrder_lineMca`) | Radius `1 − ρ − 6/25`, error `2^-86.6` at `n = 2^24` | Beats Johnson only near `ρ = 1/4`. No. |
| [Jer26], [HKS26] | RS list decoding and MCA up to `1 − ρ − ε` on any points of a prime field | Need characteristic above `2^348` ([Jer26], at `ε = 0.49`) or `d^4 > 2^72` ([HKS26]). No. |
| [BCP+26]; ArkLib `ReedSolomon/ListDecodability/Capacity/*` | List decoding of every prime-field RS code to capacity | List size `n^{O_ε(1)}` (ArkLib: `n ≥ 2^36`, lists `≥ n^520`). List decoding only; no usable MCA. No. |
| [CGGGRZ26] | Deterministic RS codes beyond Johnson | Special points in very large fields. No. |
| [AGG26b] | Explicit RS codes over `F/K` that are near-optimal subspace designs over `K`; MCA at `1 − ρ − ε` with error `O(n/ε + ε^-3)/|F|` (Cor. 1.5) | Points are elements of high, pairwise-coprime extension degree, with `[F:K] ≤ (d + g)^{O(g)}` and `|K| > n^r`. They are not a multiplicative subgroup, so no FFT or FRI folding. No. |
| Random RS / random linear / LDPC codes ([GG25] Thm 1.3, [GGSW26], [GGSW26b]) | MCA near capacity for random evaluation points or random codes | Points uniform in `F_q`, field sizes like `n·exp(ℓ/η²)`. Two-adic subgroups are not random. No. |
| [BCGM26], [LXYZ26 AG] | MCA up to Johnson (and `1 − (1 − δ_C + η)^{1/3}` for any linear code) | At or below Johnson. |
| **Lower bounds** that bind this setting | [KKH26] (via [AGG26]): multiplicative subgroups of prime fields have large lists at gap `~1/log n` below capacity. [CS25] Thm 3 (**[Lean]** ArkLib `subfield_epsCa_lower_bound`): with the domain in a proper subfield, CA error `≥ 1/2` within `≈ 0.03` (`ρ = 1/2`) to `≈ 0.005` (`ρ = 1/64`) of capacity, however large `F`. **[Lean]** `rs_epsCa_large_of_smooth`: two-adic domains near capacity. [AGG26], [Zhu26], [DKTZ26]: without restrictions on the field or the points, lists grow super-polynomially just beyond Johnson. | RS capacity on `F_p` subgroups is false close to `1 − ρ`. Any future beyond-Johnson RS theorem for this setting must use the structure of KoalaBear itself. |

## 7. Grinding: the lever that is left

**Accounting.** A `g`-bit proof of work on a round multiplies that round's soundness error by `2^-g`
against a prover limited to a fixed number of hash evaluations. For the query phase it replaces
`g` bits of query soundness: `Q = ⌈(λ − g)/b⌉` with `b = −log2(1 − δ)`. In the QROM, Grover finds
a `g`-bit witness in about `2^{g/2}` queries, the same halving that turns 100/128 IOP bits into
§5's ~50/~64 quantum bits ([CMS19] Thm 8.6). So the trade stays one bit for one bit in that
accounting as well.

**Limits.**

- The witness is one KoalaBear element (`KeccakSponge.checkPow` requires `w < P`), so a slot offers
  fewer than `2^31` attempts. The chance that no witness exists is `e^{−(P−1)/2^g}`: 0.04% at 28
  bits, 1.9% at 29, 14% at 30. Past ~29 bits the prover must restart with a fresh transcript, or
  the proof format must change.
- Each 4 bits of query PoW saves one query at log blowup 8 (`b ≈ 3.99`). That is about 0.20M gas and
  4.6 KB on `register-file`, and 0.16M gas and 3.8 KB on `state-floor` [estimate].
- Browser cost is `2^g` Keccak-f calls per slot. Experiment 15 measured 18 MH/s on 4 Chromium wasm
  threads, so 26 bits takes 3.7 s and 28 bits 15 s. Grinding already dominates browser proving
  time (§9).

**WebGPU.** `research/exp19-capacity-codes/grinding/index.html` is a static page that grinds this
exact PoW (Keccak-256 of the 32-byte sponge state and the 4-byte witness, low `g` bits of digest
bytes 28–31 zero) on the GPU. It checks its kernel against a JavaScript Keccak-256 and known answers
before timing, and checks every witness it finds on the CPU. `check_kernel.mjs` runs the same kernel
logic in Node without a GPU.

The page was run in headless Chromium 159 with SwiftShader's software WebGPU adapter [measured,
correctness only]:

- the self-test passed, with all 256 GPU digests equal to the JavaScript reference;
- real 12- and 16-bit grinds returned witnesses below `P` that the CPU check accepted.

SwiftShader's 1.1 MH/s is a CPU emulation, not a GPU rate, and no named device has been measured. A
GPU rate one to two orders of magnitude above wasm would make 28-bit slots cost well under a second
and remove grinding from the browser budget.

## 8. What an external reviewer should check

1. Lemma 1 and Corollaries 1–2 are machine-checked (§3). Check that the Lean statements say what
   this note claims: the cyclic domain, the hypothesis `orderOf γ = s·n`, ArkLib's `τ` profile and
   its `mcaError`. Also check that ArkLib's `frsCode` is the code that FRI over FRS commits to.
2. That [GG25] Thm 4.8 matches ArkLib's `subspace_design_mcaError_le`. ArkLib's statement is over
   one field, so the FRS code is taken `F_{p^5}`-linear with points in `F_p`, which the Lean
   corollary covers (`γ ∈ F` of order `s·n`).
3. The FRI-over-FRS reduction (Lemma 2 and the round-by-round argument). This only matters if the
   costs of §5 ever change, because the verdict does not rest on it.
4. Lemma 3 and the §5 cost scaling. The verdict needs only the order of magnitude.
5. The DKT26 numbers of §6: the exceptional-count constants at `n = 2^24`, and whether a
   beyond-Johnson commit phase with heavy grinding is worth its extra transcript terms.

## References

- [AGG26] O. Alrabiah, R. Goyal, V. Guruswami. *Combinatorial limitations of list-decoding Reed–Solomon codes.* arXiv 2611.07607, 2026.
- [AGG26b] O. Alrabiah, R. Goyal, V. Guruswami. *Explicit Reed–Solomon subspace designs: optimal list and line decoding.* ECCC TR26-262, 2026.
- [ArkLib] Verified-zkEVM/ArkLib, commit `30b8a9bbe53b` (2026-12-07). Theorem names as cited; no `sorry`/`axiom` in the cited files, and the commit passes its `axiomsweep` CI gate. The L1/C1/C2 theorems are this note's patch on top of that commit (`lean/` on the research branch).
- [BCGM26] S. Bordage, A. Chiesa, Z. Guan, I. Manzur. *All polynomial generators preserve distance with mutual correlated agreement.* CCC 2026.
- [BCP+26] J. Brakensiek, Y. Chen, A. Putterman, Z. Zhang, K. Z. Zheng. *Algorithmic list decoding of Reed–Solomon codes up to capacity.* arXiv 2609.08005, 2026.
- [CGGGRZ26] A. Chatterjee, S. Ghosh, Z. Guo, R. Gurjar, R. Raj, Z. Zhang. *Deterministic constructions of Reed–Solomon codes beyond the Johnson bound.* arXiv 2610.31922, 2026.
- [CMS19] A. Chiesa, P. Manohar, N. Spooner. *Succinct arguments in the quantum random oracle model.* TCC 2019.
- [CS25] Crites–Stewart, as formalized in ArkLib `ProximityGap/CapacityBounds/Subfield.lean` and `NearCapacity.lean`.
- [CZ25] Y. Chen, Z. Zhang. *Explicit folded Reed–Solomon and multiplicity codes achieve relaxed generalized Singleton bounds.* arXiv 2408.15925.
- [DKT26] *Reed–Solomon codes beyond Johnson.* IACR ePrint 2026/2056 (statements as formalized in ArkLib; the PDF was not accessible for this note).
- [DKTZ26] Q. Dao, S. D. Kominers, J. Thaler, K. Z. Zheng. *Counterexamples to beyond-Johnson proximity gaps over binary fields.* 2026.
- [GG25] R. Goyal, V. Guruswami. *Optimal proximity gaps for subspace-design codes and (random) Reed–Solomon codes.* ECCC TR25-166 (rev. 1, March 2026).
- [GGSW26] R. Goyal, V. Guruswami, Y. Sun, M. Wootters. *Locality of curve-decoding and improved proximity gaps.* arXiv 2607.08516. [GGSW26b] *Improved LCL equivalences and curve decoding alphabet sizes.* arXiv 2610.38862.
- [GK16] V. Guruswami, S. Kopparty. *Explicit subspace designs.* Combinatorica 36, 2016.
- [GR08] V. Guruswami, A. Rudra. *Explicit codes achieving list decoding capacity.* IEEE Trans. IT 54, 2008 (arXiv cs/0511072).
- [HKS26] P. Harsha, M. Kumar, R. Saptharishi. *Reed–Solomon codes at capacity: algorithmic list-decoding and proximity gaps.* arXiv 2610.08610, 2026.
- [Jer26] F. G. Jeronimo. *Algorithmic list decoding at capacity and optimal proximity gaps for Reed–Solomon codes.* arXiv 2609.05870, 2026.
- [KKH26] IACR ePrint 2026/782 (cited via [AGG26]; the PDF was not accessible for this note).
- [KRSW23] S. Kopparty, N. Ron-Zewi, S. Saraf, M. Wootters. *Improved decoding of folded Reed–Solomon and multiplicity codes.* arXiv 1805.01498.
- [LXYZ26 AG] S. Li, C. Xing, C. Yuan, R. Zhu. *On proximity gaps for one-point algebraic geometric codes.* arXiv 2610.39256, 2026.
- [Tam24] I. Tamo. *Tighter list-size bounds for list-decoding and recovery of folded Reed–Solomon and multiplicity codes.* arXiv 2312.17097.
- [Zhu26] cited via [AGG26b] §1.1.
