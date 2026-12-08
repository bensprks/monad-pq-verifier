# LeanZK zero knowledge: draft proof

> **Status: draft, not externally reviewed.** This is a proof draft of statistical zero knowledge
> for the LeanZK layout of [LEANZK.md](LEANZK.md). No external cryptographer has reviewed it. Per
> [AGENTS.md](../AGENTS.md) (hard invariant 3), LeanZK must not be described or used as
> production-ready statistical zero knowledge until that review is done. No verifier in `src/`
> implements LeanZK, and nothing here changes `HidingFriVerifier`. §12 lists the questions we would
> most like reviewers to check.

## 0. Result in brief

Under conditions C1–C6 (§5), the LeanZK polynomial layout compiled with Plonky3 uni-stark,
`TwoAdicFriPcs` and `MerkleTreeHidingMmcs` (Plonky3 rev `0d803737`) is **statistically zero
knowledge in the programmable random-oracle model** when the hash is modeled as a random oracle
(instantiated by standard padded Keccak-256 as in `prover/src/main.rs`) and masks and salts are
truly uniform and independent (C4–C5). Note that Experiment 12's archived prototype differs from
the theorem's assumptions in two ways: it expands masks and salts from a single 256-bit `StdRng`
seed (making the prototype computational w.r.t. the PRG, not statistical — an unbounded adversary
with zero oracle queries distinguishes it from one opened row, §11.1) and uses Plonky3's
overwrite-mode `PaddingFreeSponge` for leaves and compression (§11.4).

The simulator samples every opened value itself and programs the random oracle only at the opened
input Merkle leaves. All Fiat–Shamir challenges and proof-of-work witnesses are computed honestly.
Against a (possibly two-stage or adaptive) distinguisher making at most `q_A` oracle queries, the
advantage is at most

```text
ε = 2·p^-4 + (q_A + E[q_P] + N_in)·N_in·p^-5 + 4·(q_A + E[q_P])·2^-225
```

where `N_in` is the number of leaves in the input Merkle trees and `E[q_P]` the expected number of
non-input-leaf oracle queries made while producing the proof (`q_P` is random because of PoW
grinding and rejection sampling). For Experiment 12's LeanZK picks this is about `2^-67` at
`q_A = 2^64` and `2^-51` at `q_A = 2^80` (computed, §9). The second term comes from the 155-bit
leaf salts and has the same form for `HidingFriPcs`; the third term covers 256-bit internal or
pre-proof oracle collisions on the challenger spine without domain separation (`≈ 2^-159` at
`q_A = 2^64`).

The conditions, with `D = ext = 5` and `Q` FRI queries:

| | Condition | Configured in Experiment 12 |
|---|---|---|
| C1 | `r_T ≥ 2·(Q + D)` random trace and lookup rows (AIRs that read the next row); in general `r_T ≥ D·o + Q·k` with `0 ∈ K ⊆ O` | `2·(Q + 2·D)` |
| C2 | `r_q ≥ Q + D` coefficients per telescoping quotient mask | `2·(Q + D)` |
| C3 | FRI mask `R`: `D` uniform base-field columns of degree `< n`, adjacent in the quotient matrix, opened only at `ζ`; all committed matrices of height `n` | as stated |
| C4 | fresh uniform 5-element salt per input-tree leaf; fresh uniform masks per proof | seeded via 256-bit `StdRng` (§11.1) |
| C5 | random rows uniform and independent of each other and of all non-random rows; nothing witness-dependent released outside the proof | stand-in lookup columns |
| C6 | `r_T + 1 < n` (in general `r_T + k − 1 < n` for `k` consecutive rows), `r_q < n`, `n > D`, `c·M > deg q` | as stated |

What this changes in [LEANZK.md](LEANZK.md) §3 (§8 has the full list):

1. `r_T = 2·(Q + 2·ext)` is not required; `2·(Q + ext)` suffices (and is needed in the worst case,
   §8). The configured value
   is Plonky3's `check_hiding_budget` rule, which counts `gζ` as a second opening point on top of
   the factor 2 that already covers it. Keeping it costs `2·ext` trace rows and leaves slack.
2. An AIR reading `k` rows needs `k·(Q + ext)`, not `k·Q + 2·ext`.
3. `gζ` can never be a conjugate of `ζ` for `KoalaBear⁵`. The only bad event is `ζ ∈ F_p`, with
   probability `p^-4 ≈ 2^-124`, not `≈ 2^-155`.
4. The condition `5 + Q + L + Q·Σ_r (a_r − 1) ≤ n` is not needed. With `α ∉ F_p` the single
   full-degree mask makes the whole batched FRI polynomial uniform on an affine space fixed by
   simulated values, so FRI's commitments, siblings and final polynomial are simulated honestly.
5. `r_q ≥ Q + ext` and `α ∉ F_p` are confirmed.
6. The telescoping quotient split is §4.1 of ePrint 2024/1037 (canonical decomposition), not §4.2
   (Lagrange decomposition, the one `HidingFriPcs` uses).

One limitation is not a flaw in the layout but should be known: the salt-only bound says nothing
useful in the quantum random-oracle model at `2^64` queries (§11.3). The same holds for
`HidingFriPcs`.

## 1. Model and scope

**Definition.** Let `RO: {0,1}^* → {0,1}^{256}` be a random oracle. A non-interactive proof system
with prover `P^RO(x, w) → π` is `ε`-zero-knowledge against `q_A`-query distinguishers if there is
a stateful simulator `S = (S_RO, S_prove)` that answers oracle queries lazily from a table and,
given only `x` (using and programming that same table), outputs `π`, such that for every `(x, w)`
in the relation and every two-stage distinguisher `A = (A_1, A_2)` making at most `q_A` total oracle
queries across both stages

```text
| Pr[A_2^RO(st, π) = 1 : st ← A_1^RO(x), π ← P^RO(x, w)]
  − Pr[A_2^{S_RO}(st, π) = 1 : st ← A_1^{S_RO}(x), π ← S_prove(x)] | ≤ ε.
```

`A` is unbounded apart from its query budget. This is the standard programmable-ROM notion for
BCS-compiled arguments (cf. [BCS16, CY24]; not checked against their text). All challenges are
oracle outputs, so the honest-verifier restriction of the underlying IOP does not limit the result.
The exact same proof and bound also cover full adaptive zero knowledge, where `A_1^RO` chooses
`(x, w)` in the relation after its pre-proof queries. For `N` proofs with fresh prover randomness a
hybrid over proofs gives at most `N·ε`, with `q_A` replaced by `q_A + (N − 1)·(E[q_P] + N_in)`
because each real proof generated by the reduction hashes `N_in` input leaves in addition to its
`q_P` non-input-leaf queries.

**Oracle.** The theorem models leaves, binary Merkle compression, and the Fiat–Shamir challenger as
one random oracle `RO: {0,1}^* → {0,1}^{256}` without domain separation, which standard padded
Keccak-256 instantiates in this repo's production prover (`prover/src/main.rs`) and verifier
(`src/`). Experiment 12's archived prototype uses Keccak-256 for the challenger but Plonky3's
overwrite-mode `PaddingFreeSponge<KeccakF, 25, 17, 4>` for leaves and compression (`stark.rs:37–39`
at the archive tag); §11.4 explains why that sponge is not a variable-length random oracle and how
it is analyzed in the ideal-permutation model instead.

**In scope.** Everything in the proof and everything derived from it: the three input-tree
commitments (`MerkleCap` of `2^{cap_height}` digests; a single root when `cap_height = 0`); the
out-of-domain PoW witness; all values opened at `ζ` and `gζ`; the batching PoW witness; FRI
commit-phase caps and per-round PoW witnesses; the final polynomial; the query PoW witness; for
each query the opened input rows with their salts and Merkle paths, and the commit-phase sibling
rows with their salts and paths; and every Fiat–Shamir challenge.

**Out of scope.** Soundness (LEANZK.md §4). Real LogUp lookups: the prototype commits uniformly
random stand-in columns (§11.2). Multi-table proofs (`p3-batch-stark`). Committed matrices of
different heights. A concrete QROM bound (§11.3). The prover's pseudorandom generator (§11.1). Side
channels.

## 2. Notation and the prover

| Symbol | Meaning |
|---|---|
| `p` | KoalaBear prime `2^31 − 2^24 + 1`; `log2 p ≈ 30.989`; `p − 1 = 2^24·127` |
| `F`, `E` | `F_p` and `E = F_{p^5} = F[t]/(t^5 + t^2 − 1)` with basis `β_e = t^e` |
| `D` | `[E : F] = 5` (`ext` in LEANZK.md), a prime |
| `σ`, `conj(y)` | Frobenius `y ↦ y^p`, which generates `Gal(E/F)`; `conj(y) = {σ^i(y) : 0 ≤ i < D}` |
| `H = ⟨g⟩`, `n` | trace domain of size `n = 2^log_height` |
| `L` | LDE coset of size `n·2^b`, disjoint from `H`; `gL = L` |
| `R_T`, `S` | the last `r_T` rows of `H`; `S` is `R_T` plus the row before it |
| `Q`, `x_k`, `X_Q` | FRI query count, query points `x_1, …, x_Q ∈ L`, the set of distinct ones |
| `λ`, `α`, `ζ` | constraint-folding, FRI-batching and out-of-domain challenges in `E` |
| `c`, `M` | quotient chunk count (`c = d` in Experiment 12) and split point `M = n − r_q` |
| `t`, `N_in` | input trees (3 with a lookup, 2 without) and their total leaves `t·n·2^b` |
| `RO`, `q_A`, `q_P` | random oracle, distinguisher queries, random variable counting non-input-leaf prover queries (commit-phase leaf hashing, Merkle compression, challenger, grinding), with expectation `E[q_P]` |

**Prover.** Line references are to the prototype `research/lean-zk/prover/src/lean.rs` at tag
`research-archive-exp12` and to Plonky3 at `0d803737` (Appendix A).

- **P1 Trace.** Overwrite rows `R_T` of every trace column with uniform `F` values
  (`lean.rs:196–200`). Commit with the hiding MMCS, which appends 5 uniform salt elements to every
  LDE row before hashing (`hiding_mmcs.rs:176–177`). Observe the root.
- **P2 Lookup.** Sample the lookup challenge and commit the aux matrix: extension columns, each
  flattened to `D` base columns. The prototype fills it with uniform values (`lean.rs:207`).
- **P3 Quotient.** Sample `λ` and form `q = C_λ·Z_S / Z_H`, of degree `< (d − 1)·n + r_T + 2 − d`
  (`lean.rs:72–74`).
- **P4 Masks.** Split `q = Σ_{j<c} X^{jM} q_j` and commit `q_j' = q_j − s_j + X^M s_{j+1}` with `s_0
  = s_c = 0` and `s_1, …, s_{c−1}` uniform in `E[X]_{<r_q}` (`lean.rs:261–286`). Append `D` base
  columns `R_0, …, R_{D−1}` with uniform values on `H`, so each is uniform of degree `< n`
  (`lean.rs:287–291`). The quotient matrix has `(c + 1)·D` columns, `R` last. Commit and observe.
- **P5 Out-of-domain point.** Grind (`lean.rs:302`), sample `ζ`, set `gζ`.
- **P6 Open.** Open trace and aux at `[ζ, gζ]` and the quotient matrix at `[ζ]` (`lean.rs:305–309`)
  through `TwoAdicFriPcs::open` (`two_adic_pcs.rs:579`): every opened value is observed (`761`),
  then the batching PoW and `α` (`778`). The batched polynomial is `B(X) = Σ α^κ·(f(z) − f(X)) / (z
  − X)` over every opened pair (base column `f`, point `z`); the columns of one matrix at one point
  receive consecutive powers of `α`, offset by the number of columns already reduced (`832–861`,
  `879`, `889`).
- **P7 FRI.** Round 0 commits the LDE of `B` itself (`fri/prover.rs:280, 293`) in a salted
  commit-phase tree (`ExtensionMmcs` over the hiding MMCS, `lean.rs:106`). Each round samples its
  folding challenge after an optional PoW (`296`). Then the final polynomial (`331`), the query PoW
  and the query indices (`187`).
- **P8 Queries.** For each query: the input rows of the three matrices at `x_k` with salts and
  Merkle paths (`439`), and the commit-phase sibling rows with salts and paths (`409`). The verifier
  recomputes `B(x_k)` from the input rows and inserts it into the round-0 row (`verifier.rs:1052`).

## 3. What the verifier sees

| Item | Depends on the witness through |
|---|---|
| Input-tree roots | every LDE row of trace, aux and quotient matrices |
| `T(ζ)`, `T(gζ) ∈ E` for each trace and aux base column `T` | trace and aux polynomials |
| `q_{j,e}'(ζ)`, `R_e(ζ) ∈ E` for each quotient-matrix base column | quotient masks and `R` |
| Input rows at `x_k`: `T(x_k)`, `q_{j,e}'(x_k)`, `R_e(x_k) ∈ F`, plus salts | same polynomials |
| Merkle paths of input trees | leaf digests |
| FRI roots, sibling rows, final polynomial | `B` |
| Challenges: lookup challenge, `λ`, `ζ`, `α`, folding challenges, query indices | the transcript so far |
| PoW witnesses | the transcript so far (deterministic search, `serializing_challenger.rs:229`) |

The view also determines four things that are not literally in it:

- **I1 Conjugates.** For a base column `f`, `f(σ^i(ζ)) = σ^i(f(ζ))`, so opening `f` at `ζ`
  reveals it at all `D` conjugates of `ζ`. For an extension column committed as `D` base columns,
  the `D` openings at `ζ` are equivalent to its values at the `D` conjugates (L3).
- **I2 Quotient leak.** The masks cancel at every point: `Σ_j x^{jM} q_j'(x) = q(x)`. At a query
  point, `q(x_k)·Z_H(x_k) = C_λ(row x_k, row g·x_k)·Z_S(x_k)` involves the next row. The proof
  treats `T(g·x_k)` as revealed for every column the constraints read at the next row. This
  over-approximates: the true leak is one `E`-relation per query.
- **I3 FRI.** The FRI transcript is a function of `B`. The verifier can also compute `B(σ^i(ζ))`
  for `1 ≤ i < D` from I1 (used in L6).
- **I4 Challenges and PoW** are deterministic functions of the transcript prefix and `RO`.

## 4. Lemmas

**L1 (Galois-closed evaluation).** Let `Y ⊂ E` be finite and closed under `σ`, and
`V_Y = {v ∈ E^Y : v_{σ(y)} = σ(v_y) for all y}`.

- (a) `dim_F V_Y = |Y|`, and for `r ≥ |Y|` the map `F[X]_{<r} → V_Y`, `P ↦ (P(y))_y` is onto.
- (b) Let `Z ∈ F[X]` be nonzero on `Y`, `T_0 ∈ F[X]` fixed, and `P` uniform in `F[X]_{<r}` with
  `r ≥ |Y|`. Then `(T_0 + Z·P)(Y)` is uniform on `V_Y`, whatever `T_0` is.
- (c) Adaptive version: let `Y_1` be fixed and let `Y_2` be chosen as a function of
  `(T_0 + Z·P)(Y_1)` and of randomness independent of `P`, both closed under `σ`, with
  `|Y_1 ∪ Y_2| ≤ r` always. Then, conditioned on the values on `Y_1` and on the set `Y_2`, the
  values on `Y_2 \ Y_1` are uniform on `V_{Y_2 \ Y_1}`.

*Proof.* (a) The kernel of evaluation on `F[X]` is generated by `v_Y = Π_{y∈Y} (X − y)`, which lies
in `F[X]` because `Y` is `σ`-closed, so the image has `F`-dimension `|Y|`. It lies in `V_Y` because
`σ(P(y)) = P(σ(y))` for `P ∈ F[X]`. An orbit of size `m` contributes one free value in `F_{p^m}`,
so `dim_F V_Y = |Y|` and the image is all of `V_Y`. Every class modulo `v_Y` has a representative
of degree `< |Y| ≤ r`. (b) A surjective linear map sends the uniform distribution to the uniform
distribution; `v ↦ (Z(y)·v_y)_y` is a bijection of `V_Y` and adding `T_0(Y) ∈ V_Y` is a
translation. (c) Given `P(Y_1) = u`, `P` is uniform on `P_u + v_{Y_1}·F[X]_{<r−|Y_1|}`, and `Y_2`
depends on `P` only through `u`. `Y_2 \ Y_1` is `σ`-closed, `v_{Y_1}` is nonzero on it and
`|Y_2 \ Y_1| ≤ r − |Y_1|`; apply (a) and (b). ∎

This is the argument of [HAK, Lemma 1], stated for an arbitrary nonvanishing factor `Z` and
adaptively chosen points.

**L2 (Conjugate separation).** Assume `D` is prime and `D ∤ p − 1`, as for `KoalaBear⁵`. Let
`ζ ∈ E \ F` and `h ∈ F^×`, `h ≠ 1`. Then `conj(ζ)` and
`conj(h·ζ)` each have `D` elements, are disjoint, and do not meet `F`.

*Proof.* `D` is prime and `ζ ∉ F`, so `F(ζ) = E` and the orbit has `D` elements; likewise for
`hζ ∉ F`. If `σ^m(ζ) = hζ`, then, since `σ` fixes `h`, `σ^{km}(ζ) = h^k·ζ` for all `k`; `k = D`
gives `h^D = 1`. As `D ∤ p − 1`, `x ↦ x^D` is injective on `F^×` and `h = 1`. ∎

So for every rotation `g^j ≠ 1` the conjugates of `ζ`, `gζ`, `g^2ζ`, … are pairwise disjoint.

**L3 (Openings of flattened columns).** Let `(γ_e)_{e<D}` be an `F`-basis of `E`. The map
`(a_e)_e ↦ (Σ_e γ_e·σ^i(a_e))_{i<D}` is an `F`-linear bijection `E^D → E^D`.

*Proof.* Applying `σ^{−i}` to coordinate `i` turns it into the `E`-linear map with matrix
`(σ^{−i}(γ_e))_{i,e}`. If that matrix were singular, a nonzero `c ∈ E^D` would satisfy
`Σ_i c_i·σ^{−i}(γ_e) = 0` for every `e`, hence `Σ_i c_i·σ^{−i}(y) = 0` for all `y ∈ E`,
contradicting Dedekind's lemma on the independence of distinct automorphisms. ∎

Uses: (i) for an extension column `A = Σ_e β_e·A_e` with `A_e ∈ F[X]`,
`A(σ^i(ζ)) = Σ_e β_e·σ^i(A_e(ζ))`, so the `D` base-column openings at `ζ` and the `D` values of `A`
at the conjugates determine each other; (ii) with `γ_e = α^e`, which is a basis exactly when
`α ∉ F` (`D` prime), the openings `(R_e(ζ))_e` and the values of `Σ_e α^e·R_e` at the conjugates
determine each other.

**L4 (Random rows).** If a base column's values on `R_T` are uniform and independent of everything
else, its polynomial is `T = T_0 + Z_T·P` with `Z_T = Z_H / Z_{R_T}`, `P` uniform in `F[X]_{<r_T}`,
and `T_0` the interpolant of the column with zeros on `R_T`. `Z_T` vanishes exactly on
`H \ R_T`.

*Proof.* `T = T_0 + Σ_{h∈R_T} u_h·L_h` with Lagrange polynomials
`L_h = Z_T·Z_{R_T} / ((X − h)·Z_H'(h))`, and the `Z_{R_T}/(X − h)` form a basis of
`F[X]_{<r_T}`. ∎

*Corollary.* For a masked column, let `O` be the set of rotations at which it is opened out of
domain (`O = {0, 1}` for `[ζ, gζ]`; `o = |O|`) and `K` the set of row offsets at which the
constraints read it, with `0 ∈ K` because its row at `x_k` is opened (`k = |K|`). Put
`Y = ∪_{j∈O} conj(g^j·ζ) ∪ ∪_{j∈K} g^j·X_Q`. If `ζ ∉ F`, then `Y` is `σ`-closed, avoids `H`
(`L ∩ H = ∅`, `gL = L`) and has at most `D·o + Q·k` elements (L2). With `r_T ≥ D·o + Q·k`, L1
makes the values at the opened out-of-domain points uniform in `E` and the values on
`∪_{j∈K} g^j·X_Q` uniform in `F`, all independent, for every witness. For a column opened at
`[ζ, gζ]` and read at the next row this is `r_T ≥ 2·(Q + D)`. Applying this to all masked columns
at once needs their random rows to be independent of each other and of every column's non-random
rows (C5).

**L5 (Telescoping masks).** Fix `q ∈ E[X]` with `deg q < c·M` and `q = Σ_{j<c} X^{jM} q_j`,
`deg q_j < M`. Let `s_1, …, s_{c−1}` be uniform and independent in `E[X]_{<r_q}`, `s_0 = s_c = 0`,
and `q_j' = q_j − s_j + X^M·s_{j+1}`.

- (a) `Σ_j X^{jM}·q_j' = q`.
- (b) For finite `Y ⊂ E \ {0}` with `|Y| ≤ r_q`, the vector `(q_j'(y))_{j<c, y∈Y}` is uniform on
  `{v : Σ_j y^{jM}·v_{j,y} = q(y) for all y ∈ Y}`, an affine space of `E`-dimension `(c − 1)·|Y|`.
- (c) The adaptive version of (b) holds as in L1(c).

*Proof.* (a) The mask terms telescope to `−s_0 + X^{cM}·s_c = 0`. (b) Let
`u_{j,y} = q_j'(y) − q_j(y) = −s_j(y) + y^M·s_{j+1}(y)`. The map from `(s_j(y))_{1≤j<c, y∈Y}` to
`u` is `E`-linear and injective (`s_1(y) = y^{−M}·u_{0,y}`, then
`s_{j+1}(y) = y^{−M}·(u_{j,y} + s_j(y))`), and by (a) its image lies in the subspace
`Σ_j y^{jM}·u_{j,y} = 0`, which has the same dimension. Since `|Y| ≤ r_q`, each `s_j(Y)` is
uniform on `E^Y`, independently. (c) As in L1(c). ∎

The chunks are committed as base columns. Their openings at `ζ` are equivalent to their values at
`conj(ζ)` (L3), and each query row gives their values at `x_k`. So `Y = conj(ζ) ∪ X_Q`, of size at
most `D + Q`, and `r_q ≥ Q + D` suffices. [HAK, eq. (9)] needs only `n_F + n_D` because there the
verifier receives one `E`-value per out-of-domain point; opening each base column separately
multiplies the out-of-domain count by `D`.

**L6 (One full-degree FRI mask).** Adapted from [HAK, Lemma 2]. Assume `ζ ∉ F`, `n > D`, and
`R_0, …, R_{D−1}` uniform in `F[X]_{<n}` and independent of everything else.

- (a) `(R_e(ζ))_e` is uniform in `E^D`, and given these values the `R_e` are independent and
  uniform on the polynomials of degree `< n` with those values at `ζ`.

Now fix `α ∉ F` and condition on `(R_e(ζ))_e`. In the protocol `α` is a function of these values
and of randomness independent of `R`, so this is the conditioning game G3 needs. Let
`R_α = Σ_e α^e·R_e`, `ρ_i = R_α(σ^i(ζ)) = Σ_e α^e·σ^i(R_e(ζ))`,
`δ_i = (ρ_0 − ρ_i) / (ζ − σ^i(ζ))`, and
`Δ = (ρ_0 − R_α) / (ζ − X) = Σ_e α^e·(R_e(ζ) − R_e(X)) / (ζ − X)`.

- (b) `Δ` is uniform on `A_Δ = {P ∈ E[X]_{<n−1} : P(σ^i(ζ)) = δ_i for 1 ≤ i < D}`.
- (c) Let `W ∈ E[X]_{<n−1}` be determined by `α` and by quantities independent of `R` (in the
  protocol, the DEEP quotients of the other columns), and fix `K`. Given `W`, the polynomial
  `B = W + α^K·Δ` is uniform on
  `A_B = {P ∈ E[X]_{<n−1} : P(σ^i(ζ)) = W(σ^i(ζ)) + α^K·δ_i for 1 ≤ i < D}`,
  which depends on `W` only through `W(σ^i(ζ))`, `1 ≤ i < D`.
- (d) For `x ∈ F`, `R_α(x) = ρ_0 − (ζ − x)·(B(x) − W(x)) / α^K`, and `(R_e(x))_e ∈ F^D` are the
  coordinates of `R_α(x)` in the basis `(α^e)`.

*Proof.* (a) L1 with `Y = conj(ζ)`, `|Y| = D ≤ n` and `Z = 1`, column by column; the conditional
statement is linearity. (b) `(R_e)_e ↦ Σ_e α^e·R_e` is an `F`-linear bijection
`F[X]_{<n}^D → E[X]_{<n}` because `(α^e)` is a basis (`D` prime, `α ∉ F`). Since
`R_e(σ^i(ζ)) = σ^i(R_e(ζ))`, L3(ii) shows that the values `R_e(ζ)` are the given ones exactly when
`R_α(σ^i(ζ)) = ρ_i` for every `i`. So `R_α` is uniform on
`{P ∈ E[X]_{<n} : P(σ^i(ζ)) = ρ_i for all i}`. `P ↦ (ρ_0 − P)/(ζ − X)` is an affine bijection from
`{P ∈ E[X]_{<n} : P(ζ) = ρ_0}` onto `E[X]_{<n−1}` with inverse `Δ ↦ ρ_0 − (ζ − X)·Δ`, and it maps
`P(σ^i(ζ)) = ρ_i` to `Δ(σ^i(ζ)) = δ_i`. (c) Given `α` and `(R_e(ζ))_e`, `R` is independent of `W`;
translate by `W` and scale by `α^K ≠ 0`. (d) Rearrange. ∎

Remarks. Plonky3 gives adjacent columns of one matrix at one point consecutive powers of `α`
(`two_adic_pcs.rs:832–861`, `889`), so
`R_0, …, R_{D−1}` enter `B` as `α^K·Δ`; C3 asks for that placement. `A_B` has `E`-dimension
`n − D`, and every FRI message is a function of `B`, so no count of siblings, final-polynomial
coefficients or fold arity enters. If `α ∈ F`, `R_α` lies in `F[X]_{<n}` and most of `B` is
unmasked (Appendix B, check C).

## 5. Theorem

**Theorem (draft).** Consider LeanZK as in §2 with `D = 5`, a single random oracle `RO: {0,1}^* →
{0,1}^{256}` (instantiated by padded Keccak-256), and

- **C1** every trace and aux base column has `r_T ≥ D·o + Q·k` with `0 ∈ K ⊆ O`, where `O ⊂ {0, …,
  n − 1}` is the set of rotations at which it is opened out of domain (`o = |O|`) and `K` is the
  set of row offsets at which the constraints read it, counting offset 0 (`k = |K|`; corollary of
  L4). (`K ⊆ O` lets S5 evaluate `q(σ^i(ζ))` from the out-of-domain openings; `0 ∈ O` lets S7
  compute `W(σ^i(ζ))`.) Plonky3 uni-stark at `0d803737` opens all main columns at `[ζ, gζ]` when
  any column is read at the next row and at `[ζ]` otherwise (`uni-stark/src/prover.rs:412–422`), so
  this is `r_T ≥ 2·(Q + D)` for AIRs that read the next row and `r_T ≥ Q + D` for AIRs that do not.
  The prototype always opens trace and aux at `[ζ, gζ]` (`lean.rs:305–307`), where an AIR that
  never reads the next row needs `r_T ≥ 2D + Q`;
- **C2** `r_q ≥ Q + D`;
- **C3** `R` as in L6, in `D` adjacent columns of the quotient matrix, opened only at `ζ`, and all
  committed matrices have height `n`, so FRI has one input;
- **C4** every leaf of every input tree carries 5 fresh uniform salt elements, and the random rows,
  `s_j` and `R` are fresh and uniform for each proof;
- **C5** the rows `R_T` of every trace and aux base column are uniform and independent of each other
  and of everything else, including the non-random rows of every column (so a real LogUp running-sum
  or multiplicity column must not depend on trace rows in `R_T`); the statement (AIR, `n`, public
  values, preprocessed columns) is public; nothing witness-dependent is released outside the proof;
- **C6** `r_T + 1 < n` for 2-row AIRs (`K ⊆ {0, 1}`; in general `r_T + k − 1 < n` when reading `k`
  consecutive rows so `|S| = r_T + k − 1 < n`), `r_q < n`, `n > D` and `c·M > deg q`.

Then the simulator `S` of §6 achieves advantage at most

```text
ε = 2·p^-(D−1) + (q_A + E[q_P] + N_in)·N_in·p^-5 + 4·(q_A + E[q_P])·2^-225
```

against every (possibly two-stage or adaptive) distinguisher making at most `q_A` oracle queries,
where `N_in = t·n·2^b` is the number of input-tree leaves and `E[q_P]` the expected number of
non-input-leaf oracle queries made producing the proof (commit-phase leaf hashing, Merkle
compression, challenger, grinding). The first term covers `ζ ∈ F` or `α ∈ F`; the second covers
salt guessing and salt collisions; the third covers 256-bit internal or pre-proof oracle collisions
along the quotient-tree spine and challenger flushes without domain separation.

## 6. Simulator

`S` gets the statement only. It keeps a table for `RO`, answers every query from it (lazily
sampling new entries, including any queries `A_1` makes before `S_prove` runs), and uses the same
table for its own challenger, Merkle and grinding computations.

- **S1** For every leaf of the trace LDE, sample a uniform 32-byte digest. Build the Merkle tree
  through `RO` and observe its commitment (`MerkleCap`, i.e. the root when `cap_height = 0`).
- **S2** Sample the lookup challenge honestly. Do S1 for the aux matrix. Sample `λ` honestly.
- **S3** Do S1 for the quotient matrix.
- **S4** Run the out-of-domain grind honestly and sample `ζ`. Abort if `ζ ∈ F`.
- **S5** For every trace and aux base column, sample its value at each out-of-domain point `g^j·ζ`
  (`j ∈ O`) uniform in `E`. Compute `q(σ^i(ζ))` for `0 ≤ i < D` by evaluating the polynomial
  identity `q(X) = C_λ(…)·Z_S(X)/Z_H(X)` at `X = σ^i(ζ)`: conjugate the base-column openings
  (`T(g^j·σ^i(ζ)) = σ^i(T(g^j·ζ))` since `g ∈ F`), recombine each extension aux column as
  `A(g^j·σ^i(ζ)) = Σ_e β_e·σ^i(A_e(g^j·ζ))` (L3(i)), evaluate public polynomials (preprocessed
  columns `P(g^j·σ^i(ζ))`, row selectors, `Z_S(σ^i(ζ))`, `Z_H(σ^i(ζ))`) at `σ^i(ζ)`, and leave the
  scalar challenges `λ`, lookup challenge, and public scalar values unconjugated (so in general
  `q(σ^i(ζ)) ≠ σ^i(q(ζ))`). For each `i`, sample chunk values `(v_{j,i})_{j<c}` uniform subject to
  `Σ_j σ^i(ζ)^{jM}·v_{j,i} = q(σ^i(ζ))`, and convert each chunk's `(v_{j,i})_i` into its `D`
  base-column openings with L3(i). Sample `(R_e(ζ))_e` uniform in `E^D`.
- **S6** Observe the openings, run the batching grind and sample `α`. Abort if `α ∈ F`.
- **S7** From the openings (and public preprocessed columns, if any) compute `W(σ^i(ζ))` and `δ_i`
  for `1 ≤ i < D`, where `W` is `B` without the `R` terms. Every denominator `g^j·ζ − σ^i(ζ)` is
  nonzero (`ζ ∉ F` and L2), and every numerator uses `f(σ^i(ζ)) = σ^i(f(ζ))` (available because
  `0 ∈ O` by C1, or `f` is public). Sample `B̃` uniform on `A_B`: take a uniform `P_0 ∈ E[X]_{<n−1}`
  and add the unique polynomial `E_0 ∈ E[X]_{<D−1}` matching `target_i − P_0(σ^i(ζ))` at the
  `D − 1` points `σ^1(ζ), …, σ^{D−1}(ζ)`. (Since `n > D` by C6, `E[X]_{<n−1} = V ⊕ E[X]_{<D−1}`
  where `V` vanishes at those `D − 1` points, so `P_0 + E_0` is exactly uniform on `A_B`.) Run the
  FRI commit phase on `B̃` honestly (commit-phase trees, round PoW, folding challenges), then the
  final polynomial, the query PoW and the query indices.
- **S8** For every trace and aux base column, sample `T(y)` uniform in `F` for every `y ∈ ∪_{j∈K}
  g^j·X_Q`, where `K` is the column's set of read offsets (corollary of L4), consistently on
  repeats (including `g`-shift collisions `x_{k'} = g^j·x_k`). For each `x ∈ X_Q`, compute `q(x)`
  from those values and public polynomials, sample chunk values `(q_j'(x))_{j<c}` uniform in `E^c`
  subject to `Σ_j x^{jM}·q_j'(x) = q(x)`, compute `W(x)` (including public preprocessed columns if
  any), set `R_α(x) = ρ_0 − (ζ − x)·(B̃(x) − W(x)) / α^K`, and take `(R_e(x))_e` as its coordinates
  in the basis `(α^e)`.
- **S9** For every distinct opened input leaf (query indices can repeat), sample a fresh 5-element
  salt. Abort if `row ‖ salt` is already in the table; otherwise program `RO(row ‖ salt)` to that
  leaf's digest from S1–S3. Read the Merkle paths off the S1–S3 trees, and the commit-phase openings
  off S7.
- **S10** Output the proof and keep answering `A_2`'s queries from the table.

## 7. Hybrid argument

Each game outputs a proof and an oracle for `A = (A_1, A_2)`.

- **G0 → G1 (leaf equivocation).** G1 is the real prover, except that input-tree leaf digests are
  uniform 256-bit strings, salts are sampled only when a leaf is opened, and `RO` is programmed at
  each opened leaf as in S9. All values are still computed from the real polynomials. Couple G0 and
  G1 by sampling all `N_in` salts `(salt_i)` independently and uniformly in `F^5` up front: in G1,
  `(salt_i)_{i=1}^{N_in}` is completely independent of `A_1`'s `q_{A,1}` pre-proof queries, all
  input rows `row_i`, all `q_P` non-input-leaf prover queries, and the opened leaf set `O`, while
  the unopened salts `(salt_i)_{i ∉ O}` are also independent of `A_2`'s entire view and `q_{A,2}`
  post-proof queries. G0 and G1 behave identically (and S9 does not abort) unless one of four bad
  events occurs:
  1. two leaves collide (`row_i ‖ salt_i = row_j ‖ salt_j` for `i < j`): at most
     `N_in·(N_in − 1)/2 · p^-5`;
  2. a pre-proof query of `A_1` hits some `row_i ‖ salt_i`: at most `q_{A,1}·N_in·p^-5`;
  3. a non-input-leaf prover query hits some `row_i ‖ salt_i`: conditioned on G1 up to S9, at most
     `q_P·N_in·p^-5`, so unconditionally at most `E[q_P]·N_in·p^-5`;
  4. a post-proof query of `A_2` hits an unopened `row_i ‖ salt_i` (`i ∉ O`): at most
     `q_{A,2}·N_in·p^-5`.
  Summing gives distance at most `(q_A + E[q_P] + N_in)·N_in·p^-5`.
- **G1 → G2 (abort events).** Abort if `ζ ∈ F` or `α ∈ F`. In G1, `quotient_commit` is built from
  independent uniform 256-bit leaf digests. Follow the chain of `RO` calls from a fixed leaf `d_0`
  up the quotient tree (`h = log2(n·2^b) − cap_height ≤ 24` levels for KoalaBear's two-adicity 24)
  through `ood_squeeze`, `ood_grind`, any extra rejection-sampling flushes for `ζ`,
  `batch_squeeze`, `batch_grind`, and any extra flushes for `α`. Before `ood_grind` and
  `batch_grind`, every candidate shares one fresh 256-bit prefix (`digest_ood` or `digest_batch`),
  so any candidate collides with the prior query table `T` (of size `≤ q_A + q_P`) with probability
  at most `|T|·2^-256` regardless of the number of grinding attempts. After a grind of `b_pow` bits
  (`2^{b_pow} < p < 2^{31}`, `serializing_challenger.rs:234`), the winning 256-bit digest still has
  `256 − b_pow ≥ 225` bits of min-entropy, and its 28 unused bytes are uniform and independent of
  the PoW check. Taking expectations over `|T|` along the `h + 3 ≤ 27` full-entropy calls and the
  at most 3 post-grind flushes (`batch_squeeze` plus any rejection-sampling reflushes, expected
  reflush count `< 2^-15`), the probability that any call in this chain hits an earlier `RO` query
  is at most `4·(q_A + E[q_P])·2^-225`. Conditioned on no such collision, `ζ` and `α` are exact
  uniform in `E` (`serializing_challenger.rs:141`), so `Pr[ζ ∈ F ∨ α ∈ F] ≤ 2·p^-4`. Total
  distance is at most `2·p^-4 + 4·(q_A + E[q_P])·2^-225`.
- **G2 → G3 (FRI codeword).** Replace `B` with `B̃` sampled uniform on `A_B` and set the opened
  `R_e(x_k)` by L6(d). Outside the unopened leaves, whose digests no longer depend on the rows after
  G1, `R` affects the view only through `(R_e(ζ))_e`, `B` and `(R_e(x_k))_e`. L6(a) gives
  `(R_e(ζ))_e`; `α` then depends on `R` only through those values, so L6(b)–(d) apply (with
  `α ∉ F`, `ζ ∉ F`, C3) and the joint distribution is unchanged. Because FRI runs honestly on `B`
  in G2 and on identically distributed `B̃` in G3 without programming commit-phase leaves, the
  commit-phase trees, siblings, final polynomial and query indices have the exact same joint
  distribution (whether commit-phase trees are salted or unsalted). Distance 0.
- **G3 → G4 (quotient chunks).** Replace the chunk openings at `ζ` and at `X_Q` with samples on the
  hyperplanes of L5, using the real `q`, and recompute `R_e(x_k)` from them by L6(d). The query
  points depend on the openings at `ζ` and on randomness independent of the masks (`B̃`, the
  commitments, the challenges), so the adaptive L5 with `Y = conj(ζ) ∪ X_Q` and C2 applies.
  Distance 0.
- **G4 → G5 (trace and aux).** Replace each trace and aux column's values on its set `Y` (corollary
  of L4) with uniform samples, and recompute `q` there and `R_e(x_k)` by L6(d). By the corollary of
  L4 (adaptive L1, C1, C5), together with `ζ ∉ F` and L2, the distribution is unchanged.
  Distance 0.

PoW witnesses (and the negligible event that grinding exhausts all `p` candidates) are the same
deterministic function of the transcript and `RO` in every game, so they contribute zero to the
distinguishing advantage. G5 uses no witness and is exactly `S`. Summing the distances gives `ε`. ∎

## 8. Tightness and corrections

**Tightness (sketches).** For C1, suppose one column is read at the next row by a constraint linear
in its next-row value, so `q(x_k)` and the opened row determine `T(g·x_k)`. If `r_T < 2·(Q + D)`
while the `2Q + 2D` points are distinct and number at most `n`, the revealed values satisfy a
nonzero linear relation that holds for every mask. Because evaluation of `F[X]_{<n}` onto `V_Y` is
onto, that combination is a nonconstant function of the non-random rows, so witnesses that differ
there can be told apart. This does not cover the general `D·o + Q·k` form. For C2, Appendix B shows
that the masks' image falls below the hyperplane dimension when `r_q < Q + D`; we have not exhibited
witnesses that the missing direction separates. `α ∈ F_p` breaks L6, but only with probability
`p^-4`.

**Corrections to LEANZK.md §3 (pre-correction text).**

| Earlier claim | Status | Correct statement |
|---|---|---|
| `r_T = 2·(Q + 2·ext)` is required; must not be reduced to `Q + 2·ext` | Wrong (the count it gave, `2Q + 2·ext`, was right) | `2·(Q + ext)` suffices and is needed in the worst case (sketch above); `Q + 2·ext` is indeed too small. The configured value is Plonky3's `check_hiding_budget` (`hiding_pcs.rs:71–84`), which counts every opening point including `gζ` on top of [HAK, eq. (17)]'s factor 2 for translates. Keep it as slack. |
| `k` rotations need `k·Q + 2·ext` | Wrong | `k·(Q + ext)`: each rotation adds `ext` disjoint conjugates (L2) |
| Bad event: `gζ` a conjugate of `ζ`; probability negligible in `≈ 2^155` | Wrong | Impossible since `5 ∤ p − 1`; the only event is `ζ ∈ F_p`, probability `p^-4 ≈ 2^-124` |
| `r_q ≥ Q + ext` | Confirmed | L5 |
| `α ∉ F_p`, failure probability `2^-124` | Confirmed | Plus C3: adjacent columns, opened only at `ζ`, one FRI input |
| `5 + Q + L + Q·Σ_r (a_r − 1) ≤ n` | Not needed | L6 masks all of `B`; only `n > ext` |
| Coefficient counting does not show FRI openings and final polynomial jointly hiding | Addressed in this draft | L6 and game G3 |
| 155-bit salts as in `HidingFriPcs` | Sufficient classically | Second term of `ε`; QROM caveat in §11.3 |
| Telescoping split cited as ePrint 2024/1037 §4.2 | Wrong section | §4.1 (canonical decomposition, randomization from [GWC19]); §4.2 is the Lagrange decomposition used by `HidingFriPcs` (`hiding_pcs.rs:544`) |

The configured `r_q = 2·(Q + ext)` is twice the minimum. Lowering it would only move the split
point `M`; for Experiment 12's picks the chunk count `c = d` is the same either way.

## 9. Concrete parameters for Experiment 12 (computed)

Computed from the archived `research/lean-zk/results/gas.json` (tag `research-archive-exp12`).
Not measurements.

| Design | Profile | Pick | `log n` | `b` | `Q` | `t` | `r_T` configured / minimum | `r_q` configured / minimum |
|---|---|---|---:|---:|---:|---:|---:|---:|
| `keccak-air-reshaped` | 100 | gas-cheapest | 15 | 7 | 22 | 3 | 64 / 54 | 54 / 27 |
| `keccak-air-reshaped` | 128 | gas-cheapest | 15 | 7 | 30 | 3 | 80 / 70 | 70 / 35 |
| `keccak-air-reshaped` | 100 | smallest proof | 14 | 8 | 19 | 3 | 58 / 48 | 48 / 24 |
| `keccak-air-reshaped` | 128 | smallest proof | 14 | 8 | 26 | 3 | 72 / 62 | 62 / 31 |
| `zisk-narrow` | 100 | gas-cheapest | 15 | 7 | 22 | 3 | 64 / 54 | 54 / 27 |
| `zisk-narrow` | 128 | gas-cheapest | 15 | 7 | 30 | 3 | 80 / 70 | 70 / 35 |
| `zisk-narrow` | 100 | smallest proof | 14 | 8 | 20 | 3 | 60 / 50 | 50 / 25 |
| `zisk-narrow` | 128 | smallest proof | 14 | 8 | 27 | 3 | 74 / 64 | 64 / 32 |
| `state-floor` | 100 | gas-cheapest | 15 | 8 | 19 | 2 | 58 / 48 | 48 / 24 |
| `state-floor` | 128 | gas-cheapest | 15 | 8 | 26 | 2 | 72 / 62 | 62 / 31 |
| `state-floor` | 100 | smallest proof | 14 | 9 | 17 | 2 | 54 / 44 | 44 / 22 |
| `state-floor` | 128 | smallest proof | 14 | 9 | 24 | 2 | 68 / 58 | 58 / 29 |

`N_in` is `3·2^22` or `2^24` for every pick, and `E[q_P]` is about `2^27` (grinding dominates).
Then `2·p^-4 ≈ 2^-122.95`, `4·(q_A + E[q_P])·2^-225 ≈ 2^-159` at `q_A = 2^64`, and `log2 ε` is
`−67.4` to `−66.9` at `q_A = 2^64` and `−51.4` to `−50.9` at `q_A = 2^80`.

## 10. Comparison with `HidingFriPcs` and the literature

**[HAK] Haböck and Al Kindi**, *A note on adding zero-knowledge to STARK*, ePrint 2024/1037 (PDF
dated 20 February 2025). It proves perfect honest-verifier zero knowledge of the underlying IOPs,
not of the compiled argument. The parts used here:

- §2, Protocol 1 and eq. (1): extension-field queries each count `e` base-field evaluations. Lemma 1
  (extension field evaluation) is the template for L1. Lemma 2 (decoupling) shows that a uniform
  mask polynomial added to the FRI batch makes the batch independent of the witness polynomials; L6
  adapts it to a mask that is opened at `ζ` and committed as base columns. Theorem 4.
- Footnote 3 to §2: with on-domain randomization, as LeanZK uses, the authors could not prove FRI
  openings hiding without a mask polynomial. LeanZK keeps the mask, so the question does not arise.
- §3, eq. (3), Lemma 3, Theorem 6: the FFT-type decomposition, which needs `h ≥ 2·d·(e·n_F + n_D) +
  n_D`. LeanZK does not use it.
- §4.1, eqs. (7)–(10), Lemma 4, Theorem 7: the canonical decomposition with the telescoping
  randomization from [GWC19]. LeanZK's quotient is this construction, with on-domain trace
  randomization in place of `w + v_H·r`. Eq. (10), `h ≥ 2·(e·n_F + n_D)`, is C1 with `n_F = 1`. Eq.
  (9), `h_p ≥ n_F + n_D`, becomes `Q + D` under per-base-column openings (L5).
- §4.2, eqs. (11)–(17), Lemma 5, Theorem 8: the Lagrange decomposition, used by `HidingFriPcs`.
- Appendix A: incompleteness of permutation and lookup arguments leaks that the challenge avoids the
  witness values (§11.2).
- §1 and footnote 2 report gaps in the zero-knowledge treatment of several codebases, since fixed
  and none exploitable. This is one reason to have the LeanZK argument reviewed.

**`HidingFriPcs`** (`p3-fri/src/hiding_pcs.rs`). It interleaves `n` random rows into every
committed matrix, doubling its height, and appends at least `D` random codewords per matrix
(`270–276`, `350`); commits a separate randomizer of width `num_random_codewords + D` and height
`2n` (`757–771`); randomizes the quotient chunks as `q_i' = q_i + v_{H_i}·t_i` (`544`, [HAK §4.2]);
and requires every tree, including FRI's, to be hiding (`157`). Its budget check
`N ≥ 2·(num_queries + D·number_of_opening_points)` cites [HAK §4.2] and, as its documentation says,
counts translated points conservatively (`71–84`). We found no proof of the compiled argument in
Plonky3. Game G1 applies to it unchanged, with its own `N_in` (more trees, twice the domain), so
its `ε` has the same form. We have not checked its construction further.

| | [HAK] §4.1 | `HidingFriPcs` | LeanZK |
|---|---|---|---|
| Trace randomization | off-domain, `w + v_H·r` | `n` random rows interleaved, degree `< 2n` | `r_T` random rows, degree `< n` |
| Quotient split | canonical, telescoping | Lagrange, `v_{H_i}·t_i` | canonical, telescoping |
| FRI mask | one `E`-polynomial added to the batch, not opened | `≥ D` random codewords per matrix plus a randomizer commitment | `D` base columns in the quotient matrix, opened at `ζ` |
| Compiled argument | not treated | salts on every tree | salts on input trees (game G1); FRI tree salts not used by this proof (open, §12) |

**Other references.** Status records what we checked for this draft.

| Reference | Relevance | Checked |
|---|---|---|
| [BCS16] Ben-Sasson, Chiesa, Spooner, *Interactive Oracle Proofs*, TCC 2016-B, ePrint 2016/116 | IOP-to-argument compiler in the ROM; salted Merkle leaves for hiding (cited by `hiding_mmcs.rs:24` as its §3) | abstract only |
| [Aurora] Ben-Sasson, Chiesa, Riabzev, Spooner, Virza, Ward, EUROCRYPT 2019, ePrint 2018/828 | origin of the masking used in [HAK §2] ("[BSCR+19]" there) | via [HAK] |
| [BBHR18] Ben-Sasson, Bentov, Horesh, Riabzev, ePrint 2018/046 | zk-STARK; claims zero knowledge | abstract only |
| [ethSTARK] StarkWare, ePrint 2021/582 | the abstract does not mention zero knowledge | abstract only |
| [GWC19] Gabizon, Williamson, Ciobotaru, PLONK, ePrint 2019/953 | telescoping randomization of a canonical split, per [HAK §4.1] | via [HAK] |
| [CMS19] Chiesa, Manohar, Spooner, TCC 2019, ePrint 2019/834 | BCS in the QROM; whether its zero-knowledge statement covers compiled IOPs is not established here | abstract only |
| [GHHM21] Grilo, Hövelmanns, Hülsing, Majenz, ASIACRYPT 2021, ePrint 2020/1361 | adaptive reprogramming in the QROM (§11.3) | abstract only |
| [U15] Unruh, J. ACM 2015; [AHU19] Ambainis, Hamburg, Unruh, CRYPTO 2019 | one-way-to-hiding lemmas (§11.3) | not checked |
| [CY24] Chiesa, Yogev, *Building Cryptographic Proofs from Hash Functions* | zero knowledge in the ROM | not checked |

## 11. Assumptions and caveats

**11.1 Prover randomness.** The statistical theorem (C4–C5) assumes truly uniform, independent
masks, `R`, and salts. The archived prototype instead draws all trace masks, quotient masks, `R`
and salts from `rand` 0.10 `StdRng` seeded with one 32-byte OS seed (`lean.rs:187`). Against an
unbounded distinguisher, that prototype is **not** statistically zero knowledge (there are at most
`2^256` possible mask matrices, so one opened trace row of 10+ columns distinguishes two witnesses
with zero oracle queries); its zero-knowledge guarantee is computational with respect to `StdRng`.
Seeds must be unpredictable and never reused, as `hiding_pcs.rs:59–69` also requires.

**11.2 Production lookups.** The prototype's aux columns are uniform stand-ins. A real LogUp
argument must keep the rows `R_T` of every aux column uniform; the constraints skip `S`, so the
prover may set them freely. Boundary and grand-sum checks move to enforced rows (LEANZK.md §2). No
lookup terminal may be revealed: `p3-batch-stark` proofs carry `lookup_terminals`, which are
witness-dependent sums, so multi-table proofs need separate treatment. As in [HAK, Appendix A], an
honest prover fails when a lookup denominator vanishes. That probability, at most
`n·m·p^-5` per challenge for `m` denominators per row, must be added to `ε`.

**11.3 Quantum random oracles.** The salt term `q_A·N_in·p^-5` is a classical bound. In the QROM
the two places where `S` deviates, fresh digests for unopened leaves and reprogramming at opened
leaves, fall under one-way-to-hiding [U15, AHU19] and adaptive-reprogramming [GHHM21] bounds that
grow like `q_A·sqrt(N_in·p^-5)` (constants not derived here). That reaches 1 near `q_A ≈ 2^65.7`
for `N_in ≈ 2^23.6`. So this draft gives no meaningful zero-knowledge statement against an adversary
with about `2^64` quantum oracle queries, which matters for a proof that must stay private after
large quantum computers exist. The same holds for `HidingFriPcs` with 155-bit salts. Options:

- **Larger salts.** 9 elements (279 bits) per input leaf give about
  `q_A·sqrt(N_in·p^-9) ≈ 2^-63.6` at `q_A = 2^64`. The cost is 16 bytes per opened input leaf,
  about `t·Q·16 B ≈ 1.1 KB`, roughly 1.2% of the 86 KB reference proof (projection, not measured).
  It changes the verifier's layout, so it is a `src/` change with the usual review bar.
- **Mask entropy.** Unopened leaves also contain mask-dependent values that keep entropy when `r_T`
  and `r_q` exceed their minima, as the configured values do. Crediting it rigorously is open (§12).

**11.4 Oracle instantiation.** The theorem models leaves, binary Merkle compression, and the
Fiat–Shamir challenger as one random oracle `RO: {0,1}^* → {0,1}^{256}` without domain separation,
which standard padded Keccak-256 (`prover/src/main.rs` and `src/`) instantiates. The proof
tolerates no domain separation because programmed points carry fresh 155-bit salts (bounded in
G0 → G1) and internal/pre-proof collisions along the challenger spine are bounded explicitly in
G1 → G2 (`4·(q_A + E[q_P])·2^-225`).

Experiment 12's archived prototype instead uses Plonky3's `PaddingFreeSponge<KeccakF, 25, 17, 4>`
for leaves and compression (`stark.rs:37–39`). That sponge is an **overwrite-mode** sponge
(`p3-symmetric/src/sponge.rs:199–231`), not a zero-padded XOR sponge: on multi-block inputs
(`> 17` `u64` words = `> 34` base-field elements, which includes `keccak-air-reshaped` and
`zisk-narrow` trace leaves), the final partial block leaves the unoverwritten rate words holding
the previous `KeccakF` permutation output rather than zeros. It therefore cannot be modeled as a
variable-length random oracle (or as a zero-padded random oracle). Analyzing the prototype's
`PaddingFreeSponge` directly requires the ideal-permutation model for `KeccakF` (where the
5-element salt still lies in the final absorbed block before the last permutation call, giving the
same `p^-5` leaf-guessing term plus `2^-256` inverse-query and `2^-512` capacity terms). Production
padded Keccak-256 avoids this gap entirely.

**11.5 Masks are single-use.** Reusing masks across two proofs adds a second `ζ` and its conjugates
and breaks C1 and C2.

## 12. Open questions for external reviewers

1. **Simulator style.** `S` programs `RO` only at opened leaves and computes every challenge
   honestly. Is this complete for the definition reviewers expect for BCS-style arguments, with
   Keccak used without domain separation?
2. **QROM.** A rigorous bound with constants, and whether to enlarge salts or credit mask entropy.
3. **Tighter C1.** The real next-row leak is one `E`-relation per query across all columns, while
   the proof reveals every column's next-row value. A tighter count would lower `r_T` only by rows,
   so it matters little for cost.
4. **FRI commit-phase salts.** In G2 → G3, `B̃` has the exact same distribution as `B` before FRI
   starts and commit-phase leaves are never programmed, so the proof already holds with unsalted
   FRI commit-phase trees. Please confirm before considering any layout change (dropping them would
   change the verifier layout).
5. **Several FRI inputs.** Whether one mask per distinct height suffices when lower-height inputs
   are rolled in at later FRI rounds.
6. **Production lookups and multi-table proofs** (§11.2).
7. **Next row per column** (LEANZK.md §6.1): opening `gζ` only for columns read there. C1 then holds
   per column, and `r_T` is set by the columns read at the next row.
8. **Public data.** The statement, public values and preprocessed columns are assumed public;
   private preprocessed data would need its own masks.

## Appendix A. Code references

Plonky3 at `0d803737b681774186cd283b1fd2d8e493655c82` (the pin in `prover/Cargo.toml`):

| File | Lines | What |
|---|---|---|
| `uni-stark/src/prover.rs` | 239, 283, 330, 351, 368 | trace commit, constraint challenge, quotient flattened to base columns, quotient commit, randomizer commit (`HidingFriPcs` only) |
| `uni-stark/src/prover.rs` | 404–423 | out-of-domain phase, `ζ_next`, opening points (`[ζ, ζ_next]` only if a main column is read at the next row), quotient chunks at `ζ` |
| `fri/src/two_adic_pcs.rs` | 579, 761, 778, 832–861, 879, 889, 898 | `open`, opened values observed, batching phase, powers of `α` offset per matrix and point, accumulation of reduced openings, offset advance, FRI input |
| `fri/src/prover.rs` | 187, 280, 293, 296, 331, 409, 439 | query phase, round 0 = batched polynomial, commit, round challenge, final polynomial, siblings, input openings |
| `fri/src/verifier.rs` | 837, 1052 | final polynomial evaluation, reconstructed value inserted into round 0 |
| `merkle-tree/src/hiding_mmcs.rs` | 24, 176–177, 193 | BCS16 citation, salts appended to rows, salts revealed with openings |
| `challenger/src/serializing_challenger.rs` | 141, 229 | rejection sampling of field elements, grinding |
| `fri/src/hiding_pcs.rs` | 59–84, 157, 270–276, 350, 544, 757–771 | hiding requirements and budget, hiding FRI MMCS, interleaved random rows and codewords, quotient randomization, randomizer |

LeanZK prototype, `research/lean-zk/prover/src/lean.rs` at tag `research-archive-exp12`: 68–69
(`r_T`, `r_q`), 72–74 (quotient degree, chunk count), 106 (FRI MMCS), 187 (prover RNG), 196–200
(random rows), 207 (aux stand-in), 261–291 (telescoping masks and `R`), 302–309 (grinding, `ζ`,
opening points), 380 (quotient recomposition), 406 (`q·Z_S(ζ)^-1`).

## Appendix B. Toy-field rank check

A short Python script checks C1, C2 and the role of `α ∉ F_p` by computing ranks of the
`F_p`-linear maps from mask randomness to revealed coordinates. Field `p = 97`
(`p − 1 = 2^5·3`, so `5 ∤ p − 1` as for KoalaBear), `D = 5` with a random irreducible quintic,
`n = 16`, blowup 2, `Q'` distinct query points.

| Check | Map | Result |
|---|---|---|
| A. trace mask | `P ↦ Z_T·P` at `ζ`, `gζ` (in `E`) and at query points and their `g`-shifts | full rank exactly when `r_T` reaches the number of revealed coordinates, `2D` plus the distinct query points and shifts (`2Q' + 2D` without collisions); `Q' = 1, 2` tested on both sides, `Q' = 3` only below (`n = 16` caps `r_T`) |
| B. quotient masks | `(s_j) ↦` base-column openings at `ζ` and at query points | rank equals the hyperplane dimension `(c − 1)·D·(D + Q')` exactly when `r_q ≥ Q' + D` (`c = 2, 3`) |
| C. FRI mask | `(R_e) ↦ (R_e(ζ))_e` and the `R`-part of `B` on the whole LDE domain | rank `80/80` for `α ∉ F_p`; `36/80` for `α ∈ F_p` |

The script runs in about 2 s and is kept with the Experiment 12 research code (branch
`research/exp12-leanzk-hvzk`, `research/lean-zk/hvzk_toy_rank.py`).
