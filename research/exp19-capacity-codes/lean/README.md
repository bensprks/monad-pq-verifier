# Lean patch: folded Wronskian and FRS subspace designs without a generator

`arklib-injon.patch` applies to [ArkLib](https://github.com/Verified-zkEVM/ArkLib) at commit
`30b8a9bbe53b` (Lean `v4.36.0`, Mathlib `fc4f59e5`). It formalizes Lemma 1 and Corollary 1 of
[`docs/CAPACITY_PROXIMITY.md`](../../../docs/CAPACITY_PROXIMITY.md) §3.

**Status: not compiled.** Until it builds and `check_axioms.lean` prints only `propext`,
`Classical.choice` and `Quot.sound`, nothing in it counts as machine-checked.

Statements added:

- `ArkLib/Data/Polynomial/FoldedWronskian.lean`
  - `Polynomial.foldedWronskian_ne_zero_of_linearIndependent_of_injOn`: over any field, if
    `ω ^ a` (`a < k`) are pairwise distinct, linearly independent polynomials of degree `< k`
    have a nonzero `ω`-folded Wronskian. ArkLib's `foldedWronskian_ne_zero_of_linearIndependent`
    needs a finite field and `orderOf ω = |F| − 1`.
  - Helpers: `foldedWronskian_linearComb` (base change multiplies by `det U`),
    `coeff_prod_sum_of_natDegree_le`, `coeff_det_of_natDegree_le` (top coefficient of a
    determinant with column degree bounds), `det_scaled_vandermonde_ne_zero`, and
    `foldedWronskian_ne_zero_of_pow_natDegree_injective` (distinct `ω ^ deg`).
- `ArkLib/Data/CodingTheory/SubspaceDesign.lean`
  - `CodingTheory.isSubspaceDesign_frsCode_sub_one_of_orderOf`: ArkLib's
    `isSubspaceDesign_frsCode_sub_one` with `orderOf ω = |F| − 1` replaced by `ω ≠ 0` and
    `s · n ≤ orderOf ω`, and no finiteness of `F`. The proof is ArkLib's, with the one
    nonvanishing step replaced.
  - `CodingTheory.cyclicDomain`, `CodingTheory.admissible_cyclicDomain` and
    `CodingTheory.isSubspaceDesign_frsCode_cyclic`: folded RS over the domain `i ↦ γ^{s·i}`
    (`i < n`) with `orderOf γ = s · n`, for example a two-adic subgroup of KoalaBear, is a
    subspace design with ArkLib's profile `τ r = (s·ρ − 1/n)/(s − r + 1)`.

Downstream, ArkLib's `subspace_design_mcaError_le` turns any `IsSubspaceDesign` code into the
[GG25] Thm 4.8 MCA bound, so a compiled patch makes Corollary 2 of the note machine-checked for
two-adic folded RS codes.

Check, in a container with network access for the Mathlib cache:

```bash
git clone https://github.com/Verified-zkEVM/ArkLib && cd ArkLib
git checkout 30b8a9bbe53b
git apply ../arklib-injon.patch
lake exe cache get
lake build ArkLib.Data.CodingTheory.SubspaceDesign
lake env lean ../check_axioms.lean
```

The patch keeps ArkLib's Apache-2.0 header on both files.
