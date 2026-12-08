# Lean: folded Wronskian and FRS subspace designs without a generator

`arklib-injon.patch` applies to [ArkLib](https://github.com/Verified-zkEVM/ArkLib) at commit
`30b8a9bbe53b192bede1b8e1a2940512073ffa4b` (Lean `v4.36.0`, Mathlib `fc4f59e5`). It
formalizes Lemma 1 and Corollary 1 of
[`docs/CAPACITY_PROXIMITY.md`](../../../docs/CAPACITY_PROXIMITY.md) §3. `Exp19Mca.lean`
composes them with ArkLib's MCA theorem to give Corollary 2.

**Status: machine-checked.**
- `lake build ArkLib.Data.CodingTheory.SubspaceDesign` and
  `lake build ArkLib.Data.CodingTheory.ProximityGap.CapacityBounds.SubspaceDesign` complete with
  the patch applied, with no errors and no warnings in the patched files.
- `check_axioms.lean` and `Exp19Mca.lean` print only `propext`, `Classical.choice` and
  `Quot.sound` for every theorem below.

What is checked is these statements over ArkLib's definitions (`frsCode`, `IsSubspaceDesign`,
`mcaError`). Whether those definitions match a given protocol is a separate review question.

Statements added:

- `ArkLib/Data/Polynomial/FoldedWronskian.lean`
  - `Polynomial.foldedWronskian_ne_zero_of_linearIndependent_of_injOn` (Lemma 1). Over any field,
    if `ω ^ a` (`a < k`) are pairwise distinct, linearly independent polynomials of degree `< k`
    have a nonzero `ω`-folded Wronskian. ArkLib's `foldedWronskian_ne_zero_of_linearIndependent`
    needs a finite field and `orderOf ω = |F| − 1`.
  - Helpers:
    - `foldedWronskian_linearComb`: base change multiplies the Wronskian by `det U`;
    - `coeff_prod_sum_of_natDegree_le`;
    - `coeff_det_of_natDegree_le`: the top coefficient of a determinant with column degree bounds;
    - `det_scaled_vandermonde_ne_zero`;
    - `foldedWronskian_ne_zero_of_pow_natDegree_injective`: for distinct `ω ^ deg`.
- `ArkLib/Data/CodingTheory/SubspaceDesign.lean`
  - `CodingTheory.isSubspaceDesign_frsCode_sub_one_of_orderOf`: ArkLib's
    `isSubspaceDesign_frsCode_sub_one` with `orderOf ω = |F| − 1` replaced by `ω ≠ 0` and
    `s · n ≤ orderOf ω`, and with no finiteness of `F`. The proof is ArkLib's, with the one
    nonvanishing step replaced.
  - `CodingTheory.cyclicDomain`, `CodingTheory.admissible_cyclicDomain` and
    `CodingTheory.isSubspaceDesign_frsCode_cyclic` (Corollary 1). Folded RS over the domain
    `i ↦ γ^{s·i}` (`i < n`) with `orderOf γ = s · n` is a subspace design with ArkLib's profile
    `τ r = (s·ρ − 1/n)/(s − r + 1)`. A two-adic subgroup of KoalaBear is an example.
- `Exp19Mca.lean`
  - `exp19_frsCode_cyclic_mcaError_le` (Corollary 2). For that code over any finite field `F`
    containing `γ` (for example `KoalaBear⁵`), and every `t ≥ 1`, it gives
    `mcaError (AffineLineGenerator F) C (1 − τ(2t) − 3/(2t)) ≤ (t·n + 4t³)/|F|`.

Reproduce, in a container (about 13 GB with the Mathlib cache):

```bash
git clone https://github.com/Verified-zkEVM/ArkLib && cd ArkLib
git checkout 30b8a9bbe53b
git apply ../arklib-injon.patch
lake exe cache get
lake build ArkLib.Data.CodingTheory.SubspaceDesign ArkLib.Data.CodingTheory.ProximityGap.CapacityBounds.SubspaceDesign
lake env lean ../check_axioms.lean
lake env lean ../Exp19Mca.lean
```

The patch keeps ArkLib's Apache-2.0 header on both files.
