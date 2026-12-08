import ArkLib.Data.CodingTheory.SubspaceDesign
import ArkLib.Data.CodingTheory.ProximityGap.CapacityBounds.SubspaceDesign

/-! Experiment 19, Corollary 2: mutual correlated agreement along affine lines, up to the
subspace-design radius, for folded Reed–Solomon codes over a cyclic domain `i ↦ γ ^ (s * i)` with
`orderOf γ = s * n` (for example a two-adic subgroup of KoalaBear), with challenges in any finite
field containing `γ` (for example `KoalaBear⁵`). -/

open CodingTheory CoreDefinitions ProximityGap

theorem exp19_frsCode_cyclic_mcaError_le
    {F : Type} [Field F] [Fintype F] [SampleableType F]
    (γ : F) (s n k : ℕ) (hγ : orderOf γ = s * n) (hs : 0 < s) (hn : 0 < n)
    (t : ℕ) (ht : 0 < t) :
    let C := ReedSolomon.Folded.frsCode (cyclicDomain γ s n hγ hs) k s γ
    let τ : ℕ → ℝ := fun r ↦
      if r ∈ Finset.Icc 1 s then
        (s * (LinearCode.alphabetRate C : ℝ) - 1 / Fintype.card (Fin n)) / (s - r + 1)
      else 1
    mcaError (AffineLineGenerator F) C (1 - τ (2 * t) - 3 / (2 * t)) ≤
      ENNReal.ofReal (((t : ℝ) * Fintype.card (Fin n) + 4 * t ^ 3) / Fintype.card F) := by
  intro C τ
  exact subspace_design_mcaError_le s τ C (isSubspaceDesign_frsCode_cyclic γ s n k hγ hs hn) t ht

#print axioms exp19_frsCode_cyclic_mcaError_le
