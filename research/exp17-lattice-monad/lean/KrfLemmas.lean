import Mathlib

/-!
# KRF soundness lemmas (Experiment 17)

Machine-checked versions of the counting argument in `KRF.md` §2:

* `kron_ne_zero`, `eval_two_pow_ne_zero` (Lemma 1): a nonzero integer polynomial whose coefficients
  are all below `2^k` in absolute value does not vanish at `X = 2^k`. (`KRF.md` assumes the stronger
  bound `2^(k-1)`; `2^k` suffices for the zero test.)
* `card_large_prime_factors` (Lemma 2): a nonzero integer `V` with `|V| < 2^B` has fewer than
  `B / 255` distinct prime factors `≥ 2^255`, i.e. `255 · #S < B`.
* `prothP_injective`: the transcript-to-prime map `(h, off) ↦ (2^127 + h·2^10 + 2·off + 1)·2^128 + 1`
  is injective on `h < 2^117`, `off < 512`.
* `card_bad_transcripts` (Theorem): the number of transcript values `h < 2^117` for which some
  offset yields a prime dividing `V` is below `B / 255`. With `h` uniform this bounds the
  acceptance probability of a false relation by `(B / 255) / 2^117`.

The probability step (uniform `h` from a random oracle) and Proth's theorem itself are not
formalized here.
-/

namespace KRF

/-- `kron k [c₀, c₁, …] = c₀ + 2^k · (c₁ + 2^k · (…))`: the polynomial with these coefficients
evaluated at `X = 2^k`. -/
def kron (k : ℕ) : List ℤ → ℤ
  | [] => 0
  | c :: cs => c + 2 ^ k * kron k cs

/-- The step shared by both forms of Lemma 1: `c + 2^k · e ≠ 0` when `e ≠ 0` and `|c| < 2^k`. -/
theorem add_two_pow_mul_ne_zero (k : ℕ) (c e : ℤ) (hc : |c| < 2 ^ k) (he : e ≠ 0) :
    c + 2 ^ k * e ≠ 0 := by
  intro hsum
  have h1 : (1 : ℤ) ≤ |e| := Int.one_le_abs he
  have hpos : (0 : ℤ) < 2 ^ k := pow_pos (by norm_num) k
  have h2 : (2 : ℤ) ^ k ≤ |2 ^ k * e| := by
    rw [abs_mul, abs_of_pos hpos]
    nlinarith
  have h3 : 2 ^ k * e = -c := by linarith
  rw [h3, abs_neg] at h2
  linarith

/-- Lemma 1, list form. -/
theorem kron_ne_zero (k : ℕ) :
    ∀ l : List ℤ, (∀ c ∈ l, |c| < 2 ^ k) → (∃ c ∈ l, c ≠ 0) → kron k l ≠ 0
  | [], _, ⟨_, hc, _⟩ => by simp at hc
  | c :: cs, hb, ⟨c', hc', hc'0⟩ => by
    simp only [kron]
    have hbc : |c| < 2 ^ k := hb c (by simp)
    have hbcs : ∀ x ∈ cs, |x| < 2 ^ k := fun x hx => hb x (by simp [hx])
    by_cases h : kron k cs = 0
    · rw [h, mul_zero, add_zero]
      rcases List.mem_cons.mp hc' with rfl | hmem
      · exact hc'0
      · exact absurd h (kron_ne_zero k cs hbcs ⟨c', hmem, hc'0⟩)
    · exact add_two_pow_mul_ne_zero k c _ hbc h

open Polynomial in
/-- Lemma 1, polynomial form: a nonzero `p : ℤ[X]` with `|coeff i| < 2^k` for all `i` satisfies
`p(2^k) ≠ 0`. -/
theorem eval_two_pow_ne_zero (k : ℕ) (p : ℤ[X]) (hp : p ≠ 0) (hb : ∀ i, |p.coeff i| < 2 ^ k) :
    p.eval (2 ^ k) ≠ 0 := by
  obtain ⟨n, hn⟩ : ∃ n, p.natDegree = n := ⟨_, rfl⟩
  induction n generalizing p with
  | zero =>
    rw [eq_C_of_natDegree_eq_zero hn, eval_C]
    intro h0
    apply hp
    rw [eq_C_of_natDegree_eq_zero hn, h0, C_0]
  | succ n ih =>
    have hq0 : p.divX ≠ 0 := by
      intro h
      have hc := congrArg natDegree (divX_eq_zero_iff.mp h)
      rw [natDegree_C] at hc
      omega
    have hqdeg : p.divX.natDegree = n := by
      rw [natDegree_divX_eq_natDegree_tsub_one, hn]
      simp
    have hqb : ∀ i, |p.divX.coeff i| < 2 ^ k := fun i => by
      rw [coeff_divX]
      exact hb _
    have hq := ih p.divX hq0 hqb hqdeg
    rw [← divX_mul_X_add p, eval_add, eval_mul, eval_X, eval_C, add_comm, mul_comm]
    exact add_two_pow_mul_ne_zero k _ _ (hb 0) hq

/-- Lemma 2: a nonzero integer below `2^B` in absolute value has fewer than `B / 255` distinct
prime factors that are at least `2^255`. -/
theorem card_large_prime_factors (V : ℤ) (B : ℕ) (hV : V ≠ 0) (hB : V.natAbs < 2 ^ B)
    (S : Finset ℕ) (hS : ∀ p ∈ S, p.Prime ∧ 2 ^ 255 ≤ p ∧ (p : ℤ) ∣ V) : 255 * S.card < B := by
  have hdvd : (∏ p ∈ S, p) ∣ V.natAbs :=
    Finset.prod_primes_dvd V.natAbs (fun p hp => Nat.prime_iff.mp (hS p hp).1)
      (fun p hp => Int.ofNat_dvd_left.mp (hS p hp).2.2)
  have hle : ∏ p ∈ S, p ≤ V.natAbs := Nat.le_of_dvd (Int.natAbs_pos.mpr hV) hdvd
  have hlow : (2 ^ 255) ^ S.card ≤ ∏ p ∈ S, p := Finset.pow_card_le_prod S id _ (fun p hp => (hS p hp).2.1)
  have hlt : 2 ^ (255 * S.card) < 2 ^ B := by
    rw [pow_mul]
    exact lt_of_le_of_lt (hlow.trans hle) hB
  by_contra hcon
  have : 2 ^ B ≤ 2 ^ (255 * S.card) := Nat.pow_le_pow_right (by norm_num) (by omega)
  omega

/-- The transcript-to-prime map of `KRF.md` §2 (`h` = top 117 bits of the transcript hash). -/
def prothP (h off : ℕ) : ℕ := (2 ^ 127 + h * 2 ^ 10 + 2 * off + 1) * 2 ^ 128 + 1

theorem prothP_ge (h off : ℕ) : 2 ^ 255 ≤ prothP h off := by
  unfold prothP
  have hsplit : (2 : ℕ) ^ 255 = 2 ^ 127 * 2 ^ 128 := by rw [← pow_add]
  rw [hsplit]
  generalize (2 : ℕ) ^ 127 = A
  generalize (2 : ℕ) ^ 128 = M
  have hA : A ≤ A + h * 2 ^ 10 + 2 * off + 1 := by omega
  exact (Nat.mul_le_mul_right M hA).trans (Nat.le_succ _)

theorem prothP_injective {h₁ o₁ h₂ o₂ : ℕ} (ho₁ : o₁ < 512) (ho₂ : o₂ < 512)
    (e : prothP h₁ o₁ = prothP h₂ o₂) : h₁ = h₂ ∧ o₁ = o₂ := by
  unfold prothP at e
  have hM : (0 : ℕ) < 2 ^ 128 := pow_pos (by norm_num) 128
  have e1 := Nat.eq_of_mul_eq_mul_right hM (Nat.add_right_cancel e)
  generalize (2 : ℕ) ^ 127 = A at e1
  have h10 : (2 : ℕ) ^ 10 = 1024 := by norm_num
  rw [h10] at e1
  omega

/-- Theorem (one query): fewer than `B / 255` transcript values `h` admit an offset whose Proth
prime divides the nonzero value `V = D(2^k)`. -/
theorem card_bad_transcripts (V : ℤ) (B : ℕ) (hV : V ≠ 0) (hB : V.natAbs < 2 ^ B)
    (bad : Finset ℕ)
    (hbad : ∀ h ∈ bad, ∃ off < 512, (prothP h off).Prime ∧ (prothP h off : ℤ) ∣ V) :
    255 * bad.card < B := by
  classical
  choose! off hoff hprime hdvd using hbad
  let f : ℕ → ℕ := fun h => prothP h (off h)
  have hinj : Set.InjOn f bad := by
    intro a ha b hb hab
    exact (prothP_injective (hoff a ha) (hoff b hb) hab).1
  have hcard : (bad.image f).card = bad.card := Finset.card_image_of_injOn hinj
  rw [← hcard]
  apply card_large_prime_factors V B hV hB
  intro p hp
  obtain ⟨h, hh, rfl⟩ := Finset.mem_image.mp hp
  exact ⟨hprime h hh, prothP_ge h (off h), hdvd h hh⟩

end KRF

#print axioms KRF.eval_two_pow_ne_zero
#print axioms KRF.card_bad_transcripts
