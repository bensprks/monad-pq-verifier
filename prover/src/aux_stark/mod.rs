//! Uni-STARK with one optional challenge (aux) phase: a minimal, isolated fork of the pinned
//! `p3-uni-stark` prover/verifier.
//!
//! # Why a fork
//!
//! Pinned `p3-batch-stark` + `p3-lookup` prove a single AIR with a LogUp phase under
//! `HidingFriPcs`, but the permutation trace there is generated only by `LogUpGadget` from declared
//! `Lookup`s, and `permutation_values` are prover-supplied lookup terminals that must cancel. It
//! cannot carry AIR-defined aux columns (e.g. Horner accumulators of a bignum identity at a
//! challenge) nor values the verifier computes from public inputs and the challenges (e.g. `N(gamma)`
//! for an RSA modulus held in an on-chain registry). Its transcript and proof format also differ
//! from `p3-uni-stark`'s, which the no-aux verifiers in this repository pin.
//!
//! # What differs from `p3-uni-stark` (and nothing else)
//!
//! - After the trace commitment and public values: draw `num_aux_challenges` extension challenges,
//!   let the AIR build its aux trace (`AuxAir::generate_aux_trace`), commit it as one hiding matrix
//!   (each extension column as `EF::DIMENSION` base columns), absorb that commitment, then draw
//!   `alpha` ([`transcript`]).
//! - Constraints are evaluated with upstream's `PermutationAirBuilder` interface
//!   (`p3-batch-stark`'s `*ConstraintFolderWithLookups`): `permutation()` is the aux trace,
//!   `permutation_randomness()` the aux challenges, `permutation_values()` the challenge-dependent
//!   values (`AuxAir::challenge_values`, recomputed by the verifier, never read from the proof).
//! - The quotient chunks and the zero-knowledge randomizer `R` are one PCS matrix
//!   `[Q'_0 | .. | Q'_{k-1} | R | random codewords]` under one commitment, instead of `k + 1`
//!   matrices under two (`prover.rs` explains why this keeps hiding). The chunks' own random
//!   codeword columns are dropped; `R`'s are the matrix's.
//! - PCS rounds: trace, quotient, then the aux matrix (opened at `zeta` and `zeta * g`).
//!
//! Proofs are not interchangeable with `p3_uni_stark`'s: the protocol name differs, and the
//! transcript has no separate randomizer commitment.

mod prover;
#[cfg(test)]
mod tests;
pub mod transcript;
mod verifier;

pub use prover::{MergedQuotientPcs, merged_quotient_lde, prove, quotient_values};
pub use transcript::AuxStarkShape;
pub use verifier::{AuxVerificationError, check_constraints, opening_claims, verify};

use p3_air::BaseAir;
use p3_air::symbolic::AirLayout;
use p3_commit::Pcs;
use p3_field::{BasedVectorSpace, ExtensionField, Field};
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::{Com, StarkGenericConfig};

type PcsProof<SC> = <<SC as StarkGenericConfig>::Pcs as Pcs<
    <SC as StarkGenericConfig>::Challenge,
    <SC as StarkGenericConfig>::Challenger,
>>::Proof;

/// Public inputs outside the encoding an AIR's verifier accepts (on chain, the hook's
/// `NonCanonicalPublicInput()` revert).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NonCanonicalPublicInput;

/// An AIR with an optional challenge phase. Every method has a no-aux default, so an existing AIR
/// opts in with an empty `impl`.
///
/// Constraints read the aux phase through `p3_air::PermutationAirBuilder`:
/// `permutation()` (aux columns, current and next row), `permutation_randomness()` (the
/// challenges) and `permutation_values()` (the challenge-dependent values).
pub trait AuxAir<F: Field, EF: ExtensionField<F>>: BaseAir<F> {
    /// Extension-field challenges drawn after the main trace and the public values are bound.
    /// Zero means no aux phase.
    fn num_aux_challenges(&self) -> usize {
        0
    }

    /// Aux trace width in extension-field columns. Must be positive iff there is an aux phase.
    fn aux_width(&self) -> usize {
        0
    }

    /// Number of challenge-dependent values the verifier computes ([`Self::challenge_values`]).
    fn num_challenge_values(&self) -> usize {
        0
    }

    /// Builds the aux trace (`N` rows, [`Self::aux_width`] columns) from the committed main trace.
    fn generate_aux_trace(
        &self,
        _main: &RowMajorMatrix<F>,
        _public_values: &[F],
        _challenges: &[EF],
    ) -> RowMajorMatrix<EF> {
        unreachable!("AIR without an aux phase")
    }

    /// Values the verifier derives from public inputs and the aux challenges. On chain this is
    /// `UniStarkVerifier._challengeValues`, which the application overrides to match: it must reject
    /// exactly the public inputs the on-chain hook rejects, or the Rust verifier accepts statements
    /// the contract does not.
    fn challenge_values(
        &self,
        _public_values: &[F],
        _challenges: &[EF],
    ) -> Result<Vec<EF>, NonCanonicalPublicInput> {
        Ok(Vec::new())
    }

    /// Proven soundness, in bits, of the AIR's challenge-dependent argument (the probability over
    /// the aux challenges that a main trace violating the intended relation still admits an aux
    /// trace satisfying the constraints) at `2^log_trace_height` rows, for one fixed main trace.
    /// `stark_gen::proven_bits` charges it over the list-decoding list. Required with an aux phase.
    fn aux_soundness_bits(&self, _log_trace_height: usize) -> Option<f64> {
        None
    }
}

/// Symbolic layout including the aux phase (`permutation_*` fields).
pub fn aux_layout<F: Field, EF: ExtensionField<F>, A: AuxAir<F, EF>>(air: &A) -> AirLayout {
    AirLayout {
        permutation_width: air.aux_width(),
        num_permutation_challenges: air.num_aux_challenges(),
        num_permutation_values: air.num_challenge_values(),
        ..AirLayout::from_air::<F>(air)
    }
}

pub(crate) fn check_aux_shape<F: Field, EF: ExtensionField<F>, A: AuxAir<F, EF>>(air: &A) {
    assert_eq!(
        air.num_aux_challenges() > 0,
        air.aux_width() > 0,
        "an aux phase has both challenges and aux columns"
    );
    assert!(
        air.num_aux_challenges() > 0 || air.num_challenge_values() == 0,
        "challenge-dependent values need aux challenges"
    );
    assert_eq!(
        air.preprocessed_width(),
        0,
        "preprocessed columns are not supported"
    );
    assert!(
        air.public_boundary_io().is_empty(),
        "bind public values with AIR constraints"
    );
}

/// Reassembles extension-field column values from their base-coordinate openings.
pub fn ext_columns<F: Field, EF: ExtensionField<F>>(coords: &[EF]) -> Vec<EF> {
    let d = <EF as BasedVectorSpace<F>>::DIMENSION;
    assert_eq!(coords.len() % d, 0);
    coords
        .chunks_exact(d)
        .map(|c| {
            c.iter()
                .enumerate()
                .map(|(i, &v)| EF::ith_basis_element(i).expect("basis index") * v)
                .sum()
        })
        .collect()
}

#[derive(Clone, Debug)]
pub struct AuxCommitments<Com> {
    pub trace: Com,
    pub aux: Option<Com>,
    /// One matrix: the quotient chunks, then (zero-knowledge PCS) the randomizer.
    pub quotient: Com,
}

#[derive(Clone, Debug)]
pub struct AuxOpenedValues<Challenge> {
    pub trace_local: Vec<Challenge>,
    pub trace_next: Option<Vec<Challenge>>,
    /// Base-coordinate openings of the aux matrix at `zeta` (`DIMENSION * aux_width` values).
    pub aux_local: Vec<Challenge>,
    /// Same at `zeta * g`.
    pub aux_next: Vec<Challenge>,
    /// Base-coordinate openings of each quotient chunk at `zeta`, from the quotient matrix.
    pub quotient_chunks: Vec<Vec<Challenge>>,
    /// The randomizer's openings at `zeta` (zero-knowledge PCS), from the same matrix.
    pub random: Option<Vec<Challenge>>,
}

pub struct AuxProof<SC: StarkGenericConfig> {
    pub commitments: AuxCommitments<Com<SC>>,
    pub opened_values: AuxOpenedValues<SC::Challenge>,
    pub opening_proof: PcsProof<SC>,
    pub degree_bits: usize,
    pub ood_pow_witness: p3_uni_stark::Val<SC>,
}
