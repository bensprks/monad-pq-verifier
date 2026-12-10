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
//! - The aux matrix is a fourth PCS round (after random, trace, quotient), opened at `zeta` and
//!   `zeta * g`.
//!
//! Without an aux phase the prover makes exactly upstream's calls in upstream's order and the
//! transcript seed equals `StarkShape`'s, so its proofs are byte-identical to
//! `p3_uni_stark::prove` (tested against upstream).

mod prover;
#[cfg(test)]
mod tests;
pub mod transcript;
mod verifier;

pub use prover::{prove, quotient_values};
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
    /// `UniStarkVerifier._challengeValues`, which the application overrides to match.
    fn challenge_values(&self, _public_values: &[F], _challenges: &[EF]) -> Vec<EF> {
        Vec::new()
    }

    /// Proven soundness, in bits, of the AIR's challenge-dependent argument (the probability over
    /// the aux challenges that a main trace violating the intended relation still admits an aux
    /// trace satisfying the constraints) at `2^log_trace_height` rows. Required with an aux phase.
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
    assert_eq!(air.preprocessed_width(), 0, "preprocessed columns are not supported");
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
    pub quotient_chunks: Com,
    pub random: Option<Com>,
}

#[derive(Clone, Debug)]
pub struct AuxOpenedValues<Challenge> {
    pub trace_local: Vec<Challenge>,
    pub trace_next: Option<Vec<Challenge>>,
    /// Base-coordinate openings of the aux matrix at `zeta` (`DIMENSION * aux_width` values).
    pub aux_local: Vec<Challenge>,
    /// Same at `zeta * g`.
    pub aux_next: Vec<Challenge>,
    pub quotient_chunks: Vec<Vec<Challenge>>,
    pub random: Option<Vec<Challenge>>,
}

pub struct AuxProof<SC: StarkGenericConfig> {
    pub commitments: AuxCommitments<Com<SC>>,
    pub opened_values: AuxOpenedValues<SC::Challenge>,
    pub opening_proof: PcsProof<SC>,
    pub degree_bits: usize,
    pub ood_pow_witness: p3_uni_stark::Val<SC>,
}

impl<SC: StarkGenericConfig> AuxProof<SC> {
    /// The same proof as a `p3_uni_stark::Proof`, when it has no aux phase.
    pub fn to_uni_stark(&self) -> Option<p3_uni_stark::Proof<SC>> {
        if self.commitments.aux.is_some() {
            return None;
        }
        let ov = &self.opened_values;
        Some(p3_uni_stark::Proof {
            commitments: p3_uni_stark::Commitments {
                trace: self.commitments.trace.clone(),
                quotient_chunks: self.commitments.quotient_chunks.clone(),
                random: self.commitments.random.clone(),
            },
            opened_values: p3_uni_stark::OpenedValues {
                trace_local: ov.trace_local.clone(),
                trace_next: ov.trace_next.clone(),
                preprocessed: None,
                quotient_chunks: ov.quotient_chunks.clone(),
                random: ov.random.clone(),
            },
            opening_proof: self.opening_proof.clone(),
            degree_bits: self.degree_bits,
            ood_pow_witness: self.ood_pow_witness,
        })
    }
}

impl<SC: StarkGenericConfig> AuxProof<SC> {
    /// A `p3_uni_stark::Proof` viewed as a proof without an aux phase.
    pub fn from_uni_stark(proof: &p3_uni_stark::Proof<SC>) -> Self {
        let ov = &proof.opened_values;
        assert!(ov.preprocessed.is_none(), "preprocessed columns are not supported");
        Self {
            commitments: AuxCommitments {
                trace: proof.commitments.trace.clone(),
                aux: None,
                quotient_chunks: proof.commitments.quotient_chunks.clone(),
                random: proof.commitments.random.clone(),
            },
            opened_values: AuxOpenedValues {
                trace_local: ov.trace_local.clone(),
                trace_next: ov.trace_next.clone(),
                aux_local: Vec::new(),
                aux_next: Vec::new(),
                quotient_chunks: ov.quotient_chunks.clone(),
                random: ov.random.clone(),
            },
            opening_proof: proof.opening_proof.clone(),
            degree_bits: proof.degree_bits,
            ood_pow_witness: proof.ood_pow_witness,
        }
    }
}
