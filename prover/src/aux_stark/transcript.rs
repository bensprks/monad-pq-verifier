//! Fiat-Shamir transcript of the uni-STARK with an optional challenge (aux) phase.
//!
//! Without an aux phase the pattern, protocol name and instance label are exactly those of
//! `p3_uni_stark::StarkShape` (checked by a test), so the seed and every challenge match upstream.
//! With an aux phase two steps are inserted between the public values and `alpha`, and the
//! protocol name changes so the two families can never share a seed:
//!
//! ```text
//!     trace commitment
//!     public values
//!     aux challenges          num_challenges extension elements      (aux only)
//!     aux commitment          one opaque value                       (aux only)
//!     alpha
//!     quotient commitment
//!     random commitment       (zero-knowledge PCS)
//!     out-of-domain grinding  (positive difficulty)
//!     zeta
//!     Begin/End opening argument
//! ```
//!
//! The aux challenges are drawn only after the main trace and every public value are bound, and
//! `alpha` only after the aux trace is bound. Values the verifier derives from public inputs and
//! the aux challenges (`AuxAir::challenge_values`) are functions of transcript-bound data and are
//! not absorbed.

use std::marker::PhantomData;

use p3_challenger::fs::{
    DomainSeparator, FieldToFieldCodec, FieldUnit, Hierarchy, Interaction, InteractionPattern, Kind, Length,
    ProverState, VerifierState,
};
use p3_challenger::{CanObserve, CanSample, CanSampleBits, GrindingChallenger};
use p3_field::{ExtensionField, PrimeField64};

const VERSION: u8 = 1;
/// Upstream's protocol name, kept for runs without an aux phase.
const UNI_STARK_NAME: &[u8] = b"p3-uni-stark";
/// Protocol name of runs with an aux phase.
pub const AUX_STARK_NAME: &[u8] = b"monad-pq-zk/uni-stark-aux";

const TRACE_COMMITMENT: &str = "trace_commitment";
const PUBLIC_VALUES: &str = "public_values";
const AUX_CHALLENGES: &str = "aux_challenges";
const AUX_COMMITMENT: &str = "aux_commitment";
const ALPHA: &str = "alpha";
const QUOTIENT_COMMITMENT: &str = "quotient_commitment";
const RANDOM_COMMITMENT: &str = "random_commitment";
const OOD_POW: &str = "ood_pow";
const ZETA: &str = "zeta";
const OPENING_ARGUMENT: &str = "opening_argument";

type Alphabet<F> = FieldUnit<F>;

/// Marker for the delegated opening argument (diagnostic only; not in the fingerprint).
struct OpeningArgument;

/// Numbers that fix the transcript of one run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuxStarkShape {
    pub log_ext_degree: usize,
    pub log_degree: usize,
    pub main_width: usize,
    pub num_public_values: usize,
    pub num_periodic_columns: usize,
    pub num_quotient_chunks: usize,
    pub opens_main_next_row: bool,
    pub has_randomization: bool,
    pub ood_pow_bits: usize,
    /// Number of aux challenges; zero means no aux phase.
    pub num_aux_challenges: usize,
    /// Aux trace width in extension-field columns.
    pub aux_width: usize,
    /// Number of verifier-computed challenge-dependent values.
    pub num_challenge_values: usize,
}

impl AuxStarkShape {
    pub const fn has_aux(&self) -> bool {
        self.num_aux_challenges > 0
    }

    pub fn pattern<F: PrimeField64, EF: ExtensionField<F>>(&self) -> InteractionPattern {
        let mut steps = Vec::with_capacity(12);
        steps.push(Interaction::opaque(
            Hierarchy::Atomic,
            Kind::Message,
            TRACE_COMMITMENT,
            Length::Scalar,
        ));
        steps.push(Interaction::algebra::<F, F>(
            Hierarchy::Atomic,
            Kind::Public,
            PUBLIC_VALUES,
            Length::Fixed(self.num_public_values),
        ));
        if self.has_aux() {
            steps.push(Interaction::algebra::<F, EF>(
                Hierarchy::Atomic,
                Kind::Challenge,
                AUX_CHALLENGES,
                Length::Fixed(self.num_aux_challenges),
            ));
            steps.push(Interaction::opaque(
                Hierarchy::Atomic,
                Kind::Message,
                AUX_COMMITMENT,
                Length::Scalar,
            ));
        }
        steps.push(Interaction::algebra::<F, EF>(
            Hierarchy::Atomic,
            Kind::Challenge,
            ALPHA,
            Length::Scalar,
        ));
        steps.push(Interaction::opaque(
            Hierarchy::Atomic,
            Kind::Message,
            QUOTIENT_COMMITMENT,
            Length::Scalar,
        ));
        if self.has_randomization {
            steps.push(Interaction::opaque(
                Hierarchy::Atomic,
                Kind::Message,
                RANDOM_COMMITMENT,
                Length::Scalar,
            ));
        }
        if self.ood_pow_bits > 0 {
            steps.push(Interaction::algebra::<F, F>(
                Hierarchy::Atomic,
                Kind::Pow,
                OOD_POW,
                Length::Fixed(self.ood_pow_bits),
            ));
        }
        steps.push(Interaction::algebra::<F, EF>(
            Hierarchy::Atomic,
            Kind::Challenge,
            ZETA,
            Length::Scalar,
        ));
        steps.push(Interaction::marker::<OpeningArgument>(
            Hierarchy::Begin,
            Kind::Protocol,
            OPENING_ARGUMENT,
        ));
        steps.push(Interaction::marker::<OpeningArgument>(
            Hierarchy::End,
            Kind::Protocol,
            OPENING_ARGUMENT,
        ));
        InteractionPattern::new(steps).expect("one matched bracket is always well formed")
    }

    /// Without an aux phase: byte-identical to `p3_uni_stark::StarkShape::domain_separator`
    /// (no preprocessed columns). With one: the aux protocol name, and the aux width and
    /// challenge-value count appended to the instance label.
    pub fn domain_separator<F: PrimeField64, EF: ExtensionField<F>>(&self) -> DomainSeparator<Alphabet<F>> {
        let name = if self.has_aux() { AUX_STARK_NAME } else { UNI_STARK_NAME };
        let mut separator = DomainSeparator::new(VERSION, name, self.pattern::<F, EF>());
        for value in [
            self.log_ext_degree,
            self.log_degree,
            self.main_width,
            0, // preprocessed width
            self.num_periodic_columns,
            self.num_quotient_chunks,
        ] {
            separator.instance(&(value as u64).to_be_bytes());
        }
        for flag in [self.opens_main_next_row, false] {
            separator.instance(&u64::from(flag).to_be_bytes());
        }
        if self.has_aux() {
            for value in [self.aux_width, self.num_challenge_values] {
                separator.instance(&(value as u64).to_be_bytes());
            }
        }
        separator
    }
}

pub struct AuxProverTranscript<'a, C, F: PrimeField64, EF> {
    state: ProverState<&'a mut C, Alphabet<F>>,
    shape: AuxStarkShape,
    _ef: PhantomData<EF>,
}

impl<'a, C, F, EF> AuxProverTranscript<'a, C, F, EF>
where
    F: PrimeField64,
    EF: ExtensionField<F>,
    C: CanObserve<F> + CanSample<F> + CanSampleBits<usize> + GrindingChallenger<Witness = F>,
{
    pub fn new(challenger: &'a mut C, shape: AuxStarkShape) -> Self {
        let separator = shape.domain_separator::<F, EF>();
        Self {
            state: ProverState::new(challenger, &separator),
            shape,
            _ef: PhantomData,
        }
    }

    /// Binds the trace commitment and public values; draws the aux challenges (if any).
    pub fn main_phase<Com: Clone>(&mut self, trace_commitment: Com, public_values: &[F]) -> Vec<EF>
    where
        C: CanObserve<Com>,
    {
        self.state.observe_opaque(TRACE_COMMITMENT, trace_commitment);
        self.state
            .add_public_scalars::<F, FieldToFieldCodec<F>>(PUBLIC_VALUES, public_values);
        if !self.shape.has_aux() {
            return Vec::new();
        }
        self.state
            .challenge_extensions::<F, EF, FieldToFieldCodec<F>>(AUX_CHALLENGES, self.shape.num_aux_challenges)
            .into_iter()
            .map(|c| c.into_inner())
            .collect()
    }

    /// Binds the aux commitment (if any) and draws `alpha`.
    pub fn constraint_phase<Com: Clone>(&mut self, aux_commitment: Option<Com>) -> EF
    where
        C: CanObserve<Com>,
    {
        assert_eq!(
            aux_commitment.is_some(),
            self.shape.has_aux(),
            "aux commitment presence"
        );
        if let Some(com) = aux_commitment {
            self.state.observe_opaque(AUX_COMMITMENT, com);
        }
        self.state
            .challenge_extension::<F, EF, FieldToFieldCodec<F>>(ALPHA)
            .into_inner()
    }

    pub fn ood_phase<Com: Clone>(&mut self, quotient_commitment: Com, random_commitment: Option<Com>) -> (EF, F)
    where
        C: CanObserve<Com>,
    {
        self.state.observe_opaque(QUOTIENT_COMMITMENT, quotient_commitment);
        assert_eq!(random_commitment.is_some(), self.shape.has_randomization);
        if let Some(com) = random_commitment {
            self.state.observe_opaque(RANDOM_COMMITMENT, com);
        }
        let witness = if self.shape.ood_pow_bits > 0 {
            self.state.observe_pow(OOD_POW, self.shape.ood_pow_bits)
        } else {
            F::ZERO
        };
        let zeta = self
            .state
            .challenge_extension::<F, EF, FieldToFieldCodec<F>>(ZETA)
            .into_inner();
        (zeta, witness)
    }

    pub fn delegate<R>(&mut self, run: impl FnOnce(&mut C) -> R) -> R {
        self.state.begin_protocol::<OpeningArgument>(OPENING_ARGUMENT);
        let output = run(self.state.challenger_mut());
        self.state.end_protocol::<OpeningArgument>(OPENING_ARGUMENT);
        output
    }

    pub fn abort(&mut self) {
        self.state.abort();
    }

    pub fn finish(self) {
        assert!(self.state.finalize().is_empty(), "the proof carries every value itself");
    }
}

pub struct AuxVerifierTranscript<'a, C, F: PrimeField64, EF> {
    state: VerifierState<'static, &'a mut C, Alphabet<F>>,
    shape: AuxStarkShape,
    _ef: PhantomData<EF>,
}

/// Rejection reasons of the transcript replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TranscriptFailure {
    AuxCommitmentPresence,
    RandomCommitmentPresence,
    OodPowWitness,
}

impl<'a, C, F, EF> AuxVerifierTranscript<'a, C, F, EF>
where
    F: PrimeField64,
    EF: ExtensionField<F>,
    C: CanObserve<F> + CanSample<F> + CanSampleBits<usize> + GrindingChallenger<Witness = F>,
{
    pub fn new(challenger: &'a mut C, shape: AuxStarkShape) -> Self {
        let separator = shape.domain_separator::<F, EF>();
        Self {
            state: VerifierState::new(challenger, &separator, &[]),
            shape,
            _ef: PhantomData,
        }
    }

    pub fn main_phase<Com: Clone>(&mut self, trace_commitment: Com, public_values: &[F]) -> Vec<EF>
    where
        C: CanObserve<Com>,
    {
        self.state.observe_opaque(TRACE_COMMITMENT, trace_commitment);
        self.state
            .observe_public_scalars::<F, FieldToFieldCodec<F>>(PUBLIC_VALUES, public_values);
        if !self.shape.has_aux() {
            return Vec::new();
        }
        self.state
            .challenge_extensions::<F, EF, FieldToFieldCodec<F>>(AUX_CHALLENGES, self.shape.num_aux_challenges)
            .into_iter()
            .map(|c| c.into_inner())
            .collect()
    }

    pub fn constraint_phase<Com: Clone>(&mut self, aux_commitment: Option<Com>) -> Result<EF, TranscriptFailure>
    where
        C: CanObserve<Com>,
    {
        match (self.shape.has_aux(), aux_commitment) {
            (true, Some(com)) => {
                self.state.observe_opaque(AUX_COMMITMENT, com);
            }
            (false, None) => {}
            _ => {
                self.state.abort();
                return Err(TranscriptFailure::AuxCommitmentPresence);
            }
        }
        Ok(self
            .state
            .challenge_extension::<F, EF, FieldToFieldCodec<F>>(ALPHA)
            .into_inner())
    }

    pub fn ood_phase<Com: Clone>(
        &mut self,
        quotient_commitment: Com,
        random_commitment: Option<Com>,
        witness: F,
    ) -> Result<EF, TranscriptFailure>
    where
        C: CanObserve<Com>,
    {
        self.state.observe_opaque(QUOTIENT_COMMITMENT, quotient_commitment);
        match (self.shape.has_randomization, random_commitment) {
            (true, Some(com)) => {
                self.state.observe_opaque(RANDOM_COMMITMENT, com);
            }
            (false, None) => {}
            _ => {
                self.state.abort();
                return Err(TranscriptFailure::RandomCommitmentPresence);
            }
        }
        if self.shape.ood_pow_bits > 0 {
            self.state
                .observe_pow(OOD_POW, self.shape.ood_pow_bits, witness)
                .map_err(|_| TranscriptFailure::OodPowWitness)?;
        } else if witness != F::ZERO {
            self.state.abort();
            return Err(TranscriptFailure::OodPowWitness);
        }
        Ok(self
            .state
            .challenge_extension::<F, EF, FieldToFieldCodec<F>>(ZETA)
            .into_inner())
    }

    pub fn delegate<R>(&mut self, run: impl FnOnce(&mut C) -> R) -> R {
        self.state.begin_protocol::<OpeningArgument>(OPENING_ARGUMENT);
        let output = run(self.state.challenger_mut());
        self.state.end_protocol::<OpeningArgument>(OPENING_ARGUMENT);
        output
    }

    pub fn abort(&mut self) {
        self.state.abort();
    }

    pub fn finish(self) {
        self.state.finalize().expect("the wire is empty");
    }
}
