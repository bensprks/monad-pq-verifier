//! Verifier: `p3_uni_stark::verify` (no preprocessed columns) plus the aux phase.

use p3_air::symbolic::SymbolicAirBuilder;
use p3_air::{Air, RowWindow};
use p3_batch_stark::folder::VerifierConstraintFolderWithLookups;
use p3_challenger::GrindingChallenger;
use p3_commit::{
    CommitmentOpening, MatrixOpening, Pcs, PeriodicColumns, PointOpening, PolynomialSpace, UnivariateStarkPcs,
};
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrixView;
use p3_matrix::stack::VerticalPair;
use p3_uni_stark::{
    AirConstraints, Com, Domain, PcsError, StarkGenericConfig, Val, VerifierConstraintFolder,
    recompose_quotient_from_chunks,
};

use super::transcript::{AuxStarkShape, AuxVerifierTranscript, TranscriptFailure};
use super::{AuxAir, AuxProof, aux_layout, check_aux_shape, ext_columns};

type ClaimsOf<SC> = CommitmentOpening<
    <SC as StarkGenericConfig>::Challenge,
    <<SC as StarkGenericConfig>::Pcs as Pcs<
        <SC as StarkGenericConfig>::Challenge,
        <SC as StarkGenericConfig>::Challenger,
    >>::Commitment,
    Domain<SC>,
>;

#[derive(Debug)]
pub enum AuxVerificationError<E> {
    Shape(&'static str),
    Transcript(TranscriptFailure),
    Pcs(E),
    OodPointInDomain,
    OodEvaluationMismatch,
}

/// Verifies `proof` for `air` and `public_values`.
pub fn verify<SC, A>(
    config: &SC,
    air: &A,
    proof: &AuxProof<SC>,
    public_values: &[Val<SC>],
) -> Result<(), AuxVerificationError<PcsError<SC>>>
where
    SC: StarkGenericConfig,
    SC::Challenger: GrindingChallenger<Witness = Val<SC>>,
    A: AuxAir<Val<SC>, SC::Challenge>
        + Air<SymbolicAirBuilder<Val<SC>, SC::Challenge>>
        + for<'a> Air<VerifierConstraintFolderWithLookups<'a, SC>>,
{
    use AuxVerificationError::Shape;
    check_aux_shape(air);
    let pcs = config.pcs();
    let is_zk = config.is_zk();
    let has_aux = air.num_aux_challenges() > 0;
    let ext_degree = <SC::Challenge as BasedVectorSpace<Val<SC>>>::DIMENSION;
    let ov = &proof.opened_values;
    let w = air.width();
    let main_next = !air.main_next_row_columns().is_empty();
    if public_values.len() != air.num_public_values() {
        return Err(Shape("public values"));
    }
    if proof.degree_bits < is_zk || proof.degree_bits - is_zk > 30 {
        return Err(Shape("degree bits"));
    }
    let log_degree = proof.degree_bits - is_zk;
    let degree = 1usize << log_degree;
    let trace_domain = pcs.natural_domain_for_degree(degree);
    let ext_trace_domain = pcs.natural_domain_for_degree(degree << is_zk);

    let layout = aux_layout(air);
    let log_chunks =
        AirConstraints::<Val<SC>, SC::Challenge>::evaluate(air, layout).log_num_quotient_chunks(trace_domain, is_zk);
    let num_chunks = 1usize << (log_chunks + is_zk);

    if ov.trace_local.len() != w
        || ov.trace_next.as_ref().map(Vec::len) != main_next.then_some(w)
        || ov.quotient_chunks.len() != num_chunks
        || ov.quotient_chunks.iter().any(|c| c.len() != ext_degree)
        || ov.aux_local.len() != air.aux_width() * ext_degree
        || ov.aux_next.len() != air.aux_width() * ext_degree
        || proof.commitments.aux.is_some() != has_aux
        || ov.random.as_ref().map(Vec::len) != SC::Pcs::ZK.then_some(ext_degree)
    {
        return Err(Shape("opened values"));
    }

    let shape = AuxStarkShape {
        log_ext_degree: proof.degree_bits,
        log_degree,
        main_width: w,
        num_public_values: air.num_public_values(),
        num_periodic_columns: air.num_periodic_columns(),
        num_quotient_chunks: num_chunks,
        opens_main_next_row: main_next,
        has_randomization: SC::Pcs::ZK,
        ood_pow_bits: config.ood_proof_of_work_bits(),
        num_aux_challenges: air.num_aux_challenges(),
        aux_width: air.aux_width(),
        num_challenge_values: air.num_challenge_values(),
    };
    let mut challenger = config.initialise_challenger();
    let mut t = AuxVerifierTranscript::<SC::Challenger, Val<SC>, SC::Challenge>::new(&mut challenger, shape);
    let challenges = t.main_phase::<Com<SC>>(proof.commitments.trace.clone(), public_values);
    let alpha = t
        .constraint_phase::<Com<SC>>(proof.commitments.aux.clone())
        .map_err(AuxVerificationError::Transcript)?;
    let zeta = t
        .ood_phase::<Com<SC>>(
            proof.commitments.quotient_chunks.clone(),
            proof.commitments.random.clone(),
            proof.ood_pow_witness,
        )
        .map_err(AuxVerificationError::Transcript)?;
    let zeta_next = trace_domain.next_point(zeta).expect("two-adic next point");

    let quotient_domain = ext_trace_domain.create_disjoint_domain(1 << (proof.degree_bits + log_chunks));
    let chunk_domains = quotient_domain.split_domains(num_chunks);
    // Like upstream, chunks are opened on natural domains of their randomized size.
    let chunk_claim_domains: Vec<_> = chunk_domains
        .iter()
        .map(|d| pcs.natural_domain_for_degree(d.size() << is_zk))
        .collect();
    let claims = opening_claims::<SC>(proof, ext_trace_domain, &chunk_claim_domains, zeta, zeta_next);
    let opened = t.delegate(|ch| pcs.verify(claims, &proof.opening_proof, ch));
    t.finish();
    opened.map_err(AuxVerificationError::Pcs)?;

    check_constraints::<SC, A>(
        air,
        ov,
        public_values,
        trace_domain,
        &chunk_domains,
        zeta,
        alpha,
        &challenges,
    )
}

/// PCS claims in commitment order: random, trace, quotient chunks, aux. `chunk_claim_domains`
/// are the natural domains of the randomized chunks (`natural_domain_for_degree(size << is_zk)`).
pub fn opening_claims<SC: StarkGenericConfig>(
    proof: &AuxProof<SC>,
    ext_trace_domain: Domain<SC>,
    chunk_claim_domains: &[Domain<SC>],
    zeta: SC::Challenge,
    zeta_next: SC::Challenge,
) -> Vec<ClaimsOf<SC>> {
    let ov = &proof.opened_values;
    let c = &proof.commitments;
    let one = |domain, points: Vec<(SC::Challenge, Vec<SC::Challenge>)>| MatrixOpening {
        domain,
        points: points
            .into_iter()
            .map(|(point, values)| PointOpening { point, values })
            .collect(),
    };
    let mut claims = Vec::with_capacity(4);
    if let (Some(com), Some(r)) = (&c.random, &ov.random) {
        claims.push(CommitmentOpening {
            commitment: com.clone(),
            matrices: vec![one(ext_trace_domain, vec![(zeta, r.clone())])],
        });
    }
    let mut trace_points = vec![(zeta, ov.trace_local.clone())];
    if let Some(next) = &ov.trace_next {
        trace_points.push((zeta_next, next.clone()));
    }
    claims.push(CommitmentOpening {
        commitment: c.trace.clone(),
        matrices: vec![one(ext_trace_domain, trace_points)],
    });
    claims.push(CommitmentOpening {
        commitment: c.quotient_chunks.clone(),
        matrices: chunk_claim_domains
            .iter()
            .zip(&ov.quotient_chunks)
            .map(|(d, v)| one(*d, vec![(zeta, v.clone())]))
            .collect(),
    });
    if let Some(com) = &c.aux {
        claims.push(CommitmentOpening {
            commitment: com.clone(),
            matrices: vec![one(
                ext_trace_domain,
                vec![(zeta, ov.aux_local.clone()), (zeta_next, ov.aux_next.clone())],
            )],
        });
    }
    claims
}

/// Folds the AIR at `zeta` (upstream `VerifierConstraintFolder` inside batch-stark's
/// `PermutationAirBuilder` wrapper) and checks `C(zeta) = Q(zeta) * Z_H(zeta)`.
#[allow(clippy::too_many_arguments)]
pub fn check_constraints<SC, A>(
    air: &A,
    ov: &super::AuxOpenedValues<SC::Challenge>,
    public_values: &[Val<SC>],
    trace_domain: Domain<SC>,
    chunk_domains: &[Domain<SC>],
    zeta: SC::Challenge,
    alpha: SC::Challenge,
    challenges: &[SC::Challenge],
) -> Result<(), AuxVerificationError<PcsError<SC>>>
where
    SC: StarkGenericConfig,
    A: AuxAir<Val<SC>, SC::Challenge> + for<'a> Air<VerifierConstraintFolderWithLookups<'a, SC>>,
{
    if trace_domain.vanishing_poly_at_point(zeta).is_zero() {
        return Err(AuxVerificationError::OodPointInDomain);
    }
    let sels = trace_domain.selectors_at_point(zeta);
    let quotient = recompose_quotient_from_chunks::<SC>(chunk_domains, &ov.quotient_chunks, zeta)
        .map_err(|_| AuxVerificationError::Shape("quotient chunks"))?;
    let periodic = air.periodic_columns();
    let periodic_values = if periodic.is_empty() {
        Vec::new()
    } else {
        let cols = PeriodicColumns::new(&periodic, trace_domain.size())
            .map_err(|_| AuxVerificationError::Shape("periodic"))?;
        trace_domain.evaluate_periodic_columns_at(cols, zeta)
    };
    let challenge_values = if challenges.is_empty() {
        Vec::new()
    } else {
        air.challenge_values(public_values, challenges)
    };
    if challenge_values.len() != air.num_challenge_values() {
        return Err(AuxVerificationError::Shape("challenge values"));
    }
    let aux_local = ext_columns::<Val<SC>, SC::Challenge>(&ov.aux_local);
    let aux_next = ext_columns::<Val<SC>, SC::Challenge>(&ov.aux_next);

    let zeros = vec![SC::Challenge::ZERO; air.width()];
    let next = ov.trace_next.as_deref().unwrap_or(&zeros);
    let empty: [SC::Challenge; 0] = [];
    let preprocessed = VerticalPair::new(RowMajorMatrixView::new(&empty, 0), RowMajorMatrixView::new(&empty, 0));
    let inner = VerifierConstraintFolder {
        main: VerticalPair::new(
            RowMajorMatrixView::new_row(&ov.trace_local),
            RowMajorMatrixView::new_row(next),
        ),
        preprocessed,
        preprocessed_window: RowWindow::from_two_rows(&empty, &empty),
        periodic_values: &periodic_values,
        public_values,
        is_first_row: sels.is_first_row,
        is_last_row: sels.is_last_row,
        is_transition: sels.is_transition,
        alpha,
        accumulator: SC::Challenge::ZERO,
    };
    let mut folder = VerifierConstraintFolderWithLookups {
        inner,
        permutation: VerticalPair::new(
            RowMajorMatrixView::new(&aux_local, air.aux_width().max(1)),
            RowMajorMatrixView::new(&aux_next, air.aux_width().max(1)),
        ),
        permutation_challenges: challenges,
        permutation_values: &challenge_values,
    };
    air.eval(&mut folder);
    if folder.inner.accumulator * sels.inv_vanishing != quotient {
        return Err(AuxVerificationError::OodEvaluationMismatch);
    }
    Ok(())
}
