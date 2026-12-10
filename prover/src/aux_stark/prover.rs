//! Prover: `p3_uni_stark::prove_with_preprocessed` (no preprocessed columns) plus the aux phase.

use p3_air::symbolic::{AirLayout, SymbolicAirBuilder, capture_symbolic_constraints};
use p3_air::{Air, RowWindow};
use p3_batch_stark::folder::ProverConstraintFolderWithLookups;
use p3_challenger::GrindingChallenger;
use p3_commit::{Pcs, PolynomialSpace, UnivariateStarkPcs};
use p3_field::{BasedVectorSpace, PackedFieldExtension, PackedValue, PrimeCharacteristicRing};
use p3_matrix::Matrix;
use p3_matrix::dense::{RowMajorMatrix, RowMajorMatrixView};
use p3_maybe_rayon::prelude::*;
use p3_uni_stark::{
    AirConstraints, Com, Domain, PackedChallenge, PackedVal, PcsProverError, ProverConstraintFolder, ProvingError,
    StarkGenericConfig, Val,
};
use p3_util::log2_strict_usize;

use super::transcript::{AuxProverTranscript, AuxStarkShape};
use super::{AuxAir, AuxCommitments, AuxOpenedValues, AuxProof, aux_layout, check_aux_shape};

/// Proves `air` on `trace`. Without an aux phase this is `p3_uni_stark::prove`, call for call.
pub fn prove<SC, A>(
    config: &SC,
    air: &A,
    trace: RowMajorMatrix<Val<SC>>,
    public_values: &[Val<SC>],
) -> Result<AuxProof<SC>, ProvingError<PcsProverError<SC>>>
where
    SC: StarkGenericConfig,
    SC::Challenger: GrindingChallenger<Witness = Val<SC>>,
    A: AuxAir<Val<SC>, SC::Challenge>
        + Air<SymbolicAirBuilder<Val<SC>, SC::Challenge>>
        + for<'a> Air<ProverConstraintFolderWithLookups<'a, SC>>,
{
    check_aux_shape(air);
    let has_aux = air.num_aux_challenges() > 0;
    let degree = trace.height();
    let log_degree = log2_strict_usize(degree);
    let is_zk = config.is_zk();
    let log_ext_degree = log_degree + is_zk;
    let layout = aux_layout(air);

    let pcs = config.pcs();
    let trace_domain = pcs.natural_domain_for_degree(degree);
    let constraints = AirConstraints::<Val<SC>, SC::Challenge>::evaluate(air, layout);
    constraints
        .check_next_row_reads()
        .expect("the AIR reads only the next-row columns it declares");
    let log_num_quotient_chunks = constraints.log_num_quotient_chunks(trace_domain, is_zk);
    let num_quotient_chunks = 1 << (log_num_quotient_chunks + is_zk);

    let shape = AuxStarkShape {
        log_ext_degree,
        log_degree,
        main_width: air.width(),
        num_public_values: air.num_public_values(),
        num_periodic_columns: air.num_periodic_columns(),
        num_quotient_chunks,
        opens_main_next_row: !air.main_next_row_columns().is_empty(),
        has_randomization: SC::Pcs::ZK,
        ood_pow_bits: config.ood_proof_of_work_bits(),
        num_aux_challenges: air.num_aux_challenges(),
        aux_width: air.aux_width(),
        num_challenge_values: air.num_challenge_values(),
    };

    let mut challenger = config.initialise_challenger();
    let ext_trace_domain = pcs.natural_domain_for_degree(degree * (is_zk + 1));
    // The aux trace is built from the main trace after its commitment, so keep a copy.
    let main_copy = has_aux.then(|| trace.clone());
    let (trace_commit, trace_data) = pcs
        .commit([(ext_trace_domain, trace)])
        .map_err(|source| ProvingError::Pcs {
            phase: "trace commitment",
            source,
        })?;

    let mut transcript = AuxProverTranscript::<SC::Challenger, Val<SC>, SC::Challenge>::new(&mut challenger, shape);
    let challenges = transcript.main_phase::<Com<SC>>(trace_commit.clone(), public_values);

    let (aux_commit, aux_data, challenge_values) = if let Some(main) = &main_copy {
        let aux = air.generate_aux_trace(main, public_values, &challenges);
        assert_eq!(
            (aux.width(), aux.height()),
            (air.aux_width(), degree),
            "aux trace shape"
        );
        let values = air.challenge_values(public_values, &challenges);
        assert_eq!(values.len(), air.num_challenge_values());
        let (com, data) = pcs
            .commit([(ext_trace_domain, aux.flatten_to_base())])
            .inspect_err(|_| transcript.abort())
            .map_err(|source| ProvingError::Pcs {
                phase: "aux commitment",
                source,
            })?;
        (Some(com), Some(data), values)
    } else {
        (None, None, Vec::new())
    };

    let alpha = transcript.constraint_phase::<Com<SC>>(aux_commit.clone());

    let quotient_domain = ext_trace_domain.create_disjoint_domain(1 << (log_ext_degree + log_num_quotient_chunks));
    let trace_on_quotient_domain = pcs.get_evaluations_on_domain(&trace_data, 0, quotient_domain);
    let aux_on_quotient_domain = aux_data
        .as_ref()
        .map(|d| pcs.get_evaluations_on_domain(d, 0, quotient_domain));
    let quotient = quotient_values::<SC, A, _>(
        pcs,
        air,
        public_values,
        layout,
        trace_domain,
        quotient_domain,
        &trace_on_quotient_domain,
        aux_on_quotient_domain.as_ref(),
        &challenges,
        &challenge_values,
        alpha,
    );
    drop(trace_on_quotient_domain);
    drop(aux_on_quotient_domain);
    let quotient_flat = RowMajorMatrix::new_col(quotient).flatten_to_base();
    let (quotient_commit, quotient_data) = pcs
        .commit_quotient(quotient_domain, quotient_flat, num_quotient_chunks)
        .inspect_err(|_| transcript.abort())
        .map_err(|source| ProvingError::Pcs {
            phase: "quotient commitment",
            source,
        })?;

    let (r_commit, r_data) = if SC::Pcs::ZK {
        let (c, d) = pcs
            .get_opt_randomization_poly_commitment(core::iter::once(ext_trace_domain))
            .inspect_err(|_| transcript.abort())
            .map_err(|source| ProvingError::Pcs {
                phase: "randomization commitment",
                source,
            })?
            .expect("ZK is enabled, so we should have randomization commitments");
        (Some(c), Some(d))
    } else {
        (None, None)
    };

    let (zeta, ood_pow_witness) = transcript.ood_phase::<Com<SC>>(quotient_commit.clone(), r_commit.clone());
    let zeta_next = trace_domain.next_point(zeta).expect("two-adic next point");

    let main_next = !air.main_next_row_columns().is_empty();
    let mut rounds = Vec::with_capacity(4);
    if let Some(d) = &r_data {
        rounds.push((d, vec![vec![zeta]]).into());
    }
    rounds.push(
        (
            &trace_data,
            vec![if main_next { vec![zeta, zeta_next] } else { vec![zeta] }],
        )
            .into(),
    );
    rounds.push((&quotient_data, vec![vec![zeta]; num_quotient_chunks]).into());
    if let Some(d) = &aux_data {
        rounds.push((d, vec![vec![zeta, zeta_next]]).into());
    }
    let (opened, opening_proof) = transcript
        .delegate(|ch| pcs.open_with_preprocessing(rounds, ch, None))
        .inspect_err(|_| transcript.abort())
        .map_err(|source| ProvingError::Pcs {
            phase: "opening",
            source,
        })?;
    transcript.finish();

    let t = usize::from(SC::Pcs::ZK);
    let random = r_data.is_some().then(|| opened[0][0][0].clone());
    let trace_local = opened[t][0][0].clone();
    let trace_next = main_next.then(|| opened[t][0][1].clone());
    let quotient_chunks = opened[t + 1].iter().map(|v| v[0].clone()).collect();
    let (aux_local, aux_next) = if has_aux {
        (opened[t + 2][0][0].clone(), opened[t + 2][0][1].clone())
    } else {
        (Vec::new(), Vec::new())
    };
    Ok(AuxProof {
        commitments: AuxCommitments {
            trace: trace_commit,
            aux: aux_commit,
            quotient_chunks: quotient_commit,
            random: r_commit,
        },
        opened_values: AuxOpenedValues {
            trace_local,
            trace_next,
            aux_local,
            aux_next,
            quotient_chunks,
            random,
        },
        opening_proof,
        degree_bits: log_ext_degree,
        ood_pow_witness,
    })
}

/// `C(x) / Z_H(x)` on the quotient domain, folding with `alpha` in global constraint order.
/// Adapted from `p3_batch_stark::prover::quotient_values` with the lookup gadget removed: the AIR
/// itself constrains its aux columns through `PermutationAirBuilder`.
#[allow(clippy::too_many_arguments)]
pub fn quotient_values<SC, A, Mat>(
    pcs: &SC::Pcs,
    air: &A,
    public_values: &[Val<SC>],
    layout: AirLayout,
    trace_domain: Domain<SC>,
    quotient_domain: Domain<SC>,
    trace_on_quotient_domain: &Mat,
    aux_on_quotient_domain: Option<&Mat>,
    challenges: &[SC::Challenge],
    challenge_values: &[SC::Challenge],
    alpha: SC::Challenge,
) -> Vec<SC::Challenge>
where
    SC: StarkGenericConfig,
    A: Air<SymbolicAirBuilder<Val<SC>, SC::Challenge>> + for<'a> Air<ProverConstraintFolderWithLookups<'a, SC>>,
    Mat: Matrix<Val<SC>> + Sync,
{
    let quotient_size = quotient_domain.size();
    let main_width = trace_on_quotient_domain.width();
    let ext_degree = <SC::Challenge as BasedVectorSpace<Val<SC>>>::DIMENSION;
    let (aux_base_width, aux_height) = aux_on_quotient_domain.map_or((0, 0), |m| (m.width(), m.height()));
    let aux_cols = aux_base_width / ext_degree;

    let mut sels = trace_domain.selectors_on_coset(quotient_domain);
    let qdb = log2_strict_usize(quotient_size) - log2_strict_usize(trace_domain.size());
    let next_step = 1 << qdb;
    let main_next = !air.main_next_row_columns().is_empty();

    let pack_width = PackedVal::<SC>::WIDTH;
    let padded = quotient_size.next_multiple_of(pack_width);
    for v in [
        &mut sels.is_first_row,
        &mut sels.is_last_row,
        &mut sels.is_transition,
        &mut sels.inv_vanishing,
    ] {
        for idx in quotient_size..padded {
            v.push(v[idx % quotient_size]);
        }
    }

    let symbolic = capture_symbolic_constraints::<Val<SC>, SC::Challenge>(layout, |b| air.eval(b));
    let constraint_layout = symbolic.constraint_layout();
    let (base_alpha_powers, ext_alpha_powers) = constraint_layout.decompose_alpha(alpha);
    let constraint_count = constraint_layout.total_constraints();
    let n_base = constraint_layout.base_indices.len();
    let n_ext = constraint_layout.ext_indices.len();

    let periodic_cols = air.periodic_columns();
    let periodic_table = pcs.build_periodic_lde_table(&periodic_cols, trace_domain, quotient_domain);
    let ncols = periodic_table.width();
    let groups_in_period = periodic_table.packed_group_period(pack_width);
    let periodic_packed: Vec<PackedVal<SC>> = if periodic_table.is_empty() {
        Vec::new()
    } else {
        (0..groups_in_period)
            .flat_map(|group| {
                let start = group * pack_width;
                let table = &periodic_table;
                (0..ncols).map(move |col| PackedVal::<SC>::from_fn(|o| *table.get(start + o, col)))
            })
            .collect()
    };

    let packed_challenges: Vec<PackedChallenge<SC>> = challenges.iter().map(|&c| c.into()).collect();
    let packed_values: Vec<PackedChallenge<SC>> = challenge_values.iter().map(|&c| c.into()).collect();

    let mut result = vec![SC::Challenge::ZERO; padded];
    result.par_chunks_mut(pack_width).enumerate().for_each(|(group, out)| {
        let i_start = group * pack_width;
        let range = i_start..i_start + pack_width;
        let is_first_row = *PackedVal::<SC>::from_slice(&sels.is_first_row[range.clone()]);
        let is_last_row = *PackedVal::<SC>::from_slice(&sels.is_last_row[range.clone()]);
        let is_transition = *PackedVal::<SC>::from_slice(&sels.is_transition[range.clone()]);
        let inv_vanishing = *PackedVal::<SC>::from_slice(&sels.inv_vanishing[range]);

        let mut main_buf: Vec<PackedVal<SC>> = trace_on_quotient_domain
            .vertically_packed_row::<PackedVal<SC>>(i_start)
            .collect();
        if main_next {
            main_buf.extend(trace_on_quotient_domain.vertically_packed_row::<PackedVal<SC>>(i_start + next_step));
        } else {
            main_buf.resize(2 * main_width, PackedVal::<SC>::ZERO);
        }
        let main = RowMajorMatrixView::new(main_buf.as_slice(), main_width);

        let mut aux_buf: Vec<PackedChallenge<SC>> = Vec::with_capacity(2 * aux_cols);
        if let Some(aux) = aux_on_quotient_domain {
            for step in [0, next_step] {
                aux_buf.extend((0..aux_base_width).step_by(ext_degree).map(|col| {
                    PackedChallenge::<SC>::from_basis_coefficients_fn(|d| {
                        PackedVal::<SC>::from_fn(|o| aux.get((i_start + step + o) % aux_height, col + d).unwrap())
                    })
                }));
            }
        }
        let aux_view = RowMajorMatrixView::new(aux_buf.as_slice(), aux_cols);

        let periodic_values: &[PackedVal<SC>] = if periodic_packed.is_empty() {
            &[]
        } else {
            let g = group % groups_in_period;
            &periodic_packed[g * ncols..(g + 1) * ncols]
        };
        let empty: [PackedVal<SC>; 0] = [];
        let preprocessed = RowMajorMatrixView::new(&empty, 0);
        let inner = ProverConstraintFolder {
            main,
            preprocessed,
            preprocessed_window: RowWindow::from_view(&preprocessed),
            periodic_values,
            public_values,
            is_first_row,
            is_last_row,
            is_transition,
            base_alpha_powers: &base_alpha_powers,
            ext_alpha_powers: &ext_alpha_powers,
            base_constraints: Vec::with_capacity(n_base),
            ext_constraints: Vec::with_capacity(n_ext),
            constraint_index: 0,
            constraint_count,
        };
        let mut folder = ProverConstraintFolderWithLookups {
            inner,
            permutation: aux_view,
            permutation_challenges: &packed_challenges,
            permutation_values: &packed_values,
        };
        air.eval(&mut folder);
        let quotient = folder.inner.finalize_constraints() * inv_vanishing;
        for (k, slot) in out.iter_mut().enumerate() {
            *slot = quotient.extract(k);
        }
    });
    result.truncate(quotient_size);
    result
}
