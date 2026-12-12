//! Prover: `p3_uni_stark::prove_with_preprocessed` (no preprocessed columns) plus the aux phase,
//! with the quotient chunks and the randomizer in one matrix.
//!
//! # The merged quotient matrix
//!
//! Upstream commits the `k` randomized quotient chunks as `k` hiding matrices (each `Q'_i` with
//! its own `num_random_codewords` random columns) and the randomizer `R` (a uniform polynomial of
//! degree `< 2N` in `DIMENSION + num_random_codewords` columns) under a second commitment. All of
//! them are LDEs of degree-`< 2N` polynomials on the same coset `g K`, `|K| = 2N * blowup`, in the
//! same bit-reversed row order. [`merged_quotient_lde`] lays them side by side:
//!
//! ```text
//!     [ Q'_0 | .. | Q'_{k-1} | R | random codewords ]     widths DIMENSION each, then
//!                                                          DIMENSION + num_random_codewords
//! ```
//!
//! - Each `Q'_i = Q_i + Z_{H_i} t_i` keeps upstream's mask (`get_quotient_ldes`), including the
//!   balancing mask on the last chunk, so `sum_i c_i Q'_i` still equals the quotient on `H`.
//! - The chunks' own random columns are dropped. They only mask the FRI batch combination, and
//!   the matrix keeps `R`'s `num_random_codewords >= DIMENSION` random codewords for that, besides
//!   `R` itself, whose `zeta` value is public but which is otherwise uniform.
//! - Columns are polynomials with correlated balancing masks; a query reveals one row of each, as before
//!   (one salted leaf instead of two). The per-column hiding budget is unchanged
//!   (`commit_ldes` checks it).
//! - Soundness: `R` is sampled independently of every challenge and bound before `zeta` as before;
//!   one root now binds all `k + 1` polynomials instead of two roots.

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
    AirConstraints, Com, Domain, PackedChallenge, PackedVal, PcsProverError,
    ProverConstraintFolder, ProvingError, StarkGenericConfig, Val,
};
use p3_util::{log2_strict_usize, reverse_bits_len};

use super::transcript::{AuxProverTranscript, AuxStarkShape};
use super::{AuxAir, AuxCommitments, AuxOpenedValues, AuxProof, aux_layout, check_aux_shape};
use crate::stark_wire::StarkConfig;
use crate::stream::{StreamConfig, StreamHidingFriPcs};
use crate::{Challenger, EF, F, MyPcs};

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
    SC::Pcs: MergedQuotientPcs<SC>,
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
        ood_pow_bits: config.ood_proof_of_work_bits(),
        num_aux_challenges: air.num_aux_challenges(),
        aux_width: air.aux_width(),
        num_challenge_values: air.num_challenge_values(),
    };

    let mut challenger = config.initialise_challenger();
    let ext_trace_domain = pcs.natural_domain_for_degree(degree * (is_zk + 1));
    // The aux trace is built from the main trace after its commitment, so keep a copy.
    let main_copy = has_aux.then(|| trace.clone());
    let (trace_commit, trace_data) =
        pcs.commit([(ext_trace_domain, trace)])
            .map_err(|source| ProvingError::Pcs {
                phase: "trace commitment",
                source,
            })?;

    let mut transcript =
        AuxProverTranscript::<SC::Challenger, Val<SC>, SC::Challenge>::new(&mut challenger, shape);
    let challenges = transcript.main_phase::<Com<SC>>(trace_commit.clone(), public_values);

    let (aux_commit, aux_data, challenge_values) = if let Some(main) = &main_copy {
        let aux = air.generate_aux_trace(main, public_values, &challenges);
        assert_eq!(
            (aux.width(), aux.height()),
            (air.aux_width(), degree),
            "aux trace shape"
        );
        let values = air
            .challenge_values(public_values, &challenges)
            .expect("public inputs rejected by the AIR's challenge_values");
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

    let quotient_domain =
        ext_trace_domain.create_disjoint_domain(1 << (log_ext_degree + log_num_quotient_chunks));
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
        .commit_merged_quotient(
            quotient_domain,
            ext_trace_domain,
            quotient_flat,
            num_quotient_chunks,
        )
        .inspect_err(|_| transcript.abort())
        .map_err(|source| ProvingError::Pcs {
            phase: "quotient commitment",
            source,
        })?;

    let (zeta, ood_pow_witness) = transcript.ood_phase::<Com<SC>>(quotient_commit.clone());
    let zeta_next = trace_domain.next_point(zeta).expect("two-adic next point");

    let main_next = !air.main_next_row_columns().is_empty();
    let mut rounds = Vec::with_capacity(3);
    rounds.push(
        (
            &trace_data,
            vec![if main_next {
                vec![zeta, zeta_next]
            } else {
                vec![zeta]
            }],
        )
            .into(),
    );
    rounds.push((&quotient_data, vec![vec![zeta]]).into());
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

    let ext_degree = <SC::Challenge as BasedVectorSpace<Val<SC>>>::DIMENSION;
    let trace_local = opened[0][0][0].clone();
    let trace_next = main_next.then(|| opened[0][0][1].clone());
    let merged_values = &opened[1][0][0];
    let (chunk_values, random_values) = merged_values.split_at(num_quotient_chunks * ext_degree);
    let quotient_chunks = chunk_values.chunks(ext_degree).map(<[_]>::to_vec).collect();
    let random = SC::Pcs::ZK.then(|| random_values.to_vec());
    let (aux_local, aux_next) = if has_aux {
        (opened[2][0][0].clone(), opened[2][0][1].clone())
    } else {
        (Vec::new(), Vec::new())
    };
    Ok(AuxProof {
        commitments: AuxCommitments {
            trace: trace_commit,
            aux: aux_commit,
            quotient: quotient_commit,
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
    A: Air<SymbolicAirBuilder<Val<SC>, SC::Challenge>>
        + for<'a> Air<ProverConstraintFolderWithLookups<'a, SC>>,
    Mat: Matrix<Val<SC>> + Sync,
{
    let quotient_size = quotient_domain.size();
    let main_width = trace_on_quotient_domain.width();
    let ext_degree = <SC::Challenge as BasedVectorSpace<Val<SC>>>::DIMENSION;
    let (aux_base_width, aux_height) =
        aux_on_quotient_domain.map_or((0, 0), |m| (m.width(), m.height()));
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
    let periodic_table =
        pcs.build_periodic_lde_table(&periodic_cols, trace_domain, quotient_domain);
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

    let packed_challenges: Vec<PackedChallenge<SC>> =
        challenges.iter().map(|&c| c.into()).collect();
    let packed_values: Vec<PackedChallenge<SC>> =
        challenge_values.iter().map(|&c| c.into()).collect();

    // Rows are evaluated in runs of `GROUPS_PER_TASK` packed rows that reuse their buffers:
    // threaded wasm takes a global lock for every allocation, so per-row vectors serialise the
    // workers.
    const GROUPS_PER_TASK: usize = 64;
    let mut result = vec![SC::Challenge::ZERO; padded];
    result
        .par_chunks_mut(pack_width * GROUPS_PER_TASK)
        .enumerate()
        .for_each(|(task, outs)| {
            let mut main_buf: Vec<PackedVal<SC>> = Vec::with_capacity(2 * main_width);
            let mut aux_buf: Vec<PackedChallenge<SC>> = Vec::with_capacity(2 * aux_cols);
            let mut base_constraints = Vec::with_capacity(n_base);
            let mut ext_constraints = Vec::with_capacity(n_ext);
            for (j, out) in outs.chunks_mut(pack_width).enumerate() {
                let group = task * GROUPS_PER_TASK + j;
                let i_start = group * pack_width;
                let range = i_start..i_start + pack_width;
                let is_first_row = *PackedVal::<SC>::from_slice(&sels.is_first_row[range.clone()]);
                let is_last_row = *PackedVal::<SC>::from_slice(&sels.is_last_row[range.clone()]);
                let is_transition =
                    *PackedVal::<SC>::from_slice(&sels.is_transition[range.clone()]);
                let inv_vanishing = *PackedVal::<SC>::from_slice(&sels.inv_vanishing[range]);

                main_buf.clear();
                main_buf.extend(
                    trace_on_quotient_domain.vertically_packed_row::<PackedVal<SC>>(i_start),
                );
                if main_next {
                    main_buf.extend(
                        trace_on_quotient_domain
                            .vertically_packed_row::<PackedVal<SC>>(i_start + next_step),
                    );
                } else {
                    main_buf.resize(2 * main_width, PackedVal::<SC>::ZERO);
                }
                let main = RowMajorMatrixView::new(main_buf.as_slice(), main_width);

                aux_buf.clear();
                if let Some(aux) = aux_on_quotient_domain {
                    for step in [0, next_step] {
                        aux_buf.extend((0..aux_base_width).step_by(ext_degree).map(|col| {
                            PackedChallenge::<SC>::from_basis_coefficients_fn(|d| {
                                PackedVal::<SC>::from_fn(|o| {
                                    aux.get((i_start + step + o) % aux_height, col + d).unwrap()
                                })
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
                base_constraints.clear();
                ext_constraints.clear();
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
                    base_constraints: core::mem::take(&mut base_constraints),
                    ext_constraints: core::mem::take(&mut ext_constraints),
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
                base_constraints = core::mem::take(&mut folder.inner.base_constraints);
                ext_constraints = core::mem::take(&mut folder.inner.ext_constraints);
                for (k, slot) in out.iter_mut().enumerate() {
                    *slot = quotient.extract(k);
                }
            }
        });
    result.truncate(quotient_size);
    result
}

/// The quotient matrix `[Q'_0 | .. | Q'_{k-1} | R | random codewords]` as a bit-reversed LDE on
/// Commits the merged quotient matrix (module docs): the stock PCS forms its LDE
/// ([`merged_quotient_lde`]); the streaming PCS ([`crate::stream`]) commits it from coefficients,
/// with the same commitment and proof.
pub trait MergedQuotientPcs<SC: StarkGenericConfig> {
    #[allow(clippy::type_complexity)]
    fn commit_merged_quotient(
        &self,
        quotient_domain: Domain<SC>,
        ext_trace_domain: Domain<SC>,
        quotient_flat: RowMajorMatrix<Val<SC>>,
        num_chunks: usize,
    ) -> Result<(Com<SC>, PcsProverData<SC>), PcsProverError<SC>>;
}

type PcsProverData<SC> = <<SC as StarkGenericConfig>::Pcs as Pcs<
    <SC as StarkGenericConfig>::Challenge,
    <SC as StarkGenericConfig>::Challenger,
>>::ProverData;

impl MergedQuotientPcs<StarkConfig> for MyPcs {
    fn commit_merged_quotient(
        &self,
        quotient_domain: Domain<StarkConfig>,
        ext_trace_domain: Domain<StarkConfig>,
        quotient_flat: RowMajorMatrix<F>,
        num_chunks: usize,
    ) -> Result<(Com<StarkConfig>, PcsProverData<StarkConfig>), PcsProverError<StarkConfig>> {
        let merged = merged_quotient_lde::<StarkConfig>(
            self,
            quotient_domain,
            ext_trace_domain,
            quotient_flat,
            num_chunks,
        )?;
        UnivariateStarkPcs::<EF, Challenger>::commit_ldes(self, vec![merged])
    }
}

impl MergedQuotientPcs<StreamConfig> for StreamHidingFriPcs {
    fn commit_merged_quotient(
        &self,
        quotient_domain: Domain<StreamConfig>,
        ext_trace_domain: Domain<StreamConfig>,
        quotient_flat: RowMajorMatrix<F>,
        num_chunks: usize,
    ) -> Result<(Com<StreamConfig>, PcsProverData<StreamConfig>), PcsProverError<StreamConfig>>
    {
        self.commit_merged_quotient_coeffs(
            quotient_domain,
            ext_trace_domain,
            quotient_flat,
            num_chunks,
        )
    }
}

/// `g K` (module docs). Without a zero-knowledge PCS: `[Q_0 | .. | Q_{k-1}]`.
pub fn merged_quotient_lde<SC: StarkGenericConfig>(
    pcs: &SC::Pcs,
    quotient_domain: Domain<SC>,
    ext_trace_domain: Domain<SC>,
    quotient_flat: RowMajorMatrix<Val<SC>>,
    num_chunks: usize,
) -> Result<RowMajorMatrix<Val<SC>>, PcsProverError<SC>> {
    let ext_degree = <SC::Challenge as BasedVectorSpace<Val<SC>>>::DIMENSION;
    let evals = quotient_domain.split_evals(num_chunks, quotient_flat);
    let domains = quotient_domain.split_domains(num_chunks);
    let chunks = pcs.get_quotient_ldes(domains.into_iter().zip(evals), num_chunks)?;
    let height = chunks[0].height();
    assert!(
        chunks
            .iter()
            .all(|c| c.height() == height && c.width() >= ext_degree)
    );
    let log_height = log2_strict_usize(height);
    // Upstream's randomizer. Its commitment is discarded unopened, but building it draws `R` and
    // the tree's salts in upstream's order, which the proof's later salts depend on.
    let random_data = if SC::Pcs::ZK {
        let (_, data) = pcs
            .get_opt_randomization_poly_commitment(core::iter::once(ext_trace_domain))?
            .expect("a zero-knowledge PCS has a randomizer");
        Some(data)
    } else {
        None
    };
    // On `g K` this is a natural-order view of the committed (bit-reversed) LDE: no copy, no DFT.
    let random = random_data.as_ref().map(|data| {
        let view = pcs.get_evaluations_on_domain_no_random(
            data,
            0,
            ext_trace_domain.create_disjoint_domain(height),
        );
        assert_eq!(view.height(), height, "randomizer LDE height");
        view
    });
    let random_width = random.as_ref().map_or(0, |r| r.width());
    let width = num_chunks * ext_degree + random_width;
    let mut values = Val::<SC>::zero_vec(width * height);
    values
        .par_chunks_mut(width)
        .enumerate()
        .for_each(|(row, out)| {
            for (i, chunk) in chunks.iter().enumerate() {
                let src = &chunk.values[row * chunk.width()..row * chunk.width() + ext_degree];
                out[i * ext_degree..(i + 1) * ext_degree].copy_from_slice(src);
            }
            if let Some(r) = &random {
                let natural = reverse_bits_len(row, log_height);
                for (o, v) in out[num_chunks * ext_degree..]
                    .iter_mut()
                    .zip(r.row(natural).expect("row in range"))
                {
                    *o = v;
                }
            }
        });
    Ok(RowMajorMatrix::new(values, width))
}
