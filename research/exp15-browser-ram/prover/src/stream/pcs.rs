//! Plonky3's `TwoAdicFriPcs`, committing and opening through a [`StreamMmcs`].

use std::marker::PhantomData;

use p3_commit::{
    CommitmentOpening, OpenedValues, OpeningRequest, Pcs, PeriodicLdeTable, PolynomialSpace,
    UnivariateStarkPcs,
};
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{
    BasedVectorSpace, ExtensionField, Field, PackedFieldExtension, PackedValue,
    PrimeCharacteristicRing, TwoAdicField, batch_multiplicative_inverse,
};
use p3_fri::verifier::FriError;
use p3_fri::{
    BatchMultiOpening, FriParameters, FriProof, FriProverError, PcsProverTranscript, PcsShape,
    TwoAdicFriFolding, TwoAdicFriFoldingForMmcs, build_periodic_lde_table_two_adic,
};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_maybe_rayon::prelude::*;
use p3_merkle_tree::MerkleTreeError;
use p3_util::{log2_strict_usize, reverse_slice_index_bits};

use super::{StreamData, StreamMmcs, coset_coefficients, coset_eval, leaf_point};
use crate::config::{Cap, ChallengeMmcs, Challenger, Dft, EF, EXT, F};

/// `TwoAdicFriPcs<F, Dft, StockMmcs, ChallengeMmcs>` with the same proofs, keeping coefficients
/// instead of LDEs.
#[derive(Clone, Debug)]
pub struct StreamFriPcs {
    pub(crate) dft: Dft,
    pub(crate) mmcs: StreamMmcs,
    pub(crate) fri: FriParameters<ChallengeMmcs>,
}

pub type StreamFriProof = FriProof<EF, ChallengeMmcs, F, Vec<BatchMultiOpening<F, StreamMmcs>>>;

/// `FriParameters::validate_input_height` (crate-private in Plonky3).
pub(crate) fn validate_input_height(
    fri: &FriParameters<ChallengeMmcs>,
    log_input_height: usize,
) -> Result<(), FriProverError> {
    if fri.log_final_poly_len == 0 {
        return Ok(());
    }
    let log_final_height = fri
        .log_final_poly_len
        .checked_add(fri.log_blowup)
        .ok_or(FriProverError::FinalHeightOverflow)?;
    if log_input_height <= log_final_height {
        return Err(FriProverError::InputHeightTooSmall {
            log_input_height,
            log_final_height,
        });
    }
    Ok(())
}

/// The columns of `coeffs` (coefficients, low degree first) evaluated at `x`.
fn eval_coeffs(coeffs: &RowMajorMatrix<F>, x: EF) -> Vec<EF> {
    const ROWS: usize = 1 << 10;
    let w = coeffs.width();
    coeffs
        .values
        .par_chunks(ROWS * w)
        .enumerate()
        .map(|(c, rows)| {
            let mut acc = EF::zero_vec(w);
            let mut pow = x.exp_u64((c * ROWS) as u64);
            for row in rows.chunks(w) {
                for (a, &v) in acc.iter_mut().zip(row) {
                    *a += pow * v;
                }
                pow *= x;
            }
            acc
        })
        .collect::<Vec<_>>()
        .into_iter()
        .fold(EF::zero_vec(w), |mut a, b| {
            a.iter_mut().zip(b).for_each(|(x, y)| *x += y);
            a
        })
}

/// Elements per batch inversion in [`StreamFriPcs::reduce`].
const INV_CHUNK: usize = 1 << 10;

/// One matrix's part in the batched FRI input.
struct Batched<'a> {
    poly: &'a RowMajorMatrix<F>,
    /// `α^{off}·α^j` for the matrix's first alpha offset, packed (as in `TwoAdicFriPcs::open`).
    powers: Vec<<EF as ExtensionField<F>>::ExtensionPacking>,
    /// Per opening point: index into the distinct points, `α^{off}·Σ α^j y_j`, and the factor
    /// relating this point's offset to the first point's.
    points: Vec<(usize, EF, Option<EF>)>,
}

impl StreamFriPcs {
    pub fn new(mmcs: StreamMmcs, fri: FriParameters<ChallengeMmcs>) -> Self {
        Self {
            dft: Dft::default(),
            mmcs,
            fri,
        }
    }

    /// Commit to polynomials given as coefficients (see [`StreamData::polys`]) of LDE height `2^log_height`.
    pub(crate) fn commit_coeffs(
        &self,
        polys: Vec<RowMajorMatrix<F>>,
        log_height: usize,
    ) -> (Cap, StreamData) {
        assert!(
            log_height >= self.fri.log_blowup,
            "committed LDE height is smaller than the blowup factor"
        );
        self.mmcs.commit_polys(polys, log_height)
    }

    /// The batched quotient `Σ α^{off}(y − p(x))/(z − x)` of the matrices of one height.
    ///
    /// Grouped by opening point `z`, the terms sum to `(W_z − G_z(x))/(z − x)` with
    /// `W_z = Σ α^{off}·Σ α^j y_j` and `G_z = Σ α^{off}·Σ α^j p_j`. Evaluation is linear, so
    /// `G_z` is formed once from the coefficients and only it (one extension-field polynomial,
    /// `EXT` base columns) is evaluated block by block, not every committed column.
    fn reduce(
        &self,
        log_height: usize,
        log_block: usize,
        mats: &[Batched<'_>],
        zs: &[EF],
    ) -> Vec<EF> {
        let n = 1usize << log_height;
        let log_b = log_block.min(log_height);
        let b = 1usize << log_b;
        let rows = mats.iter().map(|m| m.poly.height()).max().unwrap();
        let mut wz = vec![EF::ZERO; zs.len()];
        let mut gz: Vec<Vec<EF>> = vec![EF::zero_vec(rows); zs.len()];
        for mat in mats {
            let compressed: Vec<EF> = mat
                .poly
                .rowwise_packed_dot_product::<EF>(&mat.powers)
                .collect();
            for &(zi, weighted, rescale) in &mat.points {
                wz[zi] += weighted;
                match rescale {
                    None => gz[zi]
                        .par_iter_mut()
                        .zip(&compressed)
                        .for_each(|(g, &c)| *g += c),
                    Some(r) => gz[zi]
                        .par_iter_mut()
                        .zip(&compressed)
                        .for_each(|(g, &c)| *g += r * c),
                }
            }
        }
        // G_z for every z side by side, in base coordinates: `EXT` columns per point.
        let width = EXT * zs.len();
        let mut flat = F::zero_vec(rows * width);
        flat.par_chunks_mut(width).enumerate().for_each(|(i, row)| {
            for (zi, g) in gz.iter().enumerate() {
                row[zi * EXT..(zi + 1) * EXT].copy_from_slice(g[i].as_basis_coefficients_slice());
            }
        });
        drop(gz);
        let g_mat = RowMajorMatrix::new(flat, width);

        let mut reduced = EF::zero_vec(n);
        let mut omegas: Vec<F> = F::two_adic_generator(log_b).powers().take(b).collect();
        reverse_slice_index_bits(&mut omegas);
        for (t, out) in reduced.chunks_mut(b).enumerate() {
            let shift = leaf_point(log_height, t * b);
            let gs = F::GENERATOR * shift;
            let evals = coset_eval(&self.dft, &g_mat, shift, log_b, true);
            out.par_chunks_mut(INV_CHUNK)
                .zip(evals.values.par_chunks(INV_CHUNK * width))
                .zip(omegas.par_chunks(INV_CHUNK))
                .for_each(|((o, ev), ws)| {
                    for (zi, &z) in zs.iter().enumerate() {
                        // 1/(z − x) for the batch, by one inversion.
                        let denoms: Vec<EF> = ws.iter().map(|&w| z - gs * w).collect();
                        let inv = batch_multiplicative_inverse(&denoms);
                        for ((o, row), i) in o.iter_mut().zip(ev.chunks(width)).zip(inv) {
                            let g =
                                EF::from_basis_coefficients_slice(&row[zi * EXT..(zi + 1) * EXT])
                                    .unwrap();
                            *o += (wz[zi] - g) * i;
                        }
                    }
                });
        }
        reduced
    }
}

impl Pcs<EF, Challenger> for StreamFriPcs {
    type Domain = TwoAdicMultiplicativeCoset<F>;
    type Commitment = Cap;
    type ProverData = StreamData;
    type Proof = StreamFriProof;
    type Error = FriError<<ChallengeMmcs as p3_commit::Mmcs<EF>>::Error, MerkleTreeError>;
    type ProverError = FriProverError;

    fn natural_domain_for_degree(&self, degree: usize) -> Self::Domain {
        TwoAdicMultiplicativeCoset::new(F::ONE, log2_strict_usize(degree)).unwrap()
    }

    fn commit(
        &self,
        evaluations: impl IntoIterator<Item = (Self::Domain, RowMajorMatrix<F>)>,
    ) -> Result<(Cap, StreamData), FriProverError> {
        let mut log_height = None;
        let mut polys = Vec::new();
        for (domain, evals) in evaluations {
            assert_eq!(domain.size(), evals.height());
            let lh = domain.log_size() + self.fri.log_blowup;
            assert!(
                log_height.replace(lh).is_none_or(|h| h == lh),
                "a streaming commitment holds matrices of one height"
            );
            polys.push(coset_coefficients(&self.dft, evals, domain.shift()));
        }
        Ok(self.commit_coeffs(polys, log_height.expect("nothing to commit")))
    }

    fn open(
        &self,
        rounds: Vec<OpeningRequest<'_, StreamData, EF>>,
        challenger: &mut Challenger,
    ) -> Result<(OpenedValues<EF>, StreamFriProof), FriProverError> {
        for (batch, round) in rounds.iter().enumerate() {
            assert_eq!(round.prover_data.polys.len(), round.points.len());
            for (matrix, points) in round.points.iter().enumerate() {
                validate_input_height(&self.fri, round.prover_data.log_height)?;
                if points.is_empty() {
                    return Err(FriProverError::MatrixWithoutOpeningPoints { batch, matrix });
                }
            }
        }
        let t0 = crate::now_ms();
        let log_global_max_height = rounds
            .iter()
            .map(|r| r.prover_data.log_height)
            .max()
            .expect("No Matrices Supplied?");
        let global_max_width = rounds
            .iter()
            .flat_map(|r| r.prover_data.polys.iter().map(|p| p.width()))
            .max()
            .unwrap();

        // p(z) = c'(z/g).
        let g_inv = F::GENERATOR.inverse();
        let opened: OpenedValues<EF> = rounds
            .iter()
            .map(|r| {
                r.prover_data
                    .polys
                    .iter()
                    .zip(&r.points)
                    .map(|(p, points)| points.iter().map(|&z| eval_coeffs(p, z * g_inv)).collect())
                    .collect()
            })
            .collect();

        let t1 = crate::now_ms();
        let mut transcript = PcsProverTranscript::<Challenger, F, EF>::new(
            challenger,
            PcsShape::from_opened_values(&self.fri, &opened),
        );
        transcript.claimed_openings(&opened);
        let (alpha, batch_pow_witness) = transcript.batch_phase();
        let batch_pow_witness = batch_pow_witness.unwrap_or(F::ZERO);

        // Alpha offsets in the stock order: commitment, matrix, point; one running count per height.
        let packed_alpha_powers: Vec<_> =
            <EF as ExtensionField<F>>::ExtensionPacking::packed_ext_powers_capped(
                alpha,
                global_max_width,
            )
            .collect();
        let mut num_reduced = [0usize; 33];
        let mut by_height: Vec<(usize, usize, Vec<Batched<'_>>, Vec<EF>)> = Vec::new();
        for (round, values) in rounds.iter().zip(&opened) {
            let lh = round.prover_data.log_height;
            let slot = match by_height.iter().position(|(h, ..)| *h == lh) {
                Some(i) => i,
                None => {
                    by_height.push((
                        lh,
                        round.prover_data.log_block_for_open(),
                        Vec::new(),
                        Vec::new(),
                    ));
                    by_height.len() - 1
                }
            };
            let (_, log_block, mats, zs) = &mut by_height[slot];
            *log_block = (*log_block).min(round.prover_data.log_block_for_open());
            for ((poly, points), ys) in round
                .prover_data
                .polys
                .iter()
                .zip(&round.points)
                .zip(values)
            {
                let w = poly.width();
                let first = alpha.exp_u64(num_reduced[lh] as u64);
                let powers = packed_alpha_powers[..w.div_ceil(<F as Field>::Packing::WIDTH)]
                    .iter()
                    .map(|&p| p * first)
                    .collect();
                let mut pts = Vec::with_capacity(points.len());
                for (k, (&z, ys)) in points.iter().zip(ys).enumerate() {
                    let zi = zs.iter().position(|&x| x == z).unwrap_or_else(|| {
                        zs.push(z);
                        zs.len() - 1
                    });
                    let ysum: EF = ys.iter().zip(alpha.powers()).map(|(&y, a)| a * y).sum();
                    let weighted = alpha.exp_u64(num_reduced[lh] as u64) * ysum;
                    let rescale = (k > 0).then(|| alpha.exp_u64((k * w) as u64));
                    pts.push((zi, weighted, rescale));
                    num_reduced[lh] += w;
                }
                mats.push(Batched {
                    poly,
                    powers,
                    points: pts,
                });
            }
        }
        by_height.sort_by_key(|(h, ..)| std::cmp::Reverse(*h));
        let fri_input: Vec<Vec<EF>> = by_height
            .iter()
            .map(|(lh, lb, mats, zs)| self.reduce(*lh, *lb, mats, zs))
            .collect();
        drop(by_height);
        let t2 = crate::now_ms();

        let folding: TwoAdicFriFoldingForMmcs<F, StreamMmcs> = TwoAdicFriFolding(PhantomData);
        let proof = transcript.delegate(|ch| {
            p3_fri::prover::prove_fri(
                &folding,
                &self.fri,
                fri_input,
                ch,
                log_global_max_height,
                &rounds,
                &self.mmcs,
                batch_pow_witness,
            )
        });
        crate::trace_phase(&format!(
            "stream open: values {:.0} ms, batch {:.0} ms, fri {:.0} ms; heap live {} MiB, peak {} MiB",
            t1 - t0,
            t2 - t1,
            crate::now_ms() - t2,
            crate::mem::live() >> 20,
            crate::mem::peak() >> 20
        ));
        match proof {
            Ok(proof) => {
                transcript.finish();
                Ok((opened, proof))
            }
            Err(e) => {
                transcript.abort();
                Err(e)
            }
        }
    }

    fn verify(
        &self,
        _: Vec<CommitmentOpening<EF, Cap, Self::Domain>>,
        _: &StreamFriProof,
        _: &mut Challenger,
    ) -> Result<(), Self::Error> {
        unimplemented!("streamed proofs are the stock prover's: verify them with the stock PCS")
    }
}

impl UnivariateStarkPcs<EF, Challenger> for StreamFriPcs {
    type EvaluationsOnDomain<'a> = RowMajorMatrix<F>;
    const ZK: bool = false;

    fn log_max_trace_height(&self) -> usize {
        F::TWO_ADICITY
    }

    fn log_min_trace_height(&self) -> usize {
        0
    }

    fn commit_quotient(
        &self,
        quotient_domain: Self::Domain,
        quotient_evaluations: RowMajorMatrix<F>,
        num_chunks: usize,
    ) -> Result<(Cap, StreamData), FriProverError> {
        let evals = quotient_domain.split_evals(num_chunks, quotient_evaluations);
        let domains = quotient_domain.split_domains(num_chunks);
        self.commit(domains.into_iter().zip(evals))
    }

    fn get_quotient_ldes(
        &self,
        _: impl IntoIterator<Item = (Self::Domain, RowMajorMatrix<F>)>,
        _: usize,
    ) -> Result<Vec<RowMajorMatrix<F>>, FriProverError> {
        unimplemented!("a streaming PCS never forms quotient LDEs: commit_quotient")
    }

    fn commit_ldes(&self, _: Vec<RowMajorMatrix<F>>) -> Result<(Cap, StreamData), FriProverError> {
        unimplemented!("a streaming PCS never forms LDEs: commit_quotient")
    }

    fn get_evaluations_on_domain<'a>(
        &self,
        data: &'a StreamData,
        idx: usize,
        domain: Self::Domain,
    ) -> RowMajorMatrix<F> {
        coset_eval(
            &self.dft,
            &data.polys[idx],
            domain.shift() * F::GENERATOR.inverse(),
            domain.log_size(),
            false,
        )
    }

    fn build_periodic_lde_table(
        &self,
        periodic_cols: &[Vec<F>],
        trace_domain: Self::Domain,
        quotient_domain: Self::Domain,
    ) -> PeriodicLdeTable<F> {
        build_periodic_lde_table_two_adic(&self.dft, periodic_cols, &trace_domain, &quotient_domain)
    }
}
