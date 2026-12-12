//! Plonky3's `HidingFriPcs` over a [`StreamFriPcs`]: the same masks, drawn in the same order,
//! applied to coefficients.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use chacha20::ChaCha12Rng;
use p3_commit::{
    CommitmentOpening, OpenedValues, OpeningRequest, Pcs, PeriodicLdeTable, PolynomialSpace,
    UnivariateStarkPcs,
};
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, batch_multiplicative_inverse};
use p3_fri::{FriProverError, HidingFriProverError};
use p3_matrix::Matrix;
use p3_matrix::dense::{DenseMatrix, RowMajorMatrix};
use p3_matrix::horizontally_truncated::HorizontallyTruncated;
use p3_maybe_rayon::prelude::*;
use p3_util::log2_strict_usize;
use rand::{RngExt, SeedableRng};

use super::pcs::{StreamFriProof, validate_input_height};
use super::{StreamData, StreamFriPcs, coset_coefficients};
use crate::{Challenger, EF, F};

type Cap = p3_symmetric::MerkleCap<F, [u8; 32]>;

#[derive(Debug)]
pub struct StreamHidingFriPcs {
    inner: StreamFriPcs,
    num_random_codewords: usize,
    rng: Mutex<ChaCha12Rng>,
}

#[derive(Debug)]
pub struct StreamHidingData {
    inner: StreamData,
    preprocessed: bool,
    opened: AtomicBool,
    log_blowup: usize,
    random_columns: usize,
}

/// Cloning forks the mask keystream as `HidingFriPcs` does.
impl Clone for StreamHidingFriPcs {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            num_random_codewords: self.num_random_codewords,
            rng: Mutex::new(ChaCha12Rng::from_rng(&mut *self.rng.lock().unwrap())),
        }
    }
}

const DIM: usize = <EF as BasedVectorSpace<F>>::DIMENSION;

impl StreamHidingFriPcs {
    pub fn new(inner: StreamFriPcs, num_random_codewords: usize, seed: [u8; 32]) -> Self {
        Self {
            inner,
            num_random_codewords,
            rng: Mutex::new(ChaCha12Rng::from_seed(seed)),
        }
    }

    fn hiding_budget(&self, extension_degree: usize, num_points: usize) -> Option<usize> {
        extension_degree
            .checked_mul(num_points.max(1))?
            .checked_add(self.inner.fri.num_queries)?
            .checked_mul(2)
    }

    fn check_hiding_budget(
        &self,
        mask_height: usize,
        extension_degree: usize,
        num_points: usize,
    ) -> Result<(), HidingFriProverError> {
        if self.num_random_codewords < extension_degree {
            return Err(HidingFriProverError::InsufficientRandomCodewords {
                required: extension_degree,
                got: self.num_random_codewords,
            });
        }
        let required = self
            .hiding_budget(extension_degree, num_points)
            .ok_or(HidingFriProverError::BudgetOverflow)?;
        if required > mask_height {
            return Err(HidingFriProverError::HidingBudgetExceeded {
                mask_height,
                num_queries: self.inner.fri.num_queries,
                num_opening_points: num_points,
                extension_degree,
            });
        }
        Ok(())
    }

    fn lde_mask_height(&self, height: usize) -> usize {
        height
            .checked_shr(u32::try_from(self.inner.fri.log_blowup).unwrap_or(u32::MAX))
            .unwrap_or(0)
            / 2
    }

    fn wrap(&self, inner: StreamData, preprocessed: bool) -> StreamHidingData {
        StreamHidingData {
            inner,
            preprocessed,
            opened: AtomicBool::new(false),
            log_blowup: self.inner.fri.log_blowup,
            random_columns: self.num_random_codewords,
        }
    }

    /// `HidingFriPcs::get_quotient_ldes` up to its final DFT: each chunk's masked coefficients
    /// (the first `2h` rows; the stock prover zero-pads them to the LDE height).
    fn quotient_coefficients(
        &self,
        domains: Vec<TwoAdicMultiplicativeCoset<F>>,
        evaluations: Vec<RowMajorMatrix<F>>,
        num_chunks: usize,
    ) -> Result<Vec<RowMajorMatrix<F>>, HidingFriProverError> {
        assert!(
            num_chunks > 1,
            "num_chunks must be > 1 to preserve hiding (got {num_chunks})"
        );
        if domains.len() != num_chunks {
            return Err(HidingFriProverError::QuotientChunkCountMismatch {
                expected: num_chunks,
                got: domains.len(),
            });
        }
        for mat in &evaluations {
            self.check_hiding_budget(mat.height(), DIM, 1)?;
        }
        let cis = get_zp_cis(&domains);
        let last_chunk = num_chunks - 1;
        let last_chunk_ci_inv = cis[last_chunk].inverse();
        let mul_coeffs: Vec<F> = (0..last_chunk)
            .map(|i| cis[i] * last_chunk_ci_inv)
            .collect();
        let mut rng = ChaCha12Rng::from_rng(&mut *self.rng.lock().unwrap());
        let randomized: Vec<RowMajorMatrix<F>> = evaluations
            .into_iter()
            .map(|mat| mat.with_random_cols(self.num_random_codewords, &mut rng))
            .collect();
        let h = randomized[0].height();
        let w = randomized[0].width();
        let mut all_random_values: Vec<F> = (0..(randomized.len() - 1) * h * w)
            .map(|_| rng.random())
            .chain(core::iter::repeat_n(F::ZERO, h * w))
            .collect();
        for j in 0..last_chunk {
            let mul_coeff = mul_coeffs[j];
            for k in 0..h * w {
                let t = all_random_values[j * h * w + k] * mul_coeff;
                all_random_values[last_chunk * h * w + k] -= t;
            }
        }
        Ok(domains
            .into_iter()
            .zip(randomized)
            .enumerate()
            .map(|(i, (domain, evals))| {
                assert_eq!(domain.size(), evals.height());
                let shift = F::GENERATOR / domain.shift();
                let random_values = &all_random_values[i * h * w..(i + 1) * h * w];
                let mut c = coset_coefficients(&self.inner.dft, evals, domain.shift()).values;
                c.resize(2 * h * w, F::ZERO);
                let p = shift.exp_u64(h as u64);
                F::GENERATOR
                    .powers()
                    .take(h)
                    .enumerate()
                    .for_each(|(i, p_i)| {
                        for j in 0..w {
                            let mul_coeff = p_i * random_values[i * w + j];
                            c[i * w + j] -= mul_coeff;
                            c[(h + i) * w + j] += p * mul_coeff;
                        }
                    });
                RowMajorMatrix::new(c, w)
            })
            .collect())
    }
}

impl StreamHidingFriPcs {
    /// The aux-STARK's quotient matrix `[Q'_0 | .. | Q'_{k-1} | R | random codewords]`
    /// (`aux_stark` module docs), committed from its coefficients.
    ///
    /// The stock prover draws, in this order: the chunks' masks (`get_quotient_ldes`), `R`
    /// (`get_opt_randomization_poly_commitment`), the salts of a tree over `R` alone that it then
    /// discards, and the merged matrix's salts. Here the discarded tree's salts are drawn and
    /// skipped without hashing, so every later salt is the stock prover's.
    pub fn commit_merged_quotient_coeffs(
        &self,
        quotient_domain: TwoAdicMultiplicativeCoset<F>,
        ext_trace_domain: TwoAdicMultiplicativeCoset<F>,
        quotient_flat: RowMajorMatrix<F>,
        num_chunks: usize,
    ) -> Result<(Cap, StreamHidingData), HidingFriProverError> {
        let rows = ext_trace_domain.size();
        let log_height = log2_strict_usize(rows) + self.inner.fri.log_blowup;
        // The salt keystream is the tree's own generator, apart from the one the masks and the
        // randomizer draw from, so it advances on one thread while the others interpolate.
        let (coeffs, ()) = join(
            || {
                let evals = quotient_domain.split_evals(num_chunks, quotient_flat);
                let domains = quotient_domain.split_domains(num_chunks);
                let chunks = self.quotient_coefficients(domains, evals, num_chunks)?;
                self.check_hiding_budget(ext_trace_domain.size() / 2, DIM, 1)?;
                let random = DenseMatrix::rand(
                    &mut *self.rng.lock().unwrap(),
                    ext_trace_domain.size(),
                    self.num_random_codewords + DIM,
                );
                let random = coset_coefficients(&self.inner.dft, random, ext_trace_domain.shift());
                Ok::<_, HidingFriProverError>((chunks, random))
            },
            || self.inner.mmcs.skip_salts(1 << log_height),
        );
        let (chunks, random) = coeffs?;

        assert!(
            random.height() == rows
                && chunks
                    .iter()
                    .all(|c| c.height() == rows && c.width() >= DIM)
        );
        let random_width = random.width();
        let width = num_chunks * DIM + random_width;
        let mut values = F::zero_vec(rows * width);
        values
            .par_chunks_mut(width)
            .enumerate()
            .for_each(|(row, out)| {
                for (i, chunk) in chunks.iter().enumerate() {
                    let src = &chunk.values[row * chunk.width()..row * chunk.width() + DIM];
                    out[i * DIM..(i + 1) * DIM].copy_from_slice(src);
                }
                out[num_chunks * DIM..]
                    .copy_from_slice(&random.values[row * random_width..(row + 1) * random_width]);
            });
        drop(chunks);
        self.check_hiding_budget(self.lde_mask_height(1 << log_height), DIM, 1)?;
        let (cap, data) = self
            .inner
            .commit_coeffs(vec![RowMajorMatrix::new(values, width)], log_height);
        Ok((cap, self.wrap(data, false)))
    }
}

impl Pcs<EF, Challenger> for StreamHidingFriPcs {
    type Domain = TwoAdicMultiplicativeCoset<F>;
    type Commitment = Cap;
    type ProverData = StreamHidingData;
    type Proof = (OpenedValues<EF>, StreamFriProof);
    type Error = <StreamFriPcs as Pcs<EF, Challenger>>::Error;
    type ProverError = HidingFriProverError;

    fn natural_domain_for_degree(&self, degree: usize) -> Self::Domain {
        <StreamFriPcs as Pcs<EF, Challenger>>::natural_domain_for_degree(&self.inner, degree)
    }

    fn commit(
        &self,
        evaluations: impl IntoIterator<Item = (Self::Domain, RowMajorMatrix<F>)>,
    ) -> Result<(Cap, StreamHidingData), HidingFriProverError> {
        let evaluations: Vec<_> = evaluations.into_iter().collect();
        for (_, mat) in &evaluations {
            self.check_hiding_budget(mat.height(), DIM, 1)?;
        }
        let mut rng = ChaCha12Rng::from_rng(&mut *self.rng.lock().unwrap());
        let randomized: Vec<_> = evaluations
            .into_iter()
            .map(|(domain, mat)| {
                let w = mat.width();
                let mut r = mat.with_random_cols(w + 2 * self.num_random_codewords, &mut rng);
                r.width = w + self.num_random_codewords;
                (domain, r)
            })
            .collect();
        let (cap, data) = Pcs::<EF, Challenger>::commit(&self.inner, randomized)?;
        Ok((cap, self.wrap(data, false)))
    }

    fn open(
        &self,
        rounds: Vec<OpeningRequest<'_, StreamHidingData, EF>>,
        challenger: &mut Challenger,
    ) -> Result<(OpenedValues<EF>, Self::Proof), HidingFriProverError> {
        self.open_with_preprocessing(rounds, challenger, None)
    }

    fn verify(
        &self,
        _: Vec<CommitmentOpening<EF, Cap, Self::Domain>>,
        _: &Self::Proof,
        _: &mut Challenger,
    ) -> Result<(), Self::Error> {
        unimplemented!("streamed proofs are the stock prover's: verify them with the stock PCS")
    }
}

impl UnivariateStarkPcs<EF, Challenger> for StreamHidingFriPcs {
    type EvaluationsOnDomain<'a> = HorizontallyTruncated<F, RowMajorMatrix<F>>;
    const ZK: bool = true;

    fn log_max_trace_height(&self) -> usize {
        <StreamFriPcs as UnivariateStarkPcs<EF, Challenger>>::log_max_trace_height(&self.inner)
    }

    fn log_min_trace_height(&self) -> usize {
        <StreamFriPcs as UnivariateStarkPcs<EF, Challenger>>::log_min_trace_height(&self.inner)
    }

    fn commit_preprocessing(
        &self,
        evaluations: impl IntoIterator<Item = (Self::Domain, RowMajorMatrix<F>)>,
    ) -> Result<(Cap, StreamHidingData), HidingFriProverError> {
        let evaluations: Vec<_> = evaluations.into_iter().collect();
        for (_, mat) in &evaluations {
            self.check_hiding_budget(mat.height(), DIM, 1)?;
        }
        let padded: Vec<_> = evaluations
            .into_iter()
            .map(|(domain, mat)| {
                let w = mat.width();
                let mut p = mat.with_zero_cols(w);
                p.width = w;
                (domain, p)
            })
            .collect();
        let (cap, data) = Pcs::<EF, Challenger>::commit(&self.inner, padded)?;
        Ok((cap, self.wrap(data, true)))
    }

    fn commit_quotient(
        &self,
        quotient_domain: Self::Domain,
        quotient_evaluations: RowMajorMatrix<F>,
        num_chunks: usize,
    ) -> Result<(Cap, StreamHidingData), HidingFriProverError> {
        let evals = quotient_domain.split_evals(num_chunks, quotient_evaluations);
        let domains = quotient_domain.split_domains(num_chunks);
        let coeffs = self.quotient_coefficients(domains, evals, num_chunks)?;
        let log_height = log2_strict_usize(coeffs[0].height()) + self.inner.fri.log_blowup;
        for _ in &coeffs {
            self.check_hiding_budget(self.lde_mask_height(1 << log_height), DIM, 1)?;
        }
        let (cap, data) = self.inner.commit_coeffs(coeffs, log_height);
        Ok((cap, self.wrap(data, false)))
    }

    fn get_quotient_ldes(
        &self,
        _: impl IntoIterator<Item = (Self::Domain, RowMajorMatrix<F>)>,
        _: usize,
    ) -> Result<Vec<RowMajorMatrix<F>>, HidingFriProverError> {
        unimplemented!("a streaming PCS never forms quotient LDEs: commit_quotient")
    }

    fn commit_ldes(
        &self,
        _: Vec<RowMajorMatrix<F>>,
    ) -> Result<(Cap, StreamHidingData), HidingFriProverError> {
        unimplemented!("a streaming PCS never forms LDEs: commit_quotient")
    }

    fn get_evaluations_on_domain<'a>(
        &self,
        data: &'a StreamHidingData,
        idx: usize,
        domain: Self::Domain,
    ) -> Self::EvaluationsOnDomain<'a> {
        let evals = <StreamFriPcs as UnivariateStarkPcs<EF, Challenger>>::get_evaluations_on_domain(
            &self.inner,
            &data.inner,
            idx,
            domain,
        );
        let w = evals.width();
        HorizontallyTruncated::new(evals, w - self.num_random_codewords).unwrap()
    }

    fn get_evaluations_on_domain_no_random<'a>(
        &self,
        data: &'a StreamHidingData,
        idx: usize,
        domain: Self::Domain,
    ) -> Self::EvaluationsOnDomain<'a> {
        let evals = <StreamFriPcs as UnivariateStarkPcs<EF, Challenger>>::get_evaluations_on_domain(
            &self.inner,
            &data.inner,
            idx,
            domain,
        );
        let w = evals.width();
        HorizontallyTruncated::new(evals, w).unwrap()
    }

    fn open_with_preprocessing(
        &self,
        rounds: Vec<OpeningRequest<'_, StreamHidingData, EF>>,
        challenger: &mut Challenger,
        preprocessed_commitment: Option<usize>,
    ) -> Result<(OpenedValues<EF>, Self::Proof), HidingFriProverError> {
        for (round_idx, round) in rounds.iter().enumerate() {
            assert_eq!(
                round.prover_data.preprocessed,
                preprocessed_commitment == Some(round_idx),
                "preprocessing index must identify public preprocessing data"
            );
            assert_eq!(
                round.prover_data.log_blowup, self.inner.fri.log_blowup,
                "commitment blowup mismatch"
            );
            assert_eq!(
                round.prover_data.random_columns, self.num_random_codewords,
                "random column mismatch"
            );
            let data = &round.prover_data.inner;
            assert_eq!(data.polys.len(), round.points.len());
            for (matrix_idx, points) in round.points.iter().enumerate() {
                validate_input_height(&self.inner.fri, data.log_height)?;
                if points.is_empty() {
                    return Err(FriProverError::MatrixWithoutOpeningPoints {
                        batch: round_idx,
                        matrix: matrix_idx,
                    }
                    .into());
                }
                self.check_hiding_budget(
                    self.lde_mask_height(1 << data.log_height),
                    DIM,
                    points.len(),
                )?;
            }
        }
        // Consume before delegating, including duplicates and concurrent calls. Never
        // refund a mask budget on a downstream error. No other data is published here.
        for round in &rounds {
            if !round.prover_data.preprocessed {
                assert!(
                    !round.prover_data.opened.swap(true, Ordering::Relaxed),
                    "private commitment already opened"
                );
            }
        }
        let rounds = rounds
            .into_iter()
            .map(|round| OpeningRequest {
                prover_data: &round.prover_data.inner,
                points: round.points,
            })
            .collect();
        let (mut opened, inner_proof) =
            Pcs::<EF, Challenger>::open(&self.inner, rounds, challenger)?;
        let opened_rand = opened
            .iter_mut()
            .enumerate()
            .map(|(idx, round)| {
                round
                    .iter_mut()
                    .map(|mat| {
                        mat.iter_mut()
                            .map(|point| {
                                let nrc = if preprocessed_commitment == Some(idx) {
                                    0
                                } else {
                                    self.num_random_codewords
                                };
                                let split = point.len() - nrc;
                                point.drain(split..).collect()
                            })
                            .collect()
                    })
                    .collect()
            })
            .collect();
        Ok((opened, (opened_rand, inner_proof)))
    }

    fn get_opt_randomization_poly_commitment(
        &self,
        ext_trace_domains: impl IntoIterator<Item = Self::Domain>,
    ) -> Result<Option<(Cap, StreamHidingData)>, HidingFriProverError> {
        let domains: Vec<_> = ext_trace_domains.into_iter().collect();
        for domain in &domains {
            self.check_hiding_budget(domain.size() / 2, DIM, 1)?;
        }
        let random = domains
            .into_iter()
            .map(|domain| {
                let m = DenseMatrix::rand(
                    &mut *self.rng.lock().unwrap(),
                    domain.size(),
                    self.num_random_codewords + DIM,
                );
                (domain, m)
            })
            .collect::<Vec<_>>();
        let (cap, data) = Pcs::<EF, Challenger>::commit(&self.inner, random)?;
        Ok(Some((cap, self.wrap(data, false))))
    }

    fn build_periodic_lde_table(
        &self,
        periodic_cols: &[Vec<F>],
        trace_domain: Self::Domain,
        quotient_domain: Self::Domain,
    ) -> PeriodicLdeTable<F> {
        <StreamFriPcs as UnivariateStarkPcs<EF, Challenger>>::build_periodic_lde_table(
            &self.inner,
            periodic_cols,
            trace_domain,
            quotient_domain,
        )
    }
}

/// `HidingFriPcs`'s chunk normalisers: `1 / Π_{j≠i} Z_{D_j}(first point of D_i)`.
fn get_zp_cis(domains: &[TwoAdicMultiplicativeCoset<F>]) -> Vec<F> {
    batch_multiplicative_inverse(
        &domains
            .iter()
            .enumerate()
            .map(|(i, domain)| {
                domains
                    .iter()
                    .enumerate()
                    .filter(|(j, _)| *j != i)
                    .map(|(_, other)| other.vanishing_poly_at_point(domain.first_point()))
                    .product()
            })
            .collect::<Vec<_>>(),
    )
}
