//! LeanZK: Plonky3's FRI PCS and constraint folding under a leaner zero-knowledge layout.
//!
//! Experiment 10's baseline is uni-stark under `HidingFriPcs`: the trace is doubled
//! with interleaved random rows, every matrix carries `ext` random codewords and its
//! own salt, a separate tree holds the FRI randomizer, and the quotient is cut into
//! 2·next_pow2(d) chunks. This prover keeps the PCS ([`TwoAdicFriPcs`] over salted
//! Keccak-256 trees, one salt per leaf) and Plonky3's quotient and constraint code,
//! and changes only the zero-knowledge layout:
//!
//! - **Random trace rows.** The last `r_T` rows of the trace are uniformly random, and
//!   the constraints are divided by Z_H / Z_S, where S is those rows and the one
//!   before them. Nothing is doubled: every committed polynomial has degree < n, so
//!   FRI runs at the trace height with Plonky3's own proven bound.
//! - **Quotient split by powers of X.** q = C·Z_S / Z_H = Σ_j X^{jM} q_j with
//!   deg q_j < M = n − r_q. Chunk j is committed as q_j − s_j + X^M s_{j+1} with
//!   random s_j of degree < r_q (s_0 = s_c = 0), so the masks telescope away in
//!   Σ_j ζ^{jM} q_j'(ζ) and every chunk has degree < n.
//! - **One FRI mask.** A uniformly random R of degree < n sits in the quotient matrix
//!   and is opened at ζ, so the batched FRI polynomial carries (R − R(ζ))/(X − ζ).
//! - **Lookup stand-in.** `aux` extension columns, committed after the trace and
//!   opened at ζ and gζ like a LogUp bus, with random last rows. They are
//!   unconstrained: they stand for the bus in proof size only.
//!
//! Hiding budgets follow Plonky3's `HidingFriPcs::check_hiding_budget`:
//! r_T = 2·(queries + 2·ext) for columns opened at two points and
//! r_q = 2·(queries + ext) for the quotient chunks, opened at one.

use std::time::Instant;

use p3_challenger::{CanObserve, FieldChallenger, GrindingChallenger};
use p3_commit::{CommitmentOpening, ExtensionMmcs, Mmcs, OpeningRequest, Pcs, PolynomialSpace, UnivariateStarkPcs};
use p3_dft::TwoAdicSubgroupDft;
use p3_field::extension::{BinomialExtensionField, QuinticTrinomialExtensionField};
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField64, TwoAdicField};
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use p3_maybe_rayon::prelude::*;
use p3_uni_stark::{quotient_values, verify_constraints, AirLayout, StarkConfig};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::count::Count;
use crate::proxy::{ProxyAir, Shape};
use crate::stark::{Challenger, Compress, Dft, FieldHash, Fri, U64Hash, ValMmcs, F, SALT_ELEMS};

/// The lean layout's sizes for one shape and FRI setting.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Layout {
    /// Random trace rows at the end of the trace (r_T).
    pub random_rows: usize,
    /// Mask degree for the quotient chunks (r_q).
    pub quotient_masks: usize,
    /// Quotient chunks of degree < n.
    pub chunks: usize,
    /// Chunk split point M = n − r_q.
    pub split: usize,
    /// Lookup stand-in: extension columns opened at ζ and gζ.
    pub aux: usize,
}

impl Layout {
    pub fn new(shape: &Shape, ext: usize, num_queries: usize, aux: usize) -> Self {
        let n = 1usize << shape.log_height;
        let random_rows = 2 * (num_queries + 2 * ext);
        let quotient_masks = 2 * (num_queries + ext);
        assert!(random_rows + 1 < n && quotient_masks < n, "trace too short for its masks");
        let split = n - quotient_masks;
        // deg C(T) ≤ d(n − 1), so deg q ≤ (d − 1)n + |S| − d with |S| = r_T + 1.
        let coefficients = (shape.degree - 1) * n + random_rows + 2 - shape.degree;
        Self { random_rows, quotient_masks, chunks: coefficients.div_ceil(split), split, aux }
    }

    /// Rows the workload can use: all but the random rows and the row before them.
    pub fn usable_rows(&self, n: usize) -> usize {
        n - self.random_rows - 1
    }

    /// Coefficients the quotient may have.
    fn quotient_len(&self, shape: &Shape) -> usize {
        let n = 1usize << shape.log_height;
        (shape.degree - 1) * n + self.random_rows + 2 - shape.degree
    }

    /// Rows whose constraints are not enforced: the random rows and the row before.
    fn skipped_rows(&self, n: usize) -> Vec<F> {
        let g = F::two_adic_generator(n.trailing_zeros() as usize);
        let first = n - self.random_rows - 1;
        (first..n).map(|k| g.exp_u64(k as u64)).collect()
    }
}

fn random_f(rng: &mut StdRng) -> F {
    F::from_u32(rng.random_range(0..F::ORDER_U64 as u32))
}

macro_rules! lean_backend {
    ($name:ident, $degree:literal, $ef:ty) => {
        pub mod $name {
            use super::*;

            pub type EF = $ef;
            type ChallengeMmcs = ExtensionMmcs<F, EF, ValMmcs>;
            type LeanPcs = TwoAdicFriPcs<F, Dft, ValMmcs, ChallengeMmcs>;
            type Config = StarkConfig<LeanPcs, EF, Challenger>;
            type Commitment = <ValMmcs as Mmcs<F>>::Commitment;
            type PcsProof = <LeanPcs as Pcs<EF, Challenger>>::Proof;
            type PcsError = <LeanPcs as Pcs<EF, Challenger>>::Error;

            #[derive(Clone, Serialize, Deserialize)]
            pub struct Proof {
                pub trace_commit: Commitment,
                pub aux_commit: Option<Commitment>,
                pub quotient_commit: Commitment,
                pub ood_pow_witness: F,
                pub trace_local: Vec<EF>,
                pub trace_next: Vec<EF>,
                pub aux_local: Vec<EF>,
                pub aux_next: Vec<EF>,
                /// Quotient chunks then R, `ext` base columns each, at ζ.
                pub quotient: Vec<EF>,
                pub opening: PcsProof,
            }

            fn mmcs(cap_height: usize) -> ValMmcs {
                let u64_hash = U64Hash::new(KeccakF {});
                ValMmcs::new(
                    FieldHash::new(u64_hash),
                    Compress::new(u64_hash),
                    cap_height,
                    StdRng::from_seed(crate::os_seed()),
                )
            }

            fn pcs(fri: &Fri) -> LeanPcs {
                let params = FriParameters {
                    log_blowup: fri.log_blowup,
                    log_final_poly_len: fri.log_final_poly_len,
                    max_log_arity: fri.max_log_arity,
                    num_queries: fri.num_queries,
                    batch_proof_of_work_bits: fri.side_pow_bits,
                    commit_proof_of_work_bits: fri.commit_pow_bits,
                    query_proof_of_work_bits: fri.pow_bits,
                    mmcs: ChallengeMmcs::new(mmcs(fri.cap_height)),
                };
                LeanPcs::new(Dft::default(), mmcs(fri.cap_height), params)
            }

            fn challenger(shape: &Shape, layout: &Layout) -> Challenger {
                let mut c = Challenger::from_hasher(vec![], Keccak256Hash {});
                for v in [shape.log_height, shape.width, layout.random_rows, layout.quotient_masks, layout.chunks, layout.aux] {
                    c.observe(F::from_usize(v));
                }
                c
            }

            fn random_ef_rows(rng: &mut StdRng, rows: usize, ef_cols: usize) -> RowMajorMatrix<F> {
                let w = ef_cols * $degree;
                RowMajorMatrix::new((0..rows * w).map(|_| random_f(rng)).collect(), w)
            }

            /// Phase timings in milliseconds.
            #[derive(Clone, Debug, Default, Serialize)]
            pub struct Timings {
                pub trace_commit: f64,
                pub quotient: f64,
                pub quotient_commit: f64,
                pub open: f64,
                pub total: f64,
            }

            /// Prove the proxy AIR. The trace's last `random_rows` rows are overwritten
            /// with randomness. With `check` false a trace that breaks the constraints is
            /// proved anyway (the quotient is truncated), for rejection tests.
            pub fn prove(
                fri: &Fri,
                air: &ProxyAir,
                layout: &Layout,
                mut trace: RowMajorMatrix<F>,
                check: bool,
            ) -> Result<(Proof, Timings), String> {
                let start = Instant::now();
                let mut t = Timings::default();
                let mut rng = StdRng::from_seed(crate::os_seed());
                let shape = &air.shape;
                let (n, w) = (air.height(), shape.width);
                assert_eq!(trace.height(), n);
                let pcs = pcs(fri);
                let dft = Dft::default();
                let trace_domain = <LeanPcs as Pcs<EF, Challenger>>::natural_domain_for_degree(&pcs, n);
                let mut challenger = challenger(shape, layout);

                for row in n - layout.random_rows..n {
                    for c in 0..w {
                        trace.values[row * w + c] = random_f(&mut rng);
                    }
                }
                let (trace_commit, trace_data) =
                    Pcs::<EF, Challenger>::commit(&pcs, [(trace_domain, trace)]).map_err(|e| format!("{e:?}"))?;
                challenger.observe(trace_commit.clone());
                let aux = if layout.aux > 0 {
                    // A LogUp bus would draw its challenges here and commit its columns.
                    let _bus: EF = challenger.sample_algebra_element();
                    let m = random_ef_rows(&mut rng, n, layout.aux);
                    let (c, d) = Pcs::<EF, Challenger>::commit(&pcs, [(trace_domain, m)]).map_err(|e| format!("{e:?}"))?;
                    challenger.observe(c.clone());
                    Some((c, d))
                } else {
                    None
                };
                let alpha: EF = challenger.sample_algebra_element();
                t.trace_commit = start.elapsed().as_secs_f64() * 1e3;

                // q = C·Z_S / Z_H on a coset big enough for its degree.
                let qstart = Instant::now();
                let big = (shape.degree * n).next_power_of_two();
                let quotient_domain = trace_domain.create_disjoint_domain(big);
                let on_quotient = <LeanPcs as UnivariateStarkPcs<EF, Challenger>>::get_evaluations_on_domain(
                    &pcs,
                    &trace_data,
                    0,
                    quotient_domain,
                );
                let folded = quotient_values::<Config, _, _>(
                    &pcs,
                    air,
                    &[],
                    AirLayout::from_air::<F>(air),
                    trace_domain,
                    quotient_domain,
                    &on_quotient,
                    None,
                    alpha,
                );
                let skipped = layout.skipped_rows(n);
                let shift = quotient_domain.shift();
                let xs: Vec<F> = F::two_adic_generator(big.trailing_zeros() as usize)
                    .powers()
                    .take(big)
                    .map(|p| p * shift)
                    .collect();
                let q: Vec<F> = folded
                    .par_iter()
                    .zip(xs.par_iter())
                    .flat_map_iter(|(v, &x)| {
                        let z_s = skipped.iter().fold(F::ONE, |acc, &s| acc * (x - s));
                        <EF as BasedVectorSpace<F>>::as_basis_coefficients_slice(&(*v * z_s)).to_vec()
                    })
                    .collect();
                let coeffs = dft.coset_idft_batch(RowMajorMatrix::new(q, $degree), shift);
                let len = layout.quotient_len(shape);
                if check && coeffs.values[len * $degree..].iter().any(|v| !v.is_zero()) {
                    return Err("the trace does not satisfy the constraints".into());
                }

                // Chunks q_j' = q_j − s_j + X^M s_{j+1}, evaluated on H, then R.
                let (m, r_q, chunks) = (layout.split, layout.quotient_masks, layout.chunks);
                let masks: Vec<Vec<F>> = (0..=chunks)
                    .map(|j| {
                        if j == 0 || j == chunks {
                            vec![F::ZERO; r_q * $degree]
                        } else {
                            (0..r_q * $degree).map(|_| random_f(&mut rng)).collect()
                        }
                    })
                    .collect();
                let width = (chunks + 1) * $degree;
                let mut qmat = F::zero_vec(n * width);
                for j in 0..chunks {
                    let mut poly = F::zero_vec(n * $degree);
                    let lo = (j * m).min(len) * $degree;
                    let hi = ((j + 1) * m).min(len) * $degree;
                    poly[..hi - lo].copy_from_slice(&coeffs.values[lo..hi]);
                    for k in 0..r_q * $degree {
                        poly[k] -= masks[j][k];
                        poly[m * $degree + k] += masks[j + 1][k];
                    }
                    let evals = dft.dft_batch(RowMajorMatrix::new(poly, $degree)).to_row_major_matrix();
                    for row in 0..n {
                        qmat[row * width + j * $degree..row * width + (j + 1) * $degree]
                            .copy_from_slice(&evals.values[row * $degree..(row + 1) * $degree]);
                    }
                }
                for row in 0..n {
                    for e in 0..$degree {
                        qmat[row * width + chunks * $degree + e] = random_f(&mut rng);
                    }
                }
                t.quotient = qstart.elapsed().as_secs_f64() * 1e3;

                let cstart = Instant::now();
                let (quotient_commit, quotient_data) =
                    Pcs::<EF, Challenger>::commit(&pcs, [(trace_domain, RowMajorMatrix::new(qmat, width))])
                        .map_err(|e| format!("{e:?}"))?;
                challenger.observe(quotient_commit.clone());
                t.quotient_commit = cstart.elapsed().as_secs_f64() * 1e3;

                let ostart = Instant::now();
                let ood_pow_witness = challenger.grind(fri.side_pow_bits);
                let zeta: EF = challenger.sample_algebra_element();
                let zeta_next = trace_domain.next_point(zeta).expect("two-adic");
                let mut requests: Vec<OpeningRequest<'_, _, EF>> = vec![(&trace_data, vec![vec![zeta, zeta_next]]).into()];
                if let Some((_, d)) = &aux {
                    requests.push((d, vec![vec![zeta, zeta_next]]).into());
                }
                requests.push((&quotient_data, vec![vec![zeta]]).into());
                let (opened, opening) =
                    Pcs::<EF, Challenger>::open(&pcs, requests, &mut challenger).map_err(|e| format!("{e:?}"))?;
                t.open = ostart.elapsed().as_secs_f64() * 1e3;
                t.total = start.elapsed().as_secs_f64() * 1e3;

                let (aux_local, aux_next) = if aux.is_some() {
                    (opened[1][0][0].clone(), opened[1][0][1].clone())
                } else {
                    (vec![], vec![])
                };
                let proof = Proof {
                    trace_commit,
                    aux_commit: aux.map(|(c, _)| c),
                    quotient_commit,
                    ood_pow_witness,
                    trace_local: opened[0][0][0].clone(),
                    trace_next: opened[0][0][1].clone(),
                    aux_local,
                    aux_next,
                    quotient: opened.last().expect("quotient")[0][0].clone(),
                    opening,
                };
                Ok((proof, t))
            }

            pub fn verify(fri: &Fri, air: &ProxyAir, layout: &Layout, proof: &Proof) -> Result<(), String> {
                let shape = &air.shape;
                let n = air.height();
                let pcs = pcs(fri);
                let trace_domain = <LeanPcs as Pcs<EF, Challenger>>::natural_domain_for_degree(&pcs, n);
                let mut challenger = challenger(shape, layout);

                if proof.trace_local.len() != shape.width
                    || proof.trace_next.len() != shape.width
                    || proof.quotient.len() != (layout.chunks + 1) * $degree
                    || proof.aux_commit.is_some() != (layout.aux > 0)
                    || proof.aux_local.len() != layout.aux * $degree
                    || proof.aux_next.len() != layout.aux * $degree
                {
                    return Err("proof shape".into());
                }
                challenger.observe(proof.trace_commit.clone());
                if let Some(c) = &proof.aux_commit {
                    let _bus: EF = challenger.sample_algebra_element();
                    challenger.observe(c.clone());
                }
                let alpha: EF = challenger.sample_algebra_element();
                challenger.observe(proof.quotient_commit.clone());
                if !challenger.check_witness(fri.side_pow_bits, proof.ood_pow_witness) {
                    return Err("out-of-domain proof of work".into());
                }
                let zeta: EF = challenger.sample_algebra_element();
                let zeta_next = trace_domain.next_point(zeta).expect("two-adic");

                let mut claims: Vec<CommitmentOpening<EF, Commitment, _>> = vec![(
                    proof.trace_commit.clone(),
                    vec![(trace_domain, vec![(zeta, proof.trace_local.clone()), (zeta_next, proof.trace_next.clone())])],
                )
                    .into()];
                if let Some(c) = &proof.aux_commit {
                    claims.push(
                        (c.clone(), vec![(trace_domain, vec![(zeta, proof.aux_local.clone()), (zeta_next, proof.aux_next.clone())])])
                            .into(),
                    );
                }
                claims.push((proof.quotient_commit.clone(), vec![(trace_domain, vec![(zeta, proof.quotient.clone())])]).into());
                Pcs::<EF, Challenger>::verify(&pcs, claims, &proof.opening, &mut challenger)
                    .map_err(|e| format!("pcs: {e:?}"))?;

                // q(ζ) = Σ_j ζ^{jM} q_j'(ζ); the chunk masks cancel.
                let zeta_m = zeta.exp_u64(layout.split as u64);
                let mut q = EF::ZERO;
                let mut power = EF::ONE;
                for j in 0..layout.chunks {
                    let chunk: EF = (0..$degree)
                        .map(|e| <EF as BasedVectorSpace<F>>::ith_basis_element(e).expect("basis") * proof.quotient[j * $degree + e])
                        .sum();
                    q += power * chunk;
                    power *= zeta_m;
                }
                let z_s = layout.skipped_rows(n).iter().fold(EF::ONE, |acc, &s| acc * (zeta - s));
                if z_s.is_zero() {
                    return Err("out-of-domain point in the trace domain".into());
                }
                verify_constraints::<Config, _, PcsError>(
                    air,
                    0,
                    &proof.trace_local,
                    &proof.trace_next,
                    None,
                    None,
                    &[],
                    &[],
                    trace_domain,
                    zeta,
                    alpha,
                    q * z_s.inverse(),
                )
                .map_err(|e| format!("constraints: {e:?}"))
            }

            /// What a proof is made of, in the same parts as the baseline's count.
            pub fn count(proof: &Proof, postcard_bytes: usize, verified: bool) -> serde_json::Value {
                let fri = &proof.opening;
                let inputs: Vec<_> = fri
                    .input_openings
                    .iter()
                    .map(|b| {
                        let widths: Vec<usize> = b.opened_values[0].iter().map(Vec::len).collect();
                        json!({
                            "matrix_widths": widths,
                            "rows": Count::of(&b.opened_values),
                            "salts": Count::of(&b.opening_proof.0),
                            "digests": Count::of(&b.opening_proof.1),
                        })
                    })
                    .collect();
                let rounds: Vec<_> = fri
                    .commit_phase_openings
                    .iter()
                    .map(|r| {
                        json!({
                            "arity": r.sibling_values.first().map_or(0, |s| s.len() + 1),
                            "siblings": Count::of(&r.sibling_values),
                            "salts": Count::of(&r.opening_proof.0),
                            "digests": Count::of(&r.opening_proof.1),
                        })
                    })
                    .collect();
                let pow = Count::of(&fri.batch_pow_witness)
                    + Count::of(&fri.query_pow_witness)
                    + Count::of(&fri.commit_pow_witnesses)
                    + Count::of(&proof.ood_pow_witness);
                let ood = Count::of(&proof.trace_local)
                    + Count::of(&proof.trace_next)
                    + Count::of(&proof.aux_local)
                    + Count::of(&proof.aux_next)
                    + Count::of(&proof.quotient);
                json!({
                    "verified": verified,
                    "postcard_bytes": postcard_bytes,
                    "whole": Count::of(proof),
                    "commitments": Count::of(&proof.trace_commit) + Count::of(&proof.aux_commit)
                        + Count::of(&proof.quotient_commit) + Count::of(&fri.commit_phase_commits),
                    "ood_openings": ood,
                    "final_poly": Count::of(&fri.final_poly),
                    "pow_witnesses": pow,
                    "inputs": inputs,
                    "rounds": rounds,
                })
            }

            /// Prove `proofs` times, round-trip each proof through postcard, verify it,
            /// and count it; then check that tampered proofs and witnesses are rejected.
            pub fn prove_and_count(shape: &Shape, fri: &Fri, aux: usize, proofs: usize) -> serde_json::Value {
                let air = ProxyAir::new(shape.clone());
                let layout = Layout::new(shape, $degree, fri.num_queries, aux);
                let mut records = Vec::with_capacity(proofs);
                let mut last = None;
                for i in 0..proofs {
                    let (proof, timings) = prove(fri, &air, &layout, air.trace::<F>(i as u64), true).expect("prove");
                    let bytes = postcard::to_allocvec(&proof).expect("serialize");
                    let decoded: Proof = postcard::from_bytes(&bytes).expect("deserialize");
                    let vstart = Instant::now();
                    let verified = verify(fri, &air, &layout, &decoded);
                    let verify_ms = vstart.elapsed().as_secs_f64() * 1e3;
                    let mut record = count(&proof, bytes.len(), verified.is_ok());
                    record["verify_error"] = json!(verified.err());
                    record["prove_ms"] = json!(timings.total);
                    record["verify_ms"] = json!(verify_ms);
                    record["timings_ms"] = json!(timings);
                    records.push(record);
                    last = Some(proof);
                }
                let rejections = last.map(|p| rejections(fri, &air, &layout, &p));
                json!({
                    "shape": shape,
                    "ext": $degree,
                    "fri": fri,
                    "layout": layout,
                    "salt_elements": SALT_ELEMS,
                    "proofs": records,
                    "rejections": rejections,
                })
            }

            /// Each tampering must make the verifier reject.
            pub fn rejections(fri: &Fri, air: &ProxyAir, layout: &Layout, proof: &Proof) -> serde_json::Value {
                let rejected = |p: &Proof| verify(fri, air, layout, p).is_err();
                let mut out = serde_json::Map::new();
                let mut p = proof.clone();
                p.trace_local[0] += EF::ONE;
                out.insert("trace value at zeta".into(), json!(rejected(&p)));
                let mut p = proof.clone();
                p.trace_next[shape_last(&air.shape)] += EF::ONE;
                out.insert("trace value at g·zeta".into(), json!(rejected(&p)));
                let mut p = proof.clone();
                p.quotient[0] += EF::ONE;
                out.insert("quotient chunk value".into(), json!(rejected(&p)));
                let mut p = proof.clone();
                let last = p.quotient.len() - 1;
                p.quotient[last] += EF::ONE;
                out.insert("mask value".into(), json!(rejected(&p)));
                let mut p = proof.clone();
                p.ood_pow_witness += F::ONE;
                out.insert("out-of-domain proof of work".into(), json!(rejected(&p)));
                let mut p = proof.clone();
                if let Some(c) = p.opening.final_poly.first_mut() {
                    *c += EF::ONE;
                }
                out.insert("final polynomial".into(), json!(rejected(&p)));
                let mut p = proof.clone();
                p.opening.input_openings[0].opened_values[0][0][0] += F::ONE;
                out.insert("opened trace row".into(), json!(rejected(&p)));
                // A witness that breaks one constraint on an enforced row.
                let mut trace = air.trace::<F>(99);
                let row = layout.usable_rows(air.height()) / 2;
                trace.values[row * air.shape.width + air.shape.width - 1] += F::ONE;
                let forged = prove(fri, air, layout, trace, false).expect("prove");
                out.insert("unsatisfied constraint".into(), json!(rejected(&forged.0)));
                json!(out)
            }

            fn shape_last(shape: &Shape) -> usize {
                shape.width - 1
            }

            #[cfg(test)]
            mod tests {
                use super::*;

                fn small() -> (Shape, Fri) {
                    let shape = Shape { log_height: 9, width: 16, preprocessed_width: 0, degree: 3, constraints: 10 };
                    let fri = Fri {
                        log_blowup: 2,
                        num_queries: 20,
                        pow_bits: 1,
                        side_pow_bits: 1,
                        commit_pow_bits: 1,
                        max_log_arity: 3,
                        log_final_poly_len: 2,
                        cap_height: 1,
                    };
                    (shape, fri)
                }

                #[test]
                fn proofs_verify_and_tampering_is_rejected() {
                    let (shape, fri) = small();
                    for aux in [0, 2] {
                        let out = prove_and_count(&shape, &fri, aux, 2);
                        for p in out["proofs"].as_array().unwrap() {
                            assert!(p["verified"].as_bool().unwrap(), "{}", p["verify_error"]);
                        }
                        for (what, rejected) in out["rejections"].as_object().unwrap() {
                            assert!(rejected.as_bool().unwrap(), "{what} was accepted");
                        }
                    }
                }

                #[test]
                fn degree_two_uses_two_chunks() {
                    let (mut shape, fri) = small();
                    shape.degree = 2;
                    let layout = Layout::new(&shape, $degree, fri.num_queries, 0);
                    assert_eq!(layout.chunks, 2);
                    let out = prove_and_count(&shape, &fri, 0, 1);
                    assert!(out["proofs"][0]["verified"].as_bool().unwrap());
                }
            }
        }
    };
}

lean_backend!(d4, 4, BinomialExtensionField<F, 4>);
lean_backend!(d5, 5, QuinticTrinomialExtensionField<F>);

pub fn prove_and_count(shape: &Shape, ext: usize, fri: &Fri, aux: usize, proofs: usize) -> serde_json::Value {
    match ext {
        4 => d4::prove_and_count(shape, fri, aux, proofs),
        5 => d5::prove_and_count(shape, fri, aux, proofs),
        _ => panic!("extension degree must be 4 or 5"),
    }
}
