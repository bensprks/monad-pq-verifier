//! Experiment 12's LeanZK prover (`research-archive-exp12`, `research/lean-zk/prover/src/lean.rs`)
//! over KoalaBear⁵, generic over the PCS so the stock `TwoAdicFriPcs` and [`StreamFriPcs`] run
//! the same code from the same seeds.
//!
//! The layout, unchanged from Experiment 12: the trace's last `r_T` rows are random and the
//! constraints are divided by Z_H / Z_S; the quotient is split by powers of X into chunks of
//! degree < n with telescoping masks; one random codeword R sits beside the chunks; `aux`
//! extension columns stand in for a lookup bus. Every committed polynomial has degree < n.

use p3_challenger::{CanObserve, FieldChallenger, GrindingChallenger};
use p3_commit::{CommitmentOpening, OpeningRequest, Pcs, PolynomialSpace, UnivariateStarkPcs};
use p3_dft::TwoAdicSubgroupDft;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField64, TwoAdicField};
use p3_fri::TwoAdicFriPcs;
use p3_keccak::Keccak256Hash;
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_maybe_rayon::prelude::*;
use p3_uni_stark::{AirLayout, QuotientAir, StarkConfig, quotient_values, verify_constraints};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::config::{
    Cap, ChallengeMmcs, Challenger, Dft, EF, EXT, F, Fri, Seeds, StockMmcs, fri_params, stock_mmcs,
};
use crate::proxy::{ProxyAir, Shape};
use crate::stream::{StreamFriPcs, StreamMmcs, Streaming};

pub type StockLeanPcs = TwoAdicFriPcs<F, Dft, StockMmcs, ChallengeMmcs>;
pub type StockLeanProof = Proof<<StockLeanPcs as Pcs<EF, Challenger>>::Proof>;

pub fn stock_pcs(fri: &Fri, seeds: &Seeds) -> StockLeanPcs {
    StockLeanPcs::new(
        Dft::default(),
        stock_mmcs(fri.cap_height, seeds.input_mmcs),
        fri_params(fri, seeds.fri_mmcs),
    )
}

pub fn stream_pcs(fri: &Fri, seeds: &Seeds, streaming: Streaming) -> StreamFriPcs {
    StreamFriPcs::new(
        StreamMmcs::new(fri.cap_height, seeds.input_mmcs, streaming),
        fri_params(fri, seeds.fri_mmcs),
    )
}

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
    pub fn new(shape: &Shape, num_queries: usize, aux: usize) -> Self {
        let n = 1usize << shape.log_height;
        let random_rows = 2 * (num_queries + 2 * EXT);
        let quotient_masks = 2 * (num_queries + EXT);
        assert!(
            random_rows + 1 < n && quotient_masks < n,
            "trace too short for its masks"
        );
        let split = n - quotient_masks;
        // deg C(T) ≤ d(n − 1), so deg q ≤ (d − 1)n + |S| − d with |S| = r_T + 1.
        let coefficients = (shape.degree - 1) * n + random_rows + 2 - shape.degree;
        Self {
            random_rows,
            quotient_masks,
            chunks: coefficients.div_ceil(split),
            split,
            aux,
        }
    }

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

fn random_ef_rows(rng: &mut StdRng, rows: usize, ef_cols: usize) -> RowMajorMatrix<F> {
    let w = ef_cols * EXT;
    RowMajorMatrix::new((0..rows * w).map(|_| random_f(rng)).collect(), w)
}

fn transcript(shape: &Shape, layout: &Layout) -> Challenger {
    let mut c = Challenger::from_hasher(vec![], Keccak256Hash {});
    for v in [
        shape.log_height,
        shape.width,
        layout.random_rows,
        layout.quotient_masks,
        layout.chunks,
        layout.aux,
    ] {
        c.observe(F::from_usize(v));
    }
    c
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(bound = "O: Serialize + DeserializeOwned")]
pub struct Proof<O> {
    pub trace_commit: Cap,
    pub aux_commit: Option<Cap>,
    pub quotient_commit: Cap,
    pub ood_pow_witness: F,
    pub trace_local: Vec<EF>,
    pub trace_next: Vec<EF>,
    pub aux_local: Vec<EF>,
    pub aux_next: Vec<EF>,
    /// Quotient chunks then R, `EXT` base columns each, at ζ.
    pub quotient: Vec<EF>,
    pub opening: O,
}

/// Phase timings in milliseconds.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Timings {
    pub trace_commit: f64,
    pub quotient: f64,
    pub quotient_commit: f64,
    pub open: f64,
    pub total: f64,
    /// At the end of each phase: (phase, live heap bytes, peak heap bytes so far).
    pub heap: Vec<(&'static str, usize, usize)>,
}

impl Timings {
    fn mark(&mut self, phase: &'static str) {
        self.heap
            .push((phase, crate::mem::live(), crate::mem::peak()));
        crate::trace_phase(&format!(
            "{phase}: {} allocations so far",
            crate::mem::allocs()
        ));
    }
}

/// Prove the proxy AIR with `pcs`. The trace's last `random_rows` rows are overwritten with
/// randomness drawn from `seeds.prover`.
pub fn prove<P>(
    pcs: &P,
    fri: &Fri,
    air: &ProxyAir,
    layout: &Layout,
    mut trace: RowMajorMatrix<F>,
    seeds: &Seeds,
) -> Result<(Proof<P::Proof>, Timings), String>
where
    P: UnivariateStarkPcs<EF, Challenger, Domain = TwoAdicMultiplicativeCoset<F>, Commitment = Cap>
        + Clone,
    ProxyAir: QuotientAir<StarkConfig<P, EF, Challenger>>,
{
    let start = crate::now_ms();
    let mut t = Timings::default();
    let mut rng = StdRng::from_seed(seeds.prover);
    let shape = &air.shape;
    let (n, w) = (air.height(), shape.width);
    assert_eq!(trace.height(), n);
    let dft = Dft::default();
    let trace_domain = pcs.natural_domain_for_degree(n);
    let mut challenger = transcript(shape, layout);

    for row in n - layout.random_rows..n {
        for c in 0..w {
            trace.values[row * w + c] = random_f(&mut rng);
        }
    }
    let (trace_commit, trace_data) = pcs
        .commit([(trace_domain, trace)])
        .map_err(|e| format!("{e:?}"))?;
    challenger.observe(trace_commit.clone());
    let aux = if layout.aux > 0 {
        let _bus: EF = challenger.sample_algebra_element();
        let m = random_ef_rows(&mut rng, n, layout.aux);
        let (c, d) = pcs
            .commit([(trace_domain, m)])
            .map_err(|e| format!("{e:?}"))?;
        challenger.observe(c.clone());
        Some((c, d))
    } else {
        None
    };
    let alpha: EF = challenger.sample_algebra_element();
    t.trace_commit = crate::now_ms() - start;
    t.mark("trace_commit");

    // q = C·Z_S / Z_H on a coset big enough for its degree.
    let qstart = crate::now_ms();
    let big = (shape.degree * n).next_power_of_two();
    let quotient_domain = trace_domain.create_disjoint_domain(big);
    let on_quotient = pcs.get_evaluations_on_domain(&trace_data, 0, quotient_domain);
    let folded = quotient_values::<StarkConfig<P, EF, Challenger>, _, _>(
        pcs,
        air,
        &[],
        AirLayout::from_air::<F>(air),
        trace_domain,
        quotient_domain,
        &on_quotient,
        None,
        alpha,
    );
    drop(on_quotient);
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
    drop(folded);
    let coeffs = dft.coset_idft_batch(RowMajorMatrix::new(q, EXT), shift);
    let len = layout.quotient_len(shape);
    if coeffs.values[len * EXT..].iter().any(|v| !v.is_zero()) {
        return Err("the trace does not satisfy the constraints".into());
    }

    // Chunks q_j' = q_j − s_j + X^M s_{j+1}, evaluated on H, then R.
    let (m, r_q, chunks) = (layout.split, layout.quotient_masks, layout.chunks);
    let masks: Vec<Vec<F>> = (0..=chunks)
        .map(|j| {
            if j == 0 || j == chunks {
                vec![F::ZERO; r_q * EXT]
            } else {
                (0..r_q * EXT).map(|_| random_f(&mut rng)).collect()
            }
        })
        .collect();
    let width = (chunks + 1) * EXT;
    let mut qmat = F::zero_vec(n * width);
    for j in 0..chunks {
        let mut poly = F::zero_vec(n * EXT);
        let lo = (j * m).min(len) * EXT;
        let hi = ((j + 1) * m).min(len) * EXT;
        poly[..hi - lo].copy_from_slice(&coeffs.values[lo..hi]);
        for k in 0..r_q * EXT {
            poly[k] -= masks[j][k];
            poly[m * EXT + k] += masks[j + 1][k];
        }
        let evals = dft
            .dft_batch(RowMajorMatrix::new(poly, EXT))
            .to_row_major_matrix();
        for row in 0..n {
            qmat[row * width + j * EXT..row * width + (j + 1) * EXT]
                .copy_from_slice(&evals.values[row * EXT..(row + 1) * EXT]);
        }
    }
    drop(coeffs);
    for row in 0..n {
        for e in 0..EXT {
            qmat[row * width + chunks * EXT + e] = random_f(&mut rng);
        }
    }
    t.quotient = crate::now_ms() - qstart;
    t.mark("quotient");

    let cstart = crate::now_ms();
    let (quotient_commit, quotient_data) = pcs
        .commit([(trace_domain, RowMajorMatrix::new(qmat, width))])
        .map_err(|e| format!("{e:?}"))?;
    challenger.observe(quotient_commit.clone());
    t.quotient_commit = crate::now_ms() - cstart;
    t.mark("quotient_commit");

    let ostart = crate::now_ms();
    let ood_pow_witness = challenger.grind(fri.side_pow_bits);
    let zeta: EF = challenger.sample_algebra_element();
    let zeta_next = trace_domain.next_point(zeta).expect("two-adic");
    let mut requests: Vec<OpeningRequest<'_, P::ProverData, EF>> =
        vec![(&trace_data, vec![vec![zeta, zeta_next]]).into()];
    if let Some((_, d)) = &aux {
        requests.push((d, vec![vec![zeta, zeta_next]]).into());
    }
    requests.push((&quotient_data, vec![vec![zeta]]).into());
    let (opened, opening) = pcs
        .open(requests, &mut challenger)
        .map_err(|e| format!("{e:?}"))?;
    t.open = crate::now_ms() - ostart;
    t.mark("open");
    t.total = crate::now_ms() - start;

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

/// Verify a LeanZK proof with the stock PCS (Experiment 12's verifier).
pub fn verify(
    fri: &Fri,
    air: &ProxyAir,
    layout: &Layout,
    proof: &StockLeanProof,
) -> Result<(), String> {
    type Config = StarkConfig<StockLeanPcs, EF, Challenger>;
    let shape = &air.shape;
    let n = air.height();
    let pcs = stock_pcs(fri, &Seeds::fixed(0));
    let trace_domain = <StockLeanPcs as Pcs<EF, Challenger>>::natural_domain_for_degree(&pcs, n);
    let mut challenger = transcript(shape, layout);

    if proof.trace_local.len() != shape.width
        || proof.trace_next.len() != shape.width
        || proof.quotient.len() != (layout.chunks + 1) * EXT
        || proof.aux_commit.is_some() != (layout.aux > 0)
        || proof.aux_local.len() != layout.aux * EXT
        || proof.aux_next.len() != layout.aux * EXT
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

    let mut claims: Vec<CommitmentOpening<EF, Cap, _>> = vec![
        (
            proof.trace_commit.clone(),
            vec![(
                trace_domain,
                vec![
                    (zeta, proof.trace_local.clone()),
                    (zeta_next, proof.trace_next.clone()),
                ],
            )],
        )
            .into(),
    ];
    if let Some(c) = &proof.aux_commit {
        claims.push(
            (
                c.clone(),
                vec![(
                    trace_domain,
                    vec![
                        (zeta, proof.aux_local.clone()),
                        (zeta_next, proof.aux_next.clone()),
                    ],
                )],
            )
                .into(),
        );
    }
    claims.push(
        (
            proof.quotient_commit.clone(),
            vec![(trace_domain, vec![(zeta, proof.quotient.clone())])],
        )
            .into(),
    );
    Pcs::<EF, Challenger>::verify(&pcs, claims, &proof.opening, &mut challenger)
        .map_err(|e| format!("pcs: {e:?}"))?;

    // q(ζ) = Σ_j ζ^{jM} q_j'(ζ); the chunk masks cancel.
    let zeta_m = zeta.exp_u64(layout.split as u64);
    let mut q = EF::ZERO;
    let mut power = EF::ONE;
    for j in 0..layout.chunks {
        let chunk: EF = (0..EXT)
            .map(|e| {
                <EF as BasedVectorSpace<F>>::ith_basis_element(e).expect("basis")
                    * proof.quotient[j * EXT + e]
            })
            .sum();
        q += power * chunk;
        power *= zeta_m;
    }
    let z_s = layout
        .skipped_rows(n)
        .iter()
        .fold(EF::ONE, |acc, &s| acc * (zeta - s));
    if z_s.is_zero() {
        return Err("out-of-domain point in the trace domain".into());
    }
    verify_constraints::<Config, _, <StockLeanPcs as Pcs<EF, Challenger>>::Error>(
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

/// Verify serialised LeanZK proof bytes (from either prover) with the stock verifier.
pub fn verify_bytes(
    fri: &Fri,
    air: &ProxyAir,
    layout: &Layout,
    bytes: &[u8],
) -> Result<(), String> {
    let (proof, rest): (StockLeanProof, _) =
        postcard::take_from_bytes(bytes).map_err(|e| format!("decode: {e}"))?;
    if !rest.is_empty() {
        return Err("trailing bytes".into());
    }
    verify(fri, air, layout, &proof)
}
