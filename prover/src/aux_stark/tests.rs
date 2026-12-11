//! The merged quotient matrix, the transcript seed, and soundness checks of the aux phase.

use p3_air::{Air, AirBuilder, BaseAir, ExtensionBuilder, PermutationAirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_keccak::Keccak256Hash;
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::StarkShape;
use rand::SeedableRng;
use rand::rngs::StdRng;

use super::{AuxAir, AuxStarkShape, AuxVerificationError, NonCanonicalPublicInput, prove, verify};
use crate::stark_wire::StarkConfig;
use crate::{Challenger, EF, F, FriConfig, SeedRecorder, build_pcs};

const FRI: FriConfig = FriConfig {
    log_blowup: 2,
    log_final_poly_len: 2,
    max_log_arity: 3,
    num_queries: 8,
    batch_pow_bits: 4,
    commit_pow_bits: 4,
    query_pow_bits: 4,
};

fn config(seed: u64) -> StarkConfig {
    let (pcs, _) = build_pcs(&mut StdRng::seed_from_u64(seed), &FRI);
    StarkConfig::new(pcs, Challenger::from_hasher(vec![], Keccak256Hash {}))
        .with_ood_proof_of_work_bits(4)
}

/// `x_{i+1} = x_i^2 + y_i`, `y_{i+1} = x_i`, first row bound to the public values.
struct Square;

impl BaseAir<F> for Square {
    fn width(&self) -> usize {
        2
    }
    fn num_public_values(&self) -> usize {
        2
    }
}

impl AuxAir<F, EF> for Square {}

impl<AB: AirBuilder<F = F>> Air<AB> for Square {
    fn eval(&self, b: &mut AB) {
        let main = b.main();
        let pis = b.public_values();
        let (p0, p1) = (pis[0], pis[1]);
        let (l, n) = (main.current_slice(), main.next_slice());
        let (x, y): (AB::Expr, AB::Expr) = (l[0].into(), l[1].into());
        b.when_first_row().assert_eq(x.clone(), p0);
        b.when_first_row().assert_eq(y.clone(), p1);
        b.when_transition()
            .assert_eq(n[0], x.clone() * x.clone() + y);
        b.when_transition().assert_eq(n[1], x);
    }
}

fn square_trace(n: usize) -> (RowMajorMatrix<F>, Vec<F>) {
    let (mut x, mut y) = (F::from_u32(3), F::from_u32(5));
    let pis = vec![x, y];
    let mut v = Vec::with_capacity(2 * n);
    for _ in 0..n {
        v.extend([x, y]);
        (x, y) = (x * x + y, x);
    }
    (RowMajorMatrix::new(v, 2), pis)
}

/// Without an aux phase: proves and verifies, opens `k` chunks and the randomizer from one
/// quotient matrix, and binds every value in it.
#[test]
fn merged_quotient_matrix_proves_and_binds_each_column() {
    let (trace, pis) = square_trace(64);
    let proof = prove(&config(9), &Square, trace, &pis).unwrap();
    assert!(proof.commitments.aux.is_none());
    let ov = &proof.opened_values;
    assert_eq!(ov.quotient_chunks.len(), 4);
    assert!(ov.quotient_chunks.iter().all(|c| c.len() == 5));
    let random = ov.random.as_ref().expect("zero-knowledge PCS");
    assert_eq!(random.len(), 5);
    assert!(random.iter().any(|v| !v.is_zero()));
    verify(&config(0), &Square, &proof, &pis).unwrap();

    // Every opened coordinate of the merged matrix is bound, the randomizer's included.
    for (chunk, coord) in [(0, 0), (3, 4)] {
        let mut bad = prove(&config(9), &Square, square_trace(64).0, &pis).unwrap();
        bad.opened_values.quotient_chunks[chunk][coord] += EF::ONE;
        assert!(verify(&config(0), &Square, &bad, &pis).is_err());
    }
    for coord in [0, 4] {
        let mut bad = prove(&config(9), &Square, square_trace(64).0, &pis).unwrap();
        bad.opened_values.random.as_mut().unwrap()[coord] += EF::ONE;
        assert!(matches!(
            verify(&config(0), &Square, &bad, &pis),
            Err(AuxVerificationError::Pcs(_))
        ));
    }
    let mut short = prove(&config(9), &Square, square_trace(64).0, &pis).unwrap();
    short.opened_values.random = None;
    assert!(matches!(
        verify(&config(0), &Square, &short, &pis),
        Err(AuxVerificationError::Shape(_))
    ));
}

/// The protocol name and the aux shape both change the seed; nothing is shared with upstream.
#[test]
fn transcript_seed_is_distinct_from_upstream() {
    let shape = AuxStarkShape {
        log_ext_degree: 7,
        log_degree: 6,
        main_width: 2,
        num_public_values: 2,
        num_periodic_columns: 0,
        num_quotient_chunks: 4,
        opens_main_next_row: true,
        ood_pow_bits: 4,
        num_aux_challenges: 0,
        aux_width: 0,
        num_challenge_values: 0,
    };
    let (mut a, mut b) = (SeedRecorder::default(), SeedRecorder::default());
    shape.domain_separator::<F, EF>().seed(&mut a);
    StarkShape::new::<F, _>(&Square, 0, 7, 6, 4, true, 4)
        .domain_separator::<F, EF>()
        .seed(&mut b);
    assert_ne!(a.0, b.0);

    let aux_shape = AuxStarkShape {
        num_aux_challenges: 1,
        aux_width: 1,
        ..shape
    };
    let mut c = SeedRecorder::default();
    aux_shape.domain_separator::<F, EF>().seed(&mut c);
    assert_ne!(a.0, c.0, "the aux phase changes the transcript seed");
}

/// Running product `z_{i+1} = z_i * (gamma - x_i)`, closed against a verifier-computed
/// `prod_i (gamma - x_i)` for a public multiset `x`: a permutation check whose right-hand side is a
/// challenge-dependent value.
struct PublicMultiset {
    hook: Hook,
}

/// What the verifier-side `challenge_values` does.
#[derive(Clone, Copy, PartialEq)]
enum Hook {
    Honest,
    /// Returns a wrong value.
    WrongValue,
    /// Rejects the public inputs.
    Rejects,
}

const MULTISET_ROWS: usize = 64;

impl BaseAir<F> for PublicMultiset {
    fn width(&self) -> usize {
        1
    }
    fn num_public_values(&self) -> usize {
        MULTISET_ROWS
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
}

impl AuxAir<F, EF> for PublicMultiset {
    fn num_aux_challenges(&self) -> usize {
        1
    }
    fn aux_width(&self) -> usize {
        1
    }
    fn num_challenge_values(&self) -> usize {
        1
    }
    fn generate_aux_trace(
        &self,
        main: &RowMajorMatrix<F>,
        _: &[F],
        ch: &[EF],
    ) -> RowMajorMatrix<EF> {
        let mut z = EF::ONE;
        let col = main
            .values
            .iter()
            .map(|&x| {
                let cur = z;
                z *= ch[0] - x;
                cur
            })
            .collect();
        RowMajorMatrix::new(col, 1)
    }
    fn challenge_values(&self, pis: &[F], ch: &[EF]) -> Result<Vec<EF>, NonCanonicalPublicInput> {
        if self.hook == Hook::Rejects {
            return Err(NonCanonicalPublicInput);
        }
        let v: EF = pis.iter().map(|&x| ch[0] - x).product();
        Ok(vec![if self.hook == Hook::WrongValue {
            v + EF::ONE
        } else {
            v
        }])
    }
}

impl<AB: PermutationAirBuilder<F = F>> Air<AB> for PublicMultiset {
    fn eval(&self, b: &mut AB) {
        let x: AB::Expr = b.main().current_slice()[0].into();
        let gamma: AB::ExprEF = b.permutation_randomness()[0].into();
        let target: AB::ExprEF = b.permutation_values()[0].clone().into();
        let perm = b.permutation();
        let (z, z_next): (AB::ExprEF, AB::ExprEF) =
            (perm.current_slice()[0].into(), perm.next_slice()[0].into());
        let step = z.clone() * (gamma - x);
        b.when_first_row().assert_one_ext(z);
        b.when_transition().assert_eq_ext(z_next, step.clone());
        b.when_last_row().assert_eq_ext(step, target);
    }
}

fn multiset(order: impl Fn(usize) -> usize) -> (RowMajorMatrix<F>, Vec<F>) {
    let pis: Vec<F> = (0..MULTISET_ROWS as u32)
        .map(|i| F::from_u32(i * i + 7))
        .collect();
    let col = (0..MULTISET_ROWS).map(|i| pis[order(i)]).collect();
    (RowMajorMatrix::new(col, 1), pis)
}

#[test]
fn aux_phase_proves_and_binds_challenge_values() {
    let air = PublicMultiset { hook: Hook::Honest };
    let (trace, pis) = multiset(|i| (i * 5) % MULTISET_ROWS);
    let proof = prove(&config(1), &air, trace, &pis).unwrap();
    assert!(proof.commitments.aux.is_some());
    assert_eq!(proof.opened_values.aux_local.len(), 5);
    verify(&config(0), &air, &proof, &pis).unwrap();

    // The verifier recomputes the challenge-dependent value; a different one is rejected.
    let res = verify(
        &config(0),
        &PublicMultiset {
            hook: Hook::WrongValue,
        },
        &proof,
        &pis,
    );
    assert!(matches!(
        res,
        Err(AuxVerificationError::OodEvaluationMismatch)
    ));

    // Public inputs the hook rejects are rejected, whatever the proof.
    let res = verify(
        &config(0),
        &PublicMultiset {
            hook: Hook::Rejects,
        },
        &proof,
        &pis,
    );
    assert!(matches!(
        res,
        Err(AuxVerificationError::NonCanonicalPublicInput)
    ));

    // A tampered aux opening fails the PCS or the constraint identity.
    let mut bad = prove(
        &config(1),
        &air,
        multiset(|i| (i * 5) % MULTISET_ROWS).0,
        &pis,
    )
    .unwrap();
    bad.opened_values.aux_next[0] += EF::ONE;
    assert!(verify(&config(0), &air, &bad, &pis).is_err());

    // A proof for different public values does not verify.
    let mut other = pis.clone();
    other[0] += F::ONE;
    assert!(verify(&config(0), &air, &proof, &other).is_err());
}

/// A main trace that is not a permutation of the public multiset admits no accepting aux trace.
#[test]
fn aux_phase_rejects_a_false_statement() {
    let air = PublicMultiset { hook: Hook::Honest };
    let (trace, pis) = multiset(|i| if i == 3 { 4 } else { i });
    let proof = prove(&config(2), &air, trace, &pis).unwrap();
    assert!(verify(&config(0), &air, &proof, &pis).is_err());
}

#[test]
fn ext_columns_reassemble_base_coordinates() {
    let v: Vec<EF> = (0..5u32).map(|i| EF::from(F::from_u32(i + 1))).collect();
    let e = super::ext_columns::<F, EF>(&v)[0];
    let coeffs: &[F] = p3_field::BasedVectorSpace::<F>::as_basis_coefficients_slice(&e);
    assert_eq!(
        coeffs,
        (1..=5u32).map(F::from_u32).collect::<Vec<_>>().as_slice()
    );
    assert!(!e.is_zero());
}
