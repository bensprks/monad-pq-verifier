//! Differential-test AIRs for the challenge (aux) phase: a LogUp lookup into a periodic table and a
//! bignum identity checked at a challenge against a verifier-computed value.

use std::borrow::Cow;

use monad_pq_prover::stark_gen::{AuxAir, CHALLENGE_BITS, NonCanonicalPublicInput};
use monad_pq_prover::{EF, F};
use p3_air::{Air, BaseAir, ExtensionBuilder, PermutationAirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;

/// `(byte, class)` table class: control 0, digit 1, letter 2, other printable 3, non-ASCII 4.
pub fn ascii_class(b: u32) -> u32 {
    match b {
        0x30..=0x39 => 1,
        0x41..=0x5a | 0x61..=0x7a => 2,
        0x20..=0x7e => 3,
        0x80.. => 4,
        _ => 0,
    }
}

/// LogUp of every row's `(byte, class)` into the period-256 table `(i, ascii_class(i))` held in
/// two periodic columns.
///
/// Main columns: `byte`, `class`, `mult` (multiplicity of table row `i`, nonzero only on rows
/// `< 256`). Challenges `beta` (tuple compression) and `gamma`. One aux column `s` with
/// `s_0 = 0`, `s_{i+1} = s_i + 1 / (gamma - q_i) - mult_i / (gamma - t_i)` and a wrap-around
/// closing constraint, all with denominators cleared.
///
/// Soundness of the argument (main trace committed before `beta, gamma`): the `D <= 2N` distinct
/// linear forms `gamma - x - beta * y` are distinct irreducibles of `EF[beta, gamma]`, so when the
/// queried multiset is not covered by the table with multiplicities (all counts `< p`), the
/// denominator-cleared sum is a nonzero polynomial of total degree `< D`; with the event that a
/// denominator vanishes this gives `eps <= (2D - 1) / |EF| < 4N / |EF|` (Schwartz-Zippel).
pub struct LogupAir {
    periodic: Vec<Vec<F>>,
}

impl LogupAir {
    pub fn new() -> Self {
        let bytes = (0..256).map(F::from_u32).collect();
        let classes = (0..256).map(|i| F::from_u32(ascii_class(i))).collect();
        Self {
            periodic: vec![bytes, classes],
        }
    }
}

impl BaseAir<F> for LogupAir {
    fn width(&self) -> usize {
        3
    }

    fn num_public_values(&self) -> usize {
        0
    }

    fn num_periodic_columns(&self) -> usize {
        2
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.periodic)
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
}

impl AuxAir<F, EF> for LogupAir {
    fn num_aux_challenges(&self) -> usize {
        2
    }

    fn aux_width(&self) -> usize {
        1
    }

    fn generate_aux_trace(
        &self,
        main: &RowMajorMatrix<F>,
        _: &[F],
        ch: &[EF],
    ) -> RowMajorMatrix<EF> {
        let (beta, gamma) = (ch[0], ch[1]);
        let n = main.values.len() / 3;
        let mut s = EF::ZERO;
        let mut col = Vec::with_capacity(n);
        for (i, row) in main.values.chunks_exact(3).enumerate() {
            col.push(s);
            let t = (i % 256) as u32;
            let d_q = gamma - (beta * row[1] + row[0]);
            let d_t = gamma - (beta * F::from_u32(ascii_class(t)) + F::from_u32(t));
            s += d_q.inverse() - d_t.inverse() * row[2];
        }
        assert_eq!(s, EF::ZERO, "lookup multiset is not covered by the table");
        RowMajorMatrix::new(col, 1)
    }

    fn aux_soundness_bits(&self, log_n: usize) -> Option<f64> {
        Some(CHALLENGE_BITS as f64 - (log_n + 2) as f64)
    }
}

impl<AB: PermutationAirBuilder<F = F>> Air<AB> for LogupAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let (byte, class, mult): (AB::Expr, AB::Expr, AB::Expr) =
            (local[0].into(), local[1].into(), local[2].into());
        let t_byte: AB::Expr = builder.periodic_values()[0].into();
        let t_class: AB::Expr = builder.periodic_values()[1].into();
        let ch = builder.permutation_randomness().to_vec();
        let (beta, gamma): (AB::ExprEF, AB::ExprEF) = (ch[0].into(), ch[1].into());
        let perm = builder.permutation();
        let s: AB::ExprEF = perm.current_slice()[0].into();
        let s_next: AB::ExprEF = perm.next_slice()[0].into();

        let d_q = gamma.clone() - (beta.clone() * class + byte);
        let d_t = gamma - (beta * t_class + t_byte);
        let step = d_t.clone() - d_q.clone() * mult;

        builder.when_first_row().assert_zero_ext(s.clone());
        builder
            .when_transition()
            .assert_zero_ext((s_next - s.clone()) * d_q.clone() * d_t.clone() - step.clone());
        builder
            .when_last_row()
            .assert_zero_ext(s * d_q * d_t + step);
    }
}

/// `n` rows of pseudo-random bytes with their classes and table multiplicities.
pub fn logup_trace(seed: u32, n: usize) -> (RowMajorMatrix<F>, Vec<F>) {
    assert!(n.is_power_of_two() && n >= 256);
    let bytes: Vec<u32> = (0..n as u32)
        .map(|i| (i.wrapping_mul(2654435761) ^ seed.wrapping_mul(40503)) >> 24)
        .collect();
    let mut mult = vec![0u32; n];
    for &b in &bytes {
        mult[b as usize] += 1;
    }
    let values = (0..n)
        .flat_map(|i| [bytes[i], ascii_class(bytes[i]), mult[i]])
        .map(F::from_u32)
        .collect();
    (RowMajorMatrix::new(values, 3), vec![])
}

/// Limbs per bignum and limb width in bits (`2^11`-adic, 176-bit operands).
pub const BIGNUM_LIMBS: usize = 16;
pub const LIMB_BITS: u32 = 11;

/// `a * b = q * N + r` as the polynomial identity
/// `a(X) b(X) - q(X) N(X) - r(X) = (X - 2^11) c(X)` checked at a challenge `gamma`, where
/// `N(gamma)` is a challenge-dependent value the verifier computes from the public limbs of `N`
/// (on chain: `_challengeValues` in `test/stark/BignumChallengeValues.sol`).
///
/// Row `i` holds coefficient `N - 1 - i` of `a, b, q, r, c` (main columns), so four aux columns
/// accumulate Horner sums `A, B, Q` and `D = r(gamma) + (gamma - 2^11) c(gamma)` that reach the
/// full evaluations on the last row, where `A * B - Q * N(gamma) - D = 0` is enforced.
///
/// Soundness of the identity check (main trace committed before `gamma`): a false identity is a
/// nonzero polynomial of degree `< 2N`, so `eps <= 2N / |EF|`. Limb range checks, which make the
/// polynomial identity imply the integer one, are out of scope for this plumbing test.
pub struct BignumAir;

impl BaseAir<F> for BignumAir {
    fn width(&self) -> usize {
        5
    }

    fn num_public_values(&self) -> usize {
        BIGNUM_LIMBS
    }
}

impl AuxAir<F, EF> for BignumAir {
    fn num_aux_challenges(&self) -> usize {
        1
    }

    fn aux_width(&self) -> usize {
        4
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
        let gamma = ch[0];
        let shift = gamma - F::from_u32(1 << LIMB_BITS);
        let mut acc = [EF::ZERO; 4];
        let mut values = Vec::with_capacity(main.values.len() / 5 * 4);
        for row in main.values.chunks_exact(5) {
            let terms = [
                EF::from(row[0]),
                EF::from(row[1]),
                EF::from(row[2]),
                shift * row[4] + row[3],
            ];
            for (a, t) in acc.iter_mut().zip(terms) {
                *a = *a * gamma + t;
            }
            values.extend_from_slice(&acc);
        }
        RowMajorMatrix::new(values, 4)
    }

    fn challenge_values(
        &self,
        public_values: &[F],
        ch: &[EF],
    ) -> Result<Vec<EF>, NonCanonicalPublicInput> {
        Ok(vec![
            public_values
                .iter()
                .rev()
                .fold(EF::ZERO, |acc, &n| acc * ch[0] + n),
        ])
    }

    fn aux_soundness_bits(&self, log_n: usize) -> Option<f64> {
        Some(CHALLENGE_BITS as f64 - (log_n + 1) as f64)
    }
}

impl<AB: PermutationAirBuilder<F = F>> Air<AB> for BignumAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let (local, next) = (main.current_slice(), main.next_slice());
        let gamma: AB::ExprEF = builder.permutation_randomness()[0].into();
        let n_gamma: AB::ExprEF = builder.permutation_values()[0].clone().into();
        let perm = builder.permutation();
        let (acc, acc_next) = (perm.current_slice(), perm.next_slice());
        let acc: Vec<AB::ExprEF> = acc.iter().map(|&v| v.into()).collect();
        let acc_next: Vec<AB::ExprEF> = acc_next.iter().map(|&v| v.into()).collect();
        let shift = gamma.clone() - AB::Expr::from(F::from_u32(1 << LIMB_BITS));
        let terms = |row: &[AB::Var]| -> [AB::ExprEF; 4] {
            let e = |i: usize| AB::ExprEF::from(row[i].into());
            [e(0), e(1), e(2), e(3) + shift.clone() * e(4)]
        };
        let (t, t_next) = (terms(local), terms(next));

        for i in 0..4 {
            builder
                .when_first_row()
                .assert_eq_ext(acc[i].clone(), t[i].clone());
            builder.when_transition().assert_eq_ext(
                acc_next[i].clone(),
                acc[i].clone() * gamma.clone() + t_next[i].clone(),
            );
        }
        builder.when_last_row().assert_zero_ext(
            acc[0].clone() * acc[1].clone() - acc[2].clone() * n_gamma - acc[3].clone(),
        );
    }
}

/// Little-endian 64-bit words, wide enough for a 352-bit product.
type Big = [u64; 6];

fn big_from_limbs(limbs: &[u32]) -> Big {
    let mut x = [0u64; 6];
    for (i, &l) in limbs.iter().enumerate() {
        let bit = i * LIMB_BITS as usize;
        x[bit / 64] |= u64::from(l) << (bit % 64);
        if bit % 64 + LIMB_BITS as usize > 64 {
            x[bit / 64 + 1] |= u64::from(l) >> (64 - bit % 64);
        }
    }
    x
}

fn big_limbs(x: &Big, n: usize) -> Vec<u32> {
    (0..n)
        .map(|i| {
            let bit = i * LIMB_BITS as usize;
            let mut v = x[bit / 64] >> (bit % 64);
            if bit % 64 + LIMB_BITS as usize > 64 {
                v |= x[bit / 64 + 1] << (64 - bit % 64);
            }
            (v & ((1 << LIMB_BITS) - 1)) as u32
        })
        .collect()
}

fn big_mul(a: &Big, b: &Big) -> Big {
    let mut out = [0u128; 7];
    for i in 0..3 {
        for j in 0..3 {
            let p = u128::from(a[i]) * u128::from(b[j]);
            out[i + j] += p & u128::from(u64::MAX);
            out[i + j + 1] += p >> 64;
        }
    }
    let mut x = [0u64; 6];
    let mut carry = 0u128;
    for k in 0..6 {
        let v = out[k] + carry;
        x[k] = v as u64;
        carry = v >> 64;
    }
    x
}

fn big_bit(x: &Big, i: usize) -> u64 {
    (x[i / 64] >> (i % 64)) & 1
}

fn big_ge(x: &Big, y: &Big) -> bool {
    x.iter().rev().cmp(y.iter().rev()) != core::cmp::Ordering::Less
}

fn big_sub(x: &mut Big, y: &Big) {
    let mut borrow = 0u64;
    for k in 0..6 {
        let (d, b1) = x[k].overflowing_sub(y[k]);
        let (d, b2) = d.overflowing_sub(borrow);
        x[k] = d;
        borrow = u64::from(b1 || b2);
    }
}

fn big_divrem(p: &Big, n: &Big) -> (Big, Big) {
    let (mut q, mut r) = ([0u64; 6], [0u64; 6]);
    for i in (0..384).rev() {
        for k in (1..6).rev() {
            r[k] = (r[k] << 1) | (r[k - 1] >> 63);
        }
        r[0] = (r[0] << 1) | big_bit(p, i);
        if big_ge(&r, n) {
            big_sub(&mut r, n);
            q[i / 64] |= 1 << (i % 64);
        }
    }
    (q, r)
}

fn signed(x: i128) -> F {
    let m = F::from_u64(x.unsigned_abs() as u64);
    if x < 0 { -m } else { m }
}

/// `n` rows for pseudo-random 176-bit `a, b < N`, with `q, r` from the integer division of `a * b`
/// by `N`; the public values are `N`'s limbs.
pub fn bignum_trace(seed: u32, n: usize) -> (RowMajorMatrix<F>, Vec<F>) {
    assert!(n.is_power_of_two() && n >= 2 * BIGNUM_LIMBS);
    let mut state = 0x9e37_79b9_u32 ^ seed;
    let mut limbs = |top: u32| -> Vec<u32> {
        (0..BIGNUM_LIMBS)
            .map(|i| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                let v = state & ((1 << LIMB_BITS) - 1);
                if i == BIGNUM_LIMBS - 1 { v.min(top) } else { v }
            })
            .collect()
    };
    let n_limbs: Vec<u32> = limbs(u32::MAX).into_iter().map(|v| v | 1).collect();
    let n_limbs: Vec<u32> = n_limbs[..BIGNUM_LIMBS - 1]
        .iter()
        .copied()
        .chain([(1 << LIMB_BITS) - 1])
        .collect();
    let a_limbs = limbs((1 << LIMB_BITS) - 2);
    let b_limbs = limbs((1 << LIMB_BITS) - 2);
    let (nb, ab, bb) = (
        big_from_limbs(&n_limbs),
        big_from_limbs(&a_limbs),
        big_from_limbs(&b_limbs),
    );
    let (q, r) = big_divrem(&big_mul(&ab, &bb), &nb);
    let (q_limbs, r_limbs) = (big_limbs(&q, BIGNUM_LIMBS), big_limbs(&r, BIGNUM_LIMBS));
    assert_eq!(big_from_limbs(&q_limbs), q, "quotient exceeds 16 limbs");

    // e(X) = a b - q N - r, then c = e / (X - 2^11) by synthetic division from the top.
    let mut e = vec![0i128; 2 * BIGNUM_LIMBS - 1];
    for i in 0..BIGNUM_LIMBS {
        for j in 0..BIGNUM_LIMBS {
            e[i + j] += i128::from(a_limbs[i]) * i128::from(b_limbs[j])
                - i128::from(q_limbs[i]) * i128::from(n_limbs[j]);
        }
        e[i] -= i128::from(r_limbs[i]);
    }
    let mut c = vec![0i128; 2 * BIGNUM_LIMBS - 2];
    let mut carry = 0i128;
    for k in (1..e.len()).rev() {
        carry = e[k] + carry * (1 << LIMB_BITS);
        c[k - 1] = carry;
    }
    assert_eq!(e[0] + c[0] * (1 << LIMB_BITS), 0, "a * b != q * N + r");

    let coeff = |v: &[u32], j: usize| v.get(j).map_or(F::ZERO, |&x| F::from_u32(x));
    let values = (0..n)
        .flat_map(|row| {
            let j = n - 1 - row;
            [
                coeff(&a_limbs, j),
                coeff(&b_limbs, j),
                coeff(&q_limbs, j),
                coeff(&r_limbs, j),
                c.get(j).map_or(F::ZERO, |&x| signed(x)),
            ]
        })
        .collect();
    (
        RowMajorMatrix::new(values, 5),
        n_limbs.into_iter().map(F::from_u32).collect(),
    )
}
