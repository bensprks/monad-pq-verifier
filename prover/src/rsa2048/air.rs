//! Test AIR: `s^65537 mod N = EM(digest)`, with the modulus `N` (187 limbs of 11 bits) and the
//! SHA-256 digest (16 limbs of 16 bits, most significant first) public and the signature `s`
//! private. `EM` is the PKCS#1 v1.5 encoding `00 01 FF.. 00 || DigestInfo(SHA-256) || digest`.
//!
//! Blocks of 256 rows: `S` (the limbs of `s` in the `r` columns), sixteen squarings `Q` and one
//! multiplication by `s` (`M`), then padding, over `2^13` rows. Each `Q`/`M` block is one
//! [`chip`] step whose `a` is the previous block's `r(gamma)`. The last `r(gamma)` equals
//! `EM(gamma)`, which the verifier's hook computes from the public digest; since `r` and `EM` are
//! both 187 limbs below `2^11`, that pins `r = EM`. `s` itself is not range-checked against `N`:
//! any representative that fits the limbs gives the same `s^65537 mod N`.

use std::borrow::Cow;

use num_bigint::BigUint;
use p3_air::{Air, AirBuilder, BaseAir, ExtensionBuilder, PermutationAirBuilder, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;

use super::arith::{self, LIMB_BITS, LIMBS, MODULUS_BYTES};
use super::chip::{self, SIGNS};
use crate::aux_stark::{AuxAir, NonCanonicalPublicInput};
use crate::stark_gen::CHALLENGE_BITS;
use crate::{EF, F};

pub const LOG_HEIGHT: usize = 13;
pub const BLOCK: usize = 256;
/// Squarings before the final multiplication (`65537 = 2^16 + 1`).
pub const SQUARINGS: usize = 16;

/// Main columns: the chip's sign columns, then block flags, the squaring count and a done flag.
pub const KS: usize = SIGNS;
pub const KQ: usize = SIGNS + 1;
pub const KM: usize = SIGNS + 2;
pub const QC: usize = SIGNS + 3;
pub const DONE: usize = SIGNS + 4;
pub const WIDTH: usize = SIGNS + 5;

/// Aux columns: `r(gamma)`, `e(gamma)`, the step's `a(gamma)` and `s(gamma)`.
pub const A_R: usize = 0;
pub const A_E: usize = 1;
pub const A_A: usize = 2;
pub const A_S: usize = 3;
pub const AUX_WIDTH: usize = 4;

/// Periodic columns (period [`BLOCK`]): limb rows, then one-hot first, end and last row.
pub const PER_LIMB: usize = 0;
pub const PER_FIRST: usize = 1;
pub const PER_END: usize = 2;
pub const PER_LAST: usize = 3;

/// Public inputs: the modulus limbs (least significant first), then the digest limbs.
pub const OFF_DIGEST: usize = LIMBS;
pub const DIGEST_LIMBS: usize = 16;
pub const NUM_PUBLIC: usize = LIMBS + DIGEST_LIMBS;

/// Challenge values: `N(gamma)` and `EM(gamma)`.
pub const CV_N: usize = 0;
pub const CV_EM: usize = 1;

pub struct Rsa2048Air {
    periodic: Vec<Vec<F>>,
}

impl Rsa2048Air {
    pub fn new() -> Self {
        let col = |f: &dyn Fn(usize) -> bool| (0..BLOCK).map(|j| F::from_bool(f(j))).collect();
        Self {
            periodic: vec![
                col(&|j| j < LIMBS),
                col(&|j| j == 0),
                col(&|j| j == chip::END_ROW),
                col(&|j| j == BLOCK - 1),
            ],
        }
    }
}

impl Default for Rsa2048Air {
    fn default() -> Self {
        Self::new()
    }
}

/// The public inputs for `modulus` (256 bytes, big-endian) and a SHA-256 `digest`.
pub fn public_inputs(modulus: &[u8], digest: &[u8; 32]) -> Vec<F> {
    let mut pv: Vec<F> = arith::limbs_of_be(modulus)
        .into_iter()
        .map(F::from_u32)
        .collect();
    pv.extend(
        digest
            .chunks(2)
            .map(|w| F::from_u32(u32::from(u16::from_be_bytes([w[0], w[1]])))),
    );
    pv
}

fn horner(limbs: impl DoubleEndedIterator<Item = F>, gamma: EF) -> EF {
    limbs.rev().fold(EF::ZERO, |acc, v| acc * gamma + v)
}

/// `N(gamma)` and `EM(gamma)` from the public inputs, rejecting what the verifier's hook
/// (`Rsa2048ChallengeValues`) rejects: modulus limbs of `2^11` or more (the no-wraparound bound of
/// `arith` assumes them below), a top limb other than 2 or 3 (a 2048-bit modulus), an even modulus,
/// and digest limbs of `2^16` or more.
pub fn challenge_values(pv: &[F], gamma: EF) -> Result<Vec<EF>, NonCanonicalPublicInput> {
    let limb = |i: usize| pv[i].as_canonical_u32();
    if pv.len() != NUM_PUBLIC
        || (0..LIMBS).any(|i| limb(i) >= 1 << LIMB_BITS)
        || !(2..=3).contains(&limb(LIMBS - 1))
        || limb(0) & 1 == 0
        || (OFF_DIGEST..NUM_PUBLIC).any(|i| limb(i) >= 1 << 16)
    {
        return Err(NonCanonicalPublicInput);
    }
    let n = horner(pv[..LIMBS].iter().copied(), gamma);
    let digest: Vec<u8> = pv[OFF_DIGEST..NUM_PUBLIC]
        .iter()
        .flat_map(|v| (v.as_canonical_u32() as u16).to_be_bytes())
        .collect();
    let em = arith::limbs_of_be(&arith::encoded_message(&digest.try_into().unwrap()));
    Ok(vec![n, horner(em.into_iter().map(F::from_u32), gamma)])
}

impl BaseAir<F> for Rsa2048Air {
    fn width(&self) -> usize {
        WIDTH
    }

    fn num_public_values(&self) -> usize {
        NUM_PUBLIC
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(4)
    }

    fn num_periodic_columns(&self) -> usize {
        self.periodic.len()
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.periodic)
    }
}

impl AuxAir<F, EF> for Rsa2048Air {
    fn num_aux_challenges(&self) -> usize {
        1
    }

    fn aux_width(&self) -> usize {
        AUX_WIDTH
    }

    fn num_challenge_values(&self) -> usize {
        2
    }

    fn generate_aux_trace(
        &self,
        main: &RowMajorMatrix<F>,
        public_values: &[F],
        challenges: &[EF],
    ) -> RowMajorMatrix<EF> {
        let values = challenge_values(public_values, challenges[0])
            .expect("public inputs rejected by challenge_values");
        aux_trace(main, &values, challenges[0])
    }

    fn challenge_values(
        &self,
        public_values: &[F],
        challenges: &[EF],
    ) -> Result<Vec<EF>, NonCanonicalPublicInput> {
        challenge_values(public_values, challenges[0])
    }

    /// The checks in `gamma` are 17 step identities of degree at most `2 * 373` and the final
    /// `r(gamma) = EM(gamma)` of degree 186: fewer than `2^5` identities of degree below `2^10`.
    fn aux_soundness_bits(&self, _log_n: usize) -> Option<f64> {
        Some(CHALLENGE_BITS as f64 - 15.0)
    }
}

/// The main trace for signature `s` under `modulus` (both 256 bytes, big-endian).
pub fn main_trace(modulus: &[u8], signature: &[u8]) -> RowMajorMatrix<F> {
    assert_eq!(modulus.len(), MODULUS_BYTES);
    let (n, s) = (
        BigUint::from_bytes_be(modulus),
        BigUint::from_bytes_be(signature),
    );
    let steps = arith::modexp_steps(&s, &n);
    assert_eq!(steps.len(), SQUARINGS + 1);
    let s_limbs = arith::limbs(&s);
    let h = 1 << LOG_HEIGHT;
    let mut values = vec![F::ZERO; h * WIDTH];
    for (i, row) in values.chunks_exact_mut(WIDTH).enumerate() {
        let (block, j) = (i / BLOCK, i % BLOCK);
        row[..SIGNS].fill(F::ONE);
        row[QC] = F::from_usize(block.saturating_sub(1).min(SQUARINGS));
        row[DONE] = F::from_bool(block > SQUARINGS + 1);
        match block {
            0 => row[KS] = F::ONE,
            b if b <= SQUARINGS => row[KQ] = F::ONE,
            b if b == SQUARINGS + 1 => row[KM] = F::ONE,
            _ => {}
        }
        if j < LIMBS {
            let k = LIMBS - 1 - j;
            if block == 0 {
                chip::set_bits(row, chip::R, LIMB_BITS, u64::from(s_limbs[k]));
            } else if block <= SQUARINGS + 1 {
                chip::set_mul_row(row, &steps[block - 1].2, k);
            }
        }
    }
    RowMajorMatrix::new(values, WIDTH)
}

/// The aux trace: the accumulators of every step, `a(gamma)` and `s(gamma)` held across blocks.
pub fn aux_trace(main: &RowMajorMatrix<F>, cv: &[EF], gamma: EF) -> RowMajorMatrix<EF> {
    let h = main.values.len() / WIDTH;
    let g187 = gamma.exp_u64(LIMBS as u64);
    let mut aux = vec![EF::ZERO; h * AUX_WIDTH];
    for i in 0..h - 1 {
        let r = &main.values[i * WIDTH..(i + 1) * WIDTH];
        let (j, a) = (i % BLOCK, i * AUX_WIDTH);
        let mut nx: [EF; AUX_WIDTH] = aux[a..a + AUX_WIDTH].try_into().unwrap();
        let (ks, kq, km) = (r[KS] == F::ONE, r[KQ] == F::ONE, r[KM] == F::ONE);
        if j < LIMBS && (ks || kq || km) {
            let l = chip::limbs_of_row(&r[..SIGNS]);
            nx[A_R] = chip::r_next(nx[A_R], &gamma, l.r);
            if kq || km {
                nx[A_E] = chip::e_next(nx[A_E], &gamma, &cv[CV_N], &g187, l);
            }
        }
        if j == BLOCK - 1 {
            if ks {
                nx[A_S] = aux[a + A_R];
            }
            nx[A_A] = aux[a + A_R];
            nx[A_R] = EF::ZERO;
            nx[A_E] = EF::ZERO;
        }
        aux[a + AUX_WIDTH..a + 2 * AUX_WIDTH].copy_from_slice(&nx);
    }
    RowMajorMatrix::new(aux, AUX_WIDTH)
}

fn pow<E: PrimeCharacteristicRing + Clone>(base: E, exp: usize) -> E {
    let (mut acc, mut sq, mut e) = (E::ONE, base, exp);
    while e > 0 {
        if e & 1 == 1 {
            acc *= sq.clone();
        }
        sq = sq.clone() * sq;
        e >>= 1;
    }
    acc
}

impl<AB: PermutationAirBuilder<F = F, EF = EF>> Air<AB> for Rsa2048Air {
    fn eval(&self, builder: &mut AB) {
        type E<AB> = <AB as AirBuilder>::Expr;
        type X<AB> = <AB as ExtensionBuilder>::ExprEF;
        let main = builder.main();
        let local: Vec<E<AB>> = main.current_slice().iter().map(|&v| v.into()).collect();
        let next: Vec<E<AB>> = main.next_slice().iter().map(|&v| v.into()).collect();
        let per: Vec<E<AB>> = builder
            .periodic_values()
            .iter()
            .map(|&v| v.into())
            .collect();
        let perm = builder.permutation();
        let a: Vec<X<AB>> = perm.current_slice().iter().map(|&v| v.into()).collect();
        let an: Vec<X<AB>> = perm.next_slice().iter().map(|&v| v.into()).collect();
        let gamma: X<AB> = builder.permutation_randomness()[0].into();
        let cv: Vec<X<AB>> = builder
            .permutation_values()
            .iter()
            .map(|v| v.clone().into())
            .collect();
        let x = |v: E<AB>| X::<AB>::from(v);
        let one = E::<AB>::ONE;
        let (l, n) = (|i: usize| local[i].clone(), |i: usize| next[i].clone());
        let (limb, first, end, last) = (
            per[PER_LIMB].clone(),
            per[PER_FIRST].clone(),
            per[PER_END].clone(),
            per[PER_LAST].clone(),
        );
        let tr = builder.is_transition();

        // Sign columns, flags and the block schedule `S Q^16 M` then padding.
        for i in 0..SIGNS {
            builder.assert_zero(l(i) * l(i) - one.clone());
        }
        let (ks, kq, km) = (l(KS), l(KQ), l(KM));
        let fk = ks.clone() + kq.clone() + km.clone();
        for f in [KS, KQ, KM, DONE] {
            builder.assert_bool(l(f));
        }
        builder.assert_bool(fk.clone());
        builder.when_first_row().assert_one(ks.clone());
        builder.when_first_row().assert_zero(l(QC));
        builder.when_first_row().assert_zero(l(DONE));
        for f in [KS, KQ, KM, QC, DONE] {
            builder.assert_zero(tr.clone() * (one.clone() - last.clone()) * (n(f) - l(f)));
        }
        let bnd = tr.clone() * last.clone();
        builder.assert_zero(bnd.clone() * n(KS));
        builder.assert_zero(bnd.clone() * (n(KQ) + n(KM) - ks.clone() - kq.clone()));
        builder.assert_zero(bnd.clone() * (n(QC) - l(QC) - kq.clone()));
        builder.assert_zero(bnd.clone() * (n(DONE) - l(DONE) - km.clone()));
        builder.assert_zero(km.clone() * (l(QC) - E::<AB>::from_usize(SQUARINGS)));
        builder.when_last_row().assert_one(l(DONE));

        // Accumulators.
        let row = chip::limbs(&local[..SIGNS]);
        let mul = kq.clone() + km.clone();
        let g187 = pow(gamma.clone(), LIMBS);
        builder.assert_zero_ext(x(first.clone() * fk.clone()) * a[A_R].clone());
        builder.assert_zero_ext(x(first.clone() * mul.clone()) * a[A_E].clone());
        builder.assert_zero_ext(
            x(fk.clone() * limb.clone())
                * (an[A_R].clone() - chip::r_next(a[A_R].clone(), &gamma, row.r.clone())),
        );
        builder.assert_zero_ext(
            x(mul.clone() * limb.clone())
                * (an[A_E].clone() - chip::e_next(a[A_E].clone(), &gamma, &cv[CV_N], &g187, row)),
        );
        let hold = (one.clone() - limb) * (one.clone() - last.clone());
        builder.assert_zero_ext(x(fk.clone() * hold.clone()) * (an[A_R].clone() - a[A_R].clone()));
        builder.assert_zero_ext(x(mul.clone() * hold) * (an[A_E].clone() - a[A_E].clone()));

        // Chaining: each step's `a` is the previous block's `r`; `s` is the first block's `r`.
        builder.assert_zero_ext(
            x(fk.clone() * (one.clone() - last.clone())) * (an[A_A].clone() - a[A_A].clone()),
        );
        builder
            .assert_zero_ext(x(bnd.clone() * (n(KQ) + n(KM))) * (an[A_A].clone() - a[A_R].clone()));
        builder.assert_zero_ext(x(bnd * ks) * (an[A_S].clone() - a[A_R].clone()));
        builder.assert_zero_ext(
            x(kq.clone() + km.clone() * (one - last)) * (an[A_S].clone() - a[A_S].clone()),
        );

        // Step identities and the encoded message.
        builder.assert_zero_ext(
            x(end.clone() * kq) * chip::identity(a[A_A].clone(), a[A_A].clone(), a[A_E].clone()),
        );
        builder.assert_zero_ext(
            x(end.clone() * km.clone())
                * chip::identity(a[A_A].clone(), a[A_S].clone(), a[A_E].clone()),
        );
        builder.assert_zero_ext(x(end * km) * (a[A_R].clone() - cv[CV_EM].clone()));
    }
}
