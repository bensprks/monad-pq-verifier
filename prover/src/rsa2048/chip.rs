//! One modular multiplication `a b = q N + r` over [`LIMBS`] limb rows.
//!
//! Limb row `j` holds coefficient `k = LIMBS - 1 - j` of `q`, `r` and the carries `c_k` (low half)
//! and `c_{k + LIMBS}` (high half), as [`SIGNS`] sign columns `s = 1 - 2 bit` (the AIR must pin each
//! to `s^2 = 1`): `q` and `r` 11 bits each, each carry `c + 2^19` 20 bits. Two Horner accumulators
//! run over the limb rows from the top coefficient down:
//!
//! - `R' = R gamma + r_k`, which holds `r(gamma)` after the last limb row;
//! - `E' = E gamma - N(gamma) q_k - r_k - (gamma - 2^11) (c_k + gamma^187 c_{k+187})`, which holds
//!   `e(gamma) = -(q(gamma) N(gamma) + r(gamma) + (gamma - 2^11) c(gamma))`.
//!
//! The step's identity is then `a(gamma) b(gamma) + e(gamma) = 0` ([`identity`]). With every limb in
//! range and `N`'s limbs below `2^11` (checked by the verifier's hook), it implies `a b = q N + r`
//! over the integers ([`super::arith`]). Which `a` and `b` a step multiplies, and how `r` chains into
//! the next step, is the composing AIR's choice.

use p3_field::{Algebra, PrimeCharacteristicRing};

use super::arith::{CARRY_BITS, CARRY_OFFSET, LIMB_BITS, LIMBS, MulStep};
use crate::F;

/// Offsets of `q`, `r` and the two carry halves within the sign columns.
pub const Q: usize = 0;
pub const R: usize = LIMB_BITS;
pub const CARRY_LO: usize = 2 * LIMB_BITS;
pub const CARRY_HI: usize = CARRY_LO + CARRY_BITS;
pub const SIGNS: usize = CARRY_HI + CARRY_BITS;
/// The row, counted from a step's first limb row, on which both accumulators are full.
pub const END_ROW: usize = LIMBS;

/// `sum_b 2^b bit_b` over sign columns `s_b = 1 - 2 bit_b`, as `(2^n - 1 - h) / 2` with
/// `h = sum_b 2^b s_b` by Horner from the top bit.
pub fn bits_value<E: PrimeCharacteristicRing + Clone>(signs: &[E]) -> E {
    // 2^-1 mod p.
    let half = E::from_u32(0x3f80_0001);
    let h = signs
        .iter()
        .rev()
        .fold(E::ZERO, |acc, s| acc.double() + s.clone());
    (E::from_u64((1 << signs.len()) - 1) - h) * half
}

/// The values a limb row's sign columns encode; carries already offset back to signed values.
pub struct Limbs<E> {
    pub q: E,
    pub r: E,
    pub carry_lo: E,
    pub carry_hi: E,
}

/// Reads a limb row from its sign columns (`signs[0..SIGNS]`).
pub fn limbs<E: PrimeCharacteristicRing + Clone>(signs: &[E]) -> Limbs<E> {
    let v = |start: usize, len: usize| bits_value(&signs[start..start + len]);
    let off = E::from_u64(CARRY_OFFSET as u64);
    Limbs {
        q: v(Q, LIMB_BITS),
        r: v(R, LIMB_BITS),
        carry_lo: v(CARRY_LO, CARRY_BITS) - off.clone(),
        carry_hi: v(CARRY_HI, CARRY_BITS) - off,
    }
}

/// `R gamma + r_k`.
pub fn r_next<B, E: Algebra<B> + Clone>(r: E, gamma: &E, limb: B) -> E {
    r * gamma.clone() + limb
}

/// `E gamma - N(gamma) q_k - r_k - (gamma - 2^11) (c_k + gamma^187 c_{k+187})`, with
/// `g187 = gamma^187`.
pub fn e_next<B, E: Algebra<B> + Clone>(e: E, gamma: &E, n_gamma: &E, g187: &E, l: Limbs<B>) -> E {
    // `(E - c) gamma - N(gamma) q - r + 2^11 c` with `c = c_k + gamma^187 c_{k+187}`.
    let c = g187.clone() * l.carry_hi + l.carry_lo;
    (e - c.clone()) * gamma.clone() - n_gamma.clone() * l.q - E::ONE * l.r
        + c * E::from_u64(1 << LIMB_BITS)
}

/// The step's identity on [`END_ROW`]: `a(gamma) b(gamma) + e(gamma)`, zero for a true step.
pub fn identity<E: PrimeCharacteristicRing>(a: E, b: E, e: E) -> E {
    a * b + e
}

/// Writes `value`'s low `len` bits into `signs[start..start + len]` (bit 1 is sign -1).
pub fn set_bits(signs: &mut [F], start: usize, len: usize, value: u64) {
    for b in 0..len {
        signs[start + b] = if value >> b & 1 == 1 {
            F::NEG_ONE
        } else {
            F::ONE
        };
    }
}

/// Writes limb `k` of `step` (for limb row `LIMBS - 1 - k`) into `signs[0..SIGNS]`.
pub fn set_mul_row(signs: &mut [F], step: &MulStep, k: usize) {
    set_bits(signs, Q, LIMB_BITS, u64::from(step.q[k]));
    set_bits(signs, R, LIMB_BITS, u64::from(step.r[k]));
    let carry = |i: usize| step.c.get(i).copied().unwrap_or(0) + CARRY_OFFSET;
    set_bits(signs, CARRY_LO, CARRY_BITS, carry(k) as u64);
    set_bits(signs, CARRY_HI, CARRY_BITS, carry(k + LIMBS) as u64);
}

/// The value of [`bits_value`] on a witness row, as an integer.
pub fn bits_int(signs: &[F], start: usize, len: usize) -> u64 {
    (0..len).fold(0, |acc, b| {
        acc | u64::from(signs[start + b] == F::NEG_ONE) << b
    })
}

/// [`limbs`] of a witness row.
pub fn limbs_of_row(signs: &[F]) -> Limbs<F> {
    let signed = |v: u64| {
        let c = v as i64 - CARRY_OFFSET;
        if c < 0 {
            -F::from_u64(c.unsigned_abs())
        } else {
            F::from_u64(c as u64)
        }
    };
    Limbs {
        q: F::from_u64(bits_int(signs, Q, LIMB_BITS)),
        r: F::from_u64(bits_int(signs, R, LIMB_BITS)),
        carry_lo: signed(bits_int(signs, CARRY_LO, CARRY_BITS)),
        carry_hi: signed(bits_int(signs, CARRY_HI, CARRY_BITS)),
    }
}
