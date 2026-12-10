//! RSA-2048 witness arithmetic over 187 limbs of 11 bits.
//!
//! Each modular multiplication `a * b = q * N + r` is checked as the polynomial identity
//! `a(X) b(X) - q(X) N(X) - r(X) = (X - 2^11) c(X)` at a random challenge.
//!
//! # No wraparound
//!
//! With every limb of `a, b, q, r, N` in `[0, 2^11)`, coefficient `k` of `e = a b - q N - r` is a
//! difference of two sums of at most 187 products below `2^22`, minus `r_k`, so
//! `|e_k| <= 187 * 2047^2 + 2047 = 783,571,130`. The honest carries `c_k = (e_{k+1} + 2^11 c_{k+1})`
//! (synthetic division from the top) satisfy `|c_k| < |e|_max / (2^11 - 1) < 382,800 < 2^19`, and
//! the AIR range-checks each `c_k + 2^19` to 20 bits, so `|c_k| <= 2^19`. Coefficient-wise the
//! identity reads `e_k = c_{k-1} - 2^11 c_k (mod p)`, and
//! `|e_k - c_{k-1} + 2^11 c_k| <= 783,571,130 + 524,288 + 2048 * 524,288 = 1,857,837,242 < p`
//! (`p = 2,130,706,433`), so it holds over the integers; evaluating at `X = 2^11` gives
//! `a b = q N + r` exactly.

use num_bigint::BigUint;

pub const LIMB_BITS: usize = 11;
pub const LIMBS: usize = 187;
/// Carries are offset by this to make them non-negative 20-bit values.
pub const CARRY_OFFSET: i64 = 1 << 19;
pub const CARRY_BITS: usize = 20;
pub const MODULUS_BYTES: usize = 256;

pub fn limbs(x: &BigUint) -> Vec<u32> {
    let bytes = x.to_bytes_le();
    (0..LIMBS)
        .map(|i| {
            let mut v = 0u32;
            for b in 0..LIMB_BITS {
                let bit = i * LIMB_BITS + b;
                let byte = bytes.get(bit / 8).copied().unwrap_or(0);
                v |= u32::from((byte >> (bit % 8)) & 1) << b;
            }
            v
        })
        .collect()
}

pub fn limbs_of_be(bytes: &[u8]) -> Vec<u32> {
    limbs(&BigUint::from_bytes_be(bytes))
}

/// One step's witness: limbs of `q`, `r` and the carries `c_k` (`k = 0..372`).
pub struct MulStep {
    pub q: Vec<u32>,
    pub r: Vec<u32>,
    pub c: Vec<i64>,
}

/// `a * b = q * n + r` with `0 <= r < n`, and the carries of `a b - q n - r = (X - 2^11) c(X)`.
pub fn mul_step(a: &BigUint, b: &BigUint, n: &BigUint) -> MulStep {
    let p = a * b;
    let (q, r) = (&p / n, &p % n);
    let (al, bl, ql, rl, nl) = (limbs(a), limbs(b), limbs(&q), limbs(&r), limbs(n));
    assert!(
        q.bits() as usize <= LIMBS * LIMB_BITS,
        "quotient exceeds 187 limbs"
    );
    let mut e = vec![0i64; 2 * LIMBS - 1];
    for i in 0..LIMBS {
        for j in 0..LIMBS {
            e[i + j] += i64::from(al[i]) * i64::from(bl[j]) - i64::from(ql[i]) * i64::from(nl[j]);
        }
        e[i] -= i64::from(rl[i]);
    }
    let c = carries(&e);
    MulStep { q: ql, r: rl, c }
}

/// `c = e / (X - 2^11)` by synthetic division from the top; panics if the remainder is nonzero.
pub fn carries(e: &[i64]) -> Vec<i64> {
    let mut c = vec![0i64; e.len() - 1];
    let mut carry = 0i64;
    for k in (1..e.len()).rev() {
        carry = e[k] + carry * (1 << LIMB_BITS);
        c[k - 1] = carry;
    }
    assert_eq!(e[0] + c[0] * (1 << LIMB_BITS), 0, "identity does not hold");
    for &x in &c {
        assert!(x.abs() < CARRY_OFFSET, "carry out of range");
    }
    c
}

/// Witness of `s < n`: `t = n - 1 - s` and the borrow bits `b_k` of
/// `s + t + 1 - n = (X - 2^11) c'(X)` with `c'_k = -b_k`.
pub fn less_than(s: &BigUint, n: &BigUint) -> (Vec<u32>, Vec<u32>) {
    assert!(s < n, "signature is not below the modulus");
    let t = n - s - BigUint::from(1u32);
    let (sl, tl, nl) = (limbs(s), limbs(&t), limbs(n));
    let mut e = vec![0i64; LIMBS];
    for k in 0..LIMBS {
        e[k] = i64::from(sl[k]) + i64::from(tl[k]) - i64::from(nl[k]);
    }
    e[0] += 1;
    let c = carries(&e);
    let bits: Vec<u32> = c
        .iter()
        .map(|&x| {
            assert!(x == 0 || x == -1);
            u32::from(x == -1)
        })
        .chain([0])
        .collect();
    (tl, bits)
}

/// The 17 steps of `s^65537 mod n`: 16 squarings, then one multiplication by `s`. Returns each
/// step's `(a, b)` operands and witness; the last `r` is `s^65537 mod n`.
pub fn modexp_steps(s: &BigUint, n: &BigUint) -> Vec<(BigUint, BigUint, MulStep)> {
    let mut out = Vec::with_capacity(17);
    let mut a = s.clone();
    for i in 0..17 {
        let b = if i < 16 { a.clone() } else { s.clone() };
        let st = mul_step(&a, &b, n);
        let r = from_limbs(&st.r);
        out.push((a, b, st));
        a = r;
    }
    out
}

pub fn from_limbs(l: &[u32]) -> BigUint {
    l.iter().rev().fold(BigUint::from(0u32), |acc, &x| {
        (acc << LIMB_BITS) + BigUint::from(x)
    })
}

/// PKCS#1 v1.5 encoded message for a SHA-256 digest.
pub fn encoded_message(digest: &[u8; 32]) -> Vec<u8> {
    let mut em = vec![0xffu8; MODULUS_BYTES];
    em[0] = 0;
    em[1] = 1;
    em[204] = 0;
    em[205..224].copy_from_slice(&[
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ]);
    em[224..].copy_from_slice(digest);
    em
}
