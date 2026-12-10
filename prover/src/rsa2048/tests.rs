use num_bigint::BigUint;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;

use super::air::{self, DONE, KM, KQ, KS, QC, Rsa2048Air, WIDTH};
use super::arith::{self, CARRY_BITS, CARRY_OFFSET, LIMB_BITS, LIMBS};
use super::chip;
use super::{num_test_vectors, test_vector};
use crate::air_check;
use crate::{EF, F};

fn challenges() -> [EF; 1] {
    [EF::from_basis_coefficients_fn(|i| {
        F::from_u32(7_654_321 + 11 * i as u32)
    })]
}

fn honest(i: usize) -> (RowMajorMatrix<F>, Vec<F>) {
    let (n, s, digest) = test_vector(i);
    (air::main_trace(n, s), air::public_inputs(n, &digest))
}

fn failures(main: &RowMajorMatrix<F>, pv: &[F]) -> Vec<(usize, String)> {
    air_check::all_failures(&Rsa2048Air::new(), main, pv, &challenges(), 20)
}

fn assert_rejects(main: &RowMajorMatrix<F>, pv: &[F], what: &str) {
    assert!(!failures(main, pv).is_empty(), "{what} was accepted");
}

#[test]
fn test_vectors_verify_natively() {
    assert_eq!(num_test_vectors(), 2);
    for i in 0..num_test_vectors() {
        let (n, s, digest) = test_vector(i);
        let (n, s) = (BigUint::from_bytes_be(n), BigUint::from_bytes_be(s));
        let em = BigUint::from_bytes_be(&arith::encoded_message(&digest));
        assert_eq!(s.modpow(&BigUint::from(65537u32), &n), em);
    }
}

#[test]
fn honest_traces_satisfy_every_constraint() {
    for i in 0..num_test_vectors() {
        let (main, pv) = honest(i);
        let fails = failures(&main, &pv);
        assert!(fails.is_empty(), "vector {i}: {fails:#?}");
    }
}

/// The no-wraparound bound of `arith`, recomputed.
#[test]
fn no_wraparound_bound() {
    let limb = (1i64 << LIMB_BITS) - 1;
    let e_max = LIMBS as i64 * limb * limb + limb;
    let total = e_max + CARRY_OFFSET + (1 << LIMB_BITS) * CARRY_OFFSET;
    assert!(total < i64::from(<F as p3_field::PrimeField32>::ORDER_U32));
    assert!(e_max / limb < CARRY_OFFSET);
}

#[test]
fn rejects_statement_mutations() {
    let (main, pv) = honest(0);
    // Another digest, another modulus limb, the other vector's signature.
    for (what, idx) in [("digest limb", air::OFF_DIGEST + 3), ("modulus limb", 100)] {
        let mut bad = pv.clone();
        bad[idx] += F::ONE;
        assert_rejects(&main, &bad, what);
    }
    let (other, _) = honest(1);
    assert_rejects(&other, &pv, "other signature");
}

/// The Rust verifier rejects exactly the public inputs `Rsa2048ChallengeValues` rejects. The first
/// case, a digest limb raised by `2^16`, leaves every constraint satisfied (the digest is read modulo
/// `2^16` per limb), so without the check a second public digest would verify.
#[test]
fn rejects_non_canonical_public_inputs() {
    let (main, pv) = honest(0);
    let gamma = challenges()[0];
    assert!(air::challenge_values(&pv, gamma).is_ok());
    let limb = |i: usize| pv[i].as_canonical_u32();
    let set = |i: usize, v: u32| {
        let mut bad = pv.clone();
        bad[i] = F::from_u32(v);
        bad
    };
    let (top, d) = (LIMBS - 1, air::OFF_DIGEST);
    let mut long = pv.clone();
    long.push(F::ZERO);
    let cases = [
        ("digest limb + 2^16", set(d, limb(d) + (1 << 16))),
        ("digest limb 2^16", set(d + 15, 1 << 16)),
        ("modulus limb 2^11", set(100, 1 << LIMB_BITS)),
        ("top modulus limb 1", set(top, 1)),
        ("top modulus limb 4", set(top, 4)),
        ("even modulus", set(0, limb(0) ^ 1)),
        ("short", pv[..air::NUM_PUBLIC - 1].to_vec()),
        ("long", long),
    ];
    for (what, bad) in cases {
        assert!(
            air::challenge_values(&bad, gamma).is_err(),
            "{what} was accepted"
        );
        assert_rejects(&main, &bad, what);
    }
}

fn row(m: &mut RowMajorMatrix<F>, i: usize) -> &mut [F] {
    &mut m.values[i * WIDTH..(i + 1) * WIDTH]
}

#[test]
fn rejects_witness_mutations() {
    let (main, pv) = honest(0);
    let block = |b: usize, j: usize| b * air::BLOCK + j;
    let flip = |i: usize, col: usize| {
        let mut m = main.clone();
        row(&mut m, i)[col] = -row(&mut m, i)[col];
        m
    };
    assert_rejects(&flip(block(0, 10), chip::R + 3), &pv, "signature bit");
    assert_rejects(&flip(block(5, 10), chip::Q + 3), &pv, "quotient bit");
    assert_rejects(&flip(block(5, 10), chip::R), &pv, "remainder bit");
    assert_rejects(&flip(block(17, 100), chip::CARRY_LO + 4), &pv, "carry bit");
    let mut m = main.clone();
    row(&mut m, block(3, 7))[chip::Q] = F::ZERO;
    assert_rejects(&m, &pv, "non-sign column");
    // Schedule: one squaring fewer (the multiplication a block early), or a block flag dropped.
    let mut m = main.clone();
    for j in 0..air::BLOCK {
        let r = row(&mut m, block(16, j));
        r[KQ] = F::ZERO;
        r[KM] = F::ONE;
    }
    assert_rejects(&m, &pv, "15 squarings");
    let mut m = main.clone();
    for j in 0..air::BLOCK {
        row(&mut m, block(17, j))[KM] = F::ZERO;
    }
    assert_rejects(&m, &pv, "no multiplication");
    let mut m = main.clone();
    row(&mut m, block(0, 0))[KS] = F::ZERO;
    assert_rejects(&m, &pv, "no signature block");
    let mut m = main.clone();
    row(&mut m, block(20, 0))[QC] += F::ONE;
    assert_rejects(&m, &pv, "counter");
    let mut m = main;
    row(&mut m, block(31, 255))[DONE] = F::ZERO;
    assert_rejects(&m, &pv, "not done");
}

/// The extreme carry encodings, and the coupled shift `c_k + 1`, `c_{k-1} + 2^11` (which keeps
/// coefficient `k` while moving coefficient `k - 1` by `2^22`, more than a carry can absorb).
#[test]
fn rejects_carry_boundary_mutations() {
    let (main, pv) = honest(0);
    let r0 = 5 * air::BLOCK;
    for value in [0, (1u64 << CARRY_BITS) - 1] {
        let mut m = main.clone();
        chip::set_bits(row(&mut m, r0 + 40), chip::CARRY_LO, CARRY_BITS, value);
        assert_rejects(&m, &pv, "extreme carry");
    }
    for d in [39, 41] {
        let mut m = main.clone();
        let get = |m: &mut RowMajorMatrix<F>, i: usize| {
            chip::bits_int(row(m, i), chip::CARRY_LO, CARRY_BITS)
        };
        let (ck, cd) = (
            get(&mut m, r0 + 40) + 1,
            get(&mut m, r0 + d) + (1 << LIMB_BITS),
        );
        assert!(cd < 1 << CARRY_BITS);
        chip::set_bits(row(&mut m, r0 + 40), chip::CARRY_LO, CARRY_BITS, ck);
        chip::set_bits(row(&mut m, r0 + d), chip::CARRY_LO, CARRY_BITS, cd);
        assert_rejects(&m, &pv, "coupled carry shift");
    }
}
