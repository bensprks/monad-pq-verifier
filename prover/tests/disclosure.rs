//! Independent linear observation model over the pinned extension. A mask term
//! (X^512 - 1) X^j contributes one column. Test the first q + 10 of 512 columns.
use monad_pq_prover::{EF, F};
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, TwoAdicField};

fn rank(mut a: Vec<Vec<F>>) -> usize {
    let mut r = 0;
    for c in 0..a[0].len() {
        let Some(i) = (r..a.len()).find(|&i| a[i][c] != F::ZERO) else {
            continue;
        };
        a.swap(i, r);
        let (done, tail) = a.split_at_mut(r + 1);
        let pivot = &done[r];
        for row in tail {
            let t = row[c] / pivot[c];
            for (x, y) in row.iter_mut().zip(pivot) {
                *x -= t * *y;
            }
        }
        r += 1;
    }
    r
}

fn rows(q: usize, z: EF, next: EF) -> Vec<Vec<F>> {
    let n = q + 10;
    let mut a = vec![vec![F::ZERO; n]; n];
    for (row, x) in a.iter_mut().zip(F::two_adic_generator(21).powers().take(q)) {
        let x = x * F::GENERATOR;
        for (cell, p) in row.iter_mut().zip(x.powers()) {
            *cell = (x.exp_u64(512) - F::ONE) * p;
        }
    }
    for (i, x) in [z, next].into_iter().enumerate() {
        for (j, p) in x.powers().take(n).enumerate() {
            let v = (x.exp_u64(512) - EF::ONE) * p;
            for (k, &limb) in v.as_basis_coefficients_slice().iter().enumerate() {
                a[q + 5 * i + k][j] = limb;
            }
        }
    }
    a
}

#[test]
fn joint_trace_mask_observations() {
    let z =
        EF::from_basis_coefficients_slice(&[F::ONE, F::ONE, F::ZERO, F::ZERO, F::ZERO]).unwrap();
    let next = z * F::two_adic_generator(9);
    for q in 2..=32 {
        let a = rows(q, z, next);
        assert_eq!(rank(a.clone()), q + 10);
        let mut repeated = a;
        repeated[1] = repeated[0].clone();
        assert_eq!(rank(repeated), q + 9);
        assert_eq!(rank(rows(q, z, z)), q + 5);
        assert_eq!(rank(rows(q, z, EF::ONE)), q + 5);
        assert_eq!(rank(rows(q, z, z.exp_u64(0x7f000001))), q + 5);
    }
}
