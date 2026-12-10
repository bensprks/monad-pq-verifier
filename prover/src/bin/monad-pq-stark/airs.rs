//! Small AIRs used for differential testing of the generated Solidity verifiers.

use std::borrow::Cow;

use monad_pq_prover::stark_gen::AuxAir;
use monad_pq_prover::{EF, F};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;

/// Plonky3's `uni-stark/tests/fib_air.rs` Fibonacci AIR: two columns, public values
/// `[a, b, x]` binding the first row to `(a, b)` and the last row's right column to `x`.
pub struct FibonacciAir;

impl BaseAir<F> for FibonacciAir {
    fn width(&self) -> usize {
        2
    }

    fn num_public_values(&self) -> usize {
        3
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(2)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for FibonacciAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let pis = builder.public_values();
        let (a, b, x) = (pis[0], pis[1], pis[2]);

        let local = main.current_slice();
        let next = main.next_slice();
        let (left, right) = (local[0], local[1]);
        let (next_left, next_right) = (next[0], next[1]);

        let mut when_first_row = builder.when_first_row();
        when_first_row.assert_eq(left, a);
        when_first_row.assert_eq(right, b);

        let mut when_transition = builder.when_transition();
        when_transition.assert_eq(right, next_left);
        when_transition.assert_eq(left + right, next_right);

        builder.when_last_row().assert_eq(right, x);
    }
}

/// Fibonacci trace of `n` rows starting at `(a, b)`, with public values `[a, b, last right]`.
pub fn fibonacci_trace(a: u32, b: u32, n: usize) -> (RowMajorMatrix<F>, Vec<F>) {
    assert!(n.is_power_of_two());
    let mut values = Vec::with_capacity(2 * n);
    let (mut l, mut r) = (F::from_u32(a), F::from_u32(b));
    for _ in 0..n {
        values.push(l);
        values.push(r);
        (l, r) = (r, l + r);
    }
    let x = values[2 * n - 1];
    (
        RowMajorMatrix::new(values, 2),
        vec![F::from_u32(a), F::from_u32(b), x],
    )
}

/// Period-4 constants exposed to `CubicMixAir` as its one periodic column.
const MIX_PERIODIC: [u32; 4] = [1, 2, 3, 5];

/// Six-column AIR with degree-3 transitions, next-row reads, boundary constraints on the first
/// and last rows bound to four public values, an all-row constraint, and one periodic column.
///
/// Columns `s0..s3` are a cubic state, `c` copies the periodic column and `acc` accumulates
/// `s0 * s1 - c`. Public values: `[s0[0], s1[0], s3[n-1], acc[n-1]]`.
pub struct CubicMixAir {
    periodic: Vec<Vec<F>>,
}

impl CubicMixAir {
    pub fn new() -> Self {
        Self {
            periodic: vec![MIX_PERIODIC.iter().map(|&v| F::from_u32(v)).collect()],
        }
    }
}

const MIX_WIDTH: usize = 6;

impl BaseAir<F> for CubicMixAir {
    fn width(&self) -> usize {
        MIX_WIDTH
    }

    fn num_public_values(&self) -> usize {
        4
    }

    fn num_periodic_columns(&self) -> usize {
        self.periodic.len()
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.periodic)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for CubicMixAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let pis = builder.public_values();
        let (p0, p1, p2, p3) = (pis[0], pis[1], pis[2], pis[3]);
        let periodic: AB::Expr = builder.periodic_values()[0].into();

        let local = main.current_slice();
        let next = main.next_slice();
        let s: Vec<AB::Expr> = (0..4).map(|i| local[i].into()).collect();
        let c: AB::Expr = local[4].into();
        let acc: AB::Expr = local[5].into();

        let mut first = builder.when_first_row();
        first.assert_eq(s[0].clone(), p0);
        first.assert_eq(s[1].clone(), p1);
        first.assert_zero(acc.clone());

        builder.assert_eq(c.clone(), periodic.clone());

        let mut transition = builder.when_transition();
        for i in 0..4 {
            let cube = s[i].clone() * s[i].clone() * s[i].clone();
            let step = AB::Expr::from(F::from_u32(i as u32 + 1));
            let expected = cube + s[(i + 1) % 4].clone() + c.clone() * step;
            transition.assert_eq(next[i], expected);
        }
        transition.assert_eq(
            next[5],
            acc.clone() + s[0].clone() * s[1].clone() - periodic,
        );

        let mut last = builder.when_last_row();
        last.assert_eq(s[3].clone(), p2);
        last.assert_eq(acc, p3);
    }
}

/// `CubicMixAir` trace of `n` rows from initial state `init`, with its four public values.
pub fn cubic_mix_trace(init: [u32; 4], n: usize) -> (RowMajorMatrix<F>, Vec<F>) {
    assert!(n.is_power_of_two() && n >= MIX_PERIODIC.len());
    let mut values = Vec::with_capacity(MIX_WIDTH * n);
    let mut s: [F; 4] = init.map(F::from_u32);
    let mut acc = F::ZERO;
    for row in 0..n {
        let c = F::from_u32(MIX_PERIODIC[row % MIX_PERIODIC.len()]);
        values.extend_from_slice(&s);
        values.push(c);
        values.push(acc);
        let next_s: [F; 4] = core::array::from_fn(|i| {
            s[i] * s[i] * s[i] + s[(i + 1) % 4] + c * F::from_u32(i as u32 + 1)
        });
        acc = acc + s[0] * s[1] - c;
        s = next_s;
    }
    let last = &values[MIX_WIDTH * (n - 1)..];
    let pis = vec![F::from_u32(init[0]), F::from_u32(init[1]), last[3], last[5]];
    (RowMajorMatrix::new(values, MIX_WIDTH), pis)
}

/// Minimal 1-column, 1-constraint, 0-public-value, current-row-only AIR (`x * (x - 1) == 0`).
/// Exercises `opensNextRow == false`, `numPublicValues == 0`, and single-constraint codegen
/// (no unused `alpha` local).
pub struct BoolAir;

impl BaseAir<F> for BoolAir {
    fn width(&self) -> usize {
        1
    }

    fn num_public_values(&self) -> usize {
        0
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(2)
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for BoolAir {
    fn eval(&self, builder: &mut AB) {
        let x: AB::Expr = builder.main().current_slice()[0].into();
        builder.assert_bool(x);
    }
}

/// Deterministic boolean trace of `n` rows (`0` / `1` pattern derived from `seed`), no public values.
pub fn bool_trace(seed: u32, n: usize) -> (RowMajorMatrix<F>, Vec<F>) {
    assert!(n.is_power_of_two());
    let values: Vec<F> = (0..n)
        .map(|i| F::from_u32(((i as u32).wrapping_mul(2654435761) ^ seed) & 1))
        .collect();
    (RowMajorMatrix::new(values, 1), vec![])
}

impl AuxAir<F, EF> for FibonacciAir {}
impl AuxAir<F, EF> for CubicMixAir {}
impl AuxAir<F, EF> for BoolAir {}
