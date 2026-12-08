//! A shape-equivalent proxy AIR.
//!
//! Under hiding FRI the proof depends on an AIR only through its shape: the
//! trace width and height, the preprocessed width, whether the next row is
//! read, and the maximum constraint degree (which fixes the number of quotient
//! chunks). The number of constraints moves only the security report's
//! AIR-composition term and the verifier's work. What the constraints mean does not enter the
//! proof at all, because every value the proof carries is an evaluation of a
//! randomised polynomial.
//!
//! The proxy has that shape and nothing else. Columns `0..free` hold random
//! values. Each of the remaining columns is a product of `degree` factors:
//! free columns, one of them read on the next row, and, when the AIR has
//! preprocessed columns, one preprocessed column in place of a free one. Each
//! constraint checks one such product, so every constraint has exactly the
//! declared degree. When there are more constraints than product columns, the
//! extra ones restate a product with its factors in another order: they are
//! satisfied, count as constraints, and leave the trace unchanged. On the last
//! row a product reads whatever the prover takes as the next row (the first row
//! in uni-stark, the last row again in multi-stark), so no transition selector
//! is needed.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeField64;
use p3_matrix::dense::RowMajorMatrix;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde::{Deserialize, Serialize};

/// The shape of an AIR, which is all the proof size depends on.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Shape {
    /// log2 of the trace height.
    pub log_height: usize,
    /// Main-trace columns.
    pub width: usize,
    /// Preprocessed (fixed) columns.
    #[serde(default)]
    pub preprocessed_width: usize,
    /// Maximum constraint degree, at least 2.
    pub degree: usize,
    /// Number of constraints.
    pub constraints: usize,
}

#[derive(Clone, Debug)]
pub struct ProxyAir {
    pub shape: Shape,
}

impl ProxyAir {
    pub fn new(shape: Shape) -> Self {
        assert!(
            shape.degree >= 2,
            "a Keccak AIR has constraints of degree 2 or more"
        );
        assert!(shape.constraints >= 1);
        assert!(
            shape.width >= 2 * shape.degree,
            "too narrow for one product column"
        );
        Self { shape }
    }

    pub fn height(&self) -> usize {
        1 << self.shape.log_height
    }

    /// Columns holding a product; at most half the trace, at most one per constraint.
    fn products(&self) -> usize {
        self.shape.constraints.min(self.shape.width / 2)
    }

    fn free(&self) -> usize {
        self.shape.width - self.products()
    }

    /// The free columns multiplied into product column `p`: `degree` of them, or
    /// `degree - 1` when a preprocessed column takes one factor's place. The
    /// first is read on the next row.
    fn factors(&self, p: usize) -> Vec<usize> {
        let n = self.shape.degree - usize::from(self.shape.preprocessed_width > 0);
        (0..n)
            .map(|j| (p * self.shape.degree + j) % self.free())
            .collect()
    }

    /// The trace for a prover whose next row wraps from the last row to the
    /// first (uni-stark): random free columns, then the products.
    pub fn trace<F: PrimeField64>(&self, seed: u64) -> RowMajorMatrix<F> {
        self.trace_with(seed, |row, h| (row + 1) % h)
    }

    /// The trace for a prover whose row after the last is the last row again
    /// (multi-stark's repeat-last successor).
    pub fn trace_repeat_last<F: PrimeField64>(&self, seed: u64) -> RowMajorMatrix<F> {
        self.trace_with(seed, |row, h| (row + 1).min(h - 1))
    }

    fn trace_with<F: PrimeField64>(
        &self,
        seed: u64,
        successor: impl Fn(usize, usize) -> usize,
    ) -> RowMajorMatrix<F> {
        let (w, h, free) = (self.shape.width, self.height(), self.free());
        let mut rng = StdRng::seed_from_u64(seed);
        let mut values = F::zero_vec(w * h);
        for row in 0..h {
            for c in 0..free {
                values[row * w + c] = F::from_u32(rng.random_range(0..F::ORDER_U64 as u32));
            }
        }
        let pre = self.preprocessed_values::<F>();
        for row in 0..h {
            let next = successor(row, h);
            for p in 0..self.products() {
                let factors = self.factors(p);
                let mut v = values[next * w + factors[0]];
                for &c in &factors[1..] {
                    v *= values[row * w + c];
                }
                if let Some(pre) = &pre {
                    v *= pre
                        [row * self.shape.preprocessed_width + p % self.shape.preprocessed_width];
                }
                values[row * w + free + p] = v;
            }
        }
        RowMajorMatrix::new(values, w)
    }

    fn preprocessed_values<F: PrimeField64>(&self) -> Option<Vec<F>> {
        let pw = self.shape.preprocessed_width;
        (pw > 0).then(|| {
            let mut rng = StdRng::seed_from_u64(0x7072_6570_726f_6331);
            (0..self.height() * pw)
                .map(|_| F::from_u32(rng.random_range(0..F::ORDER_U64 as u32)))
                .collect()
        })
    }
}

impl<F: PrimeField64> BaseAir<F> for ProxyAir {
    fn width(&self) -> usize {
        self.shape.width
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        self.preprocessed_values::<F>()
            .map(|v| RowMajorMatrix::new(v, self.shape.preprocessed_width))
    }

    fn preprocessed_width(&self) -> usize {
        self.shape.preprocessed_width
    }

    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        (0..self.free()).collect()
    }
}

impl<AB: AirBuilder> Air<AB> for ProxyAir
where
    AB::F: PrimeField64,
{
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: Vec<AB::Expr> = main.current_slice().iter().map(|&v| v.into()).collect();
        let next: Vec<AB::Expr> = main.next_slice().iter().map(|&v| v.into()).collect();
        let pre: Vec<AB::Expr> = if self.shape.preprocessed_width > 0 {
            builder
                .preprocessed()
                .current_slice()
                .iter()
                .map(|&v| v.into())
                .collect()
        } else {
            vec![]
        };
        let (free, products) = (self.free(), self.products());
        for k in 0..self.shape.constraints {
            let p = k % products;
            let factors = self.factors(p);
            // The restated copies (k >= products) multiply in reverse order.
            let mut terms: Vec<AB::Expr> = vec![next[factors[0]].clone()];
            terms.extend(factors[1..].iter().map(|&c| local[c].clone()));
            if !pre.is_empty() {
                terms.push(pre[p % self.shape.preprocessed_width].clone());
            }
            if k >= products {
                terms.reverse();
            }
            let product = terms
                .into_iter()
                .reduce(|a, b| a * b)
                .expect("at least two factors");
            builder.assert_zero(product - local[free + p].clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use p3_air::check_constraints;
    use p3_field::PrimeCharacteristicRing;
    use p3_koala_bear::KoalaBear;

    use super::*;

    type F = KoalaBear;

    fn satisfied(air: &ProxyAir, trace: &RowMajorMatrix<F>) -> bool {
        let (air, trace) = (air.clone(), trace.clone());
        std::panic::catch_unwind(move || check_constraints(&air, &trace, &[])).is_ok()
    }

    fn shape(degree: usize, preprocessed_width: usize, constraints: usize) -> Shape {
        Shape {
            log_height: 6,
            width: 24,
            preprocessed_width,
            degree,
            constraints,
        }
    }

    #[test]
    fn honest_trace_satisfies() {
        for (d, p, k) in [(2, 0, 5), (3, 0, 12), (3, 2, 40), (2, 3, 1)] {
            let air = ProxyAir::new(shape(d, p, k));
            assert!(
                satisfied(&air, &air.trace(1)),
                "degree {d}, preprocessed {p}, constraints {k}"
            );
        }
    }

    #[test]
    fn tampered_trace_fails() {
        let air = ProxyAir::new(shape(3, 2, 12));
        let mut trace = air.trace(2);
        trace.values[5 * 24 + 23] += F::ONE;
        assert!(!satisfied(&air, &trace));
    }
}
