//! The keccak-xN AIR: Plonky3's `KeccakAir` plus the wiring of `workloads/keccak-xN.md`.
//!
//! `KeccakAir` lays each permutation over 24 rows, one per round, in 2,633 columns.
//! This AIR appends four private selector columns and three fixed (preprocessed) columns:
//!
//! | fixed column | 1 on                                   | enforces |
//! |--------------|----------------------------------------|----------|
//! | `chain`      | the last row of permutations 1 … N−1   | C3, C4   |
//! | `active`     | every row of permutations 1 … N        | C2       |
//! | `root`       | the last row of permutation N          | C5       |
//!
//! The fixed columns depend only on N, so N is bound by the verifying key.
//! The selectors `sel[0..4]` sit on the first row of each permutation i ≥ 2 and pick
//! the child position of digest i−1. Rows after permutation N run the zero-input
//! permutation that `generate_trace_rows` pads with, and no wiring applies to them.
//!
//! Every wiring constraint has degree at most 3, the same as `KeccakAir`'s own, so
//! the quotient degree does not grow.

use core::borrow::Borrow;

use keccak_xn::{Instance, DIGEST_LANES, PAD_LANE};
use p3_air::utils::u64_to_16_bit_limbs;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_keccak_air::{generate_trace_rows, KeccakAir, KeccakCols, NUM_KECCAK_COLS, NUM_ROUNDS, U64_LIMBS};
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use p3_uni_stark::SubAirBuilder;

/// Private selector columns appended after the Keccak columns.
pub const NUM_SEL_COLS: usize = 4;
/// Main-trace width.
pub const WIDTH: usize = NUM_KECCAK_COLS + NUM_SEL_COLS;
/// Fixed columns: chain, active, root.
pub const PREPROCESSED_WIDTH: usize = 3;
/// Public values: the root, four lanes of four 16-bit limbs.
pub const NUM_PUBLIC: usize = DIGEST_LANES * U64_LIMBS;

/// The AIR for one N.
#[derive(Clone, Debug)]
pub struct KeccakChainAir {
    pub n: usize,
}

impl KeccakChainAir {
    pub const fn new(n: usize) -> Self {
        Self { n }
    }

    /// Trace height: 24 rows per permutation, rounded up to a power of two.
    /// It is never a multiple of 24, so a permutation's last row is never the
    /// trace's last row and the wrap-around window never starts on one.
    pub fn height(&self) -> usize {
        (self.n * NUM_ROUNDS).next_power_of_two()
    }

    /// Public values for a root.
    pub fn public_values<F: PrimeCharacteristicRing>(root: &[u64; DIGEST_LANES]) -> Vec<F> {
        root.iter().flat_map(|&lane| u64_to_16_bit_limbs::<F>(lane)).collect()
    }
}

/// Lane index `x + 5y` to the `(y, x)` order `KeccakCols` stores.
const fn yx(lane: usize) -> (usize, usize) {
    (lane / 5, lane % 5)
}

impl<F: PrimeField64> BaseAir<F> for KeccakChainAir {
    fn width(&self) -> usize {
        WIDTH
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        let height = self.height();
        let mut values = F::zero_vec(height * PREPROCESSED_WIDTH);
        for perm in 0..self.n {
            let first = perm * NUM_ROUNDS;
            let last = first + NUM_ROUNDS - 1;
            for row in first..=last {
                values[row * PREPROCESSED_WIDTH + 1] = F::ONE; // active
            }
            if perm + 1 < self.n {
                values[last * PREPROCESSED_WIDTH] = F::ONE; // chain
            } else {
                values[last * PREPROCESSED_WIDTH + 2] = F::ONE; // root
            }
        }
        Some(RowMajorMatrix::new(values, PREPROCESSED_WIDTH))
    }

    fn preprocessed_width(&self) -> usize {
        PREPROCESSED_WIDTH
    }

    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        next_row_columns()
    }

    fn num_public_values(&self) -> usize {
        NUM_PUBLIC
    }
}

impl<AB: AirBuilder> Air<AB> for KeccakChainAir
where
    AB::F: PrimeField64,
{
    #[inline]
    fn eval(&self, builder: &mut AB) {
        // C1: every row is a round of Keccak-f, with Plonky3's own constraints.
        {
            let mut sub = SubAirBuilder::<AB, KeccakAir, AB::Var>::new(builder, 0..NUM_KECCAK_COLS);
            KeccakAir {}.eval(&mut sub);
        }

        let main = builder.main();
        let local_row = main.current_slice();
        let next_row = main.next_slice();
        let local: &KeccakCols<AB::Var> = local_row[..NUM_KECCAK_COLS].borrow();
        let next: &KeccakCols<AB::Var> = next_row[..NUM_KECCAK_COLS].borrow();
        let sel: [AB::Var; NUM_SEL_COLS] = core::array::from_fn(|p| local_row[NUM_KECCAK_COLS + p]);
        let next_sel: [AB::Var; NUM_SEL_COLS] = core::array::from_fn(|p| next_row[NUM_KECCAK_COLS + p]);

        let fixed = builder.preprocessed().current_slice();
        let (chain, active, root) = (fixed[0], fixed[1], fixed[2]);
        let public: Vec<AB::Expr> = builder.public_values().iter().map(|&v| v.into()).collect();

        // C3: selectors are bits, and exactly one is set where a digest is chained in.
        for s in sel {
            builder.assert_bool(s);
        }
        let next_sum: AB::Expr = next_sel.iter().map(|&s| s.into()).sum();
        builder.when(chain).assert_one(next_sum);

        // C2: padding and capacity on every input. `preimage` is constant over a
        // permutation's rows, so checking every active row checks the input.
        let pad = u64_to_16_bit_limbs::<AB::F>(PAD_LANE);
        let (py, px) = yx(16);
        for limb in 0..U64_LIMBS {
            builder
                .when(active)
                .assert_eq(local.preimage[py][px][limb], AB::Expr::from(pad[limb]));
        }
        for lane in 17..25 {
            let (y, x) = yx(lane);
            for limb in 0..U64_LIMBS {
                builder.when(active).assert_zero(local.preimage[y][x][limb]);
            }
        }

        // C4: on a chain row (the last round of permutation i), the next row is the
        // first round of permutation i+1. Its input lanes 4p..4p+3 must equal this
        // row's output lanes 0..3 when sel[p] is set.
        for (p, &s) in next_sel.iter().enumerate() {
            for j in 0..DIGEST_LANES {
                let (y, x) = yx(4 * p + j);
                for limb in 0..U64_LIMBS {
                    builder.when(chain).when(s).assert_eq(
                        next.preimage[y][x][limb],
                        local.a_prime_prime_prime(0, j, limb),
                    );
                }
            }
        }

        // C5: the last permutation's digest is the public root.
        for j in 0..DIGEST_LANES {
            for limb in 0..U64_LIMBS {
                builder
                    .when(root)
                    .assert_eq(local.a_prime_prime_prime(0, j, limb), public[j * U64_LIMBS + limb].clone());
            }
        }
    }
}

/// Main-trace columns whose next row a constraint reads: `KeccakAir` reads
/// `step_flags`, `preimage` and `a` on the next row (round_flags.rs and air.rs),
/// and the wiring reads `preimage` and the selectors. Taken from the column map,
/// so it follows `KeccakCols` if its layout changes.
pub fn next_row_columns() -> Vec<usize> {
    let index: Vec<usize> = (0..NUM_KECCAK_COLS).collect();
    let map: &KeccakCols<usize> = index[..].borrow();
    let mut cols: Vec<usize> = map.step_flags.to_vec();
    cols.extend(map.preimage.iter().flatten().flatten());
    cols.extend(map.a.iter().flatten().flatten());
    cols.extend(NUM_KECCAK_COLS..WIDTH);
    cols.sort_unstable();
    cols.dedup();
    cols
}

/// Main trace for an instance: Plonky3's Keccak trace plus the selector columns.
pub fn generate_trace<F: PrimeField64>(inst: &Instance) -> RowMajorMatrix<F> {
    let keccak = generate_trace_rows::<F>(inst.inputs.clone(), 0);
    let height = keccak.height();
    let mut values = F::zero_vec(height * WIDTH);
    for (row, src) in values.chunks_exact_mut(WIDTH).zip(keccak.values.chunks_exact(NUM_KECCAK_COLS)) {
        row[..NUM_KECCAK_COLS].copy_from_slice(src);
    }
    for i in 1..inst.n {
        let row = i * NUM_ROUNDS;
        values[row * WIDTH + NUM_KECCAK_COLS + inst.positions[i] as usize] = F::ONE;
    }
    RowMajorMatrix::new(values, WIDTH)
}

#[cfg(test)]
mod tests {
    use p3_air::check_constraints;
    use p3_koala_bear::KoalaBear;

    use super::*;

    type F = KoalaBear;

    fn setup(n: usize) -> (KeccakChainAir, RowMajorMatrix<F>, Vec<F>, Instance) {
        let inst = keccak_xn::generate(n, keccak_xn::DEFAULT_SEED);
        let air = KeccakChainAir::new(n);
        let trace = generate_trace::<F>(&inst);
        let public = KeccakChainAir::public_values::<F>(&inst.root);
        (air, trace, public, inst)
    }

    /// `check_constraints` panics on the first violated constraint.
    fn satisfied(air: &KeccakChainAir, trace: &RowMajorMatrix<F>, public: &[F]) -> bool {
        let air = air.clone();
        let trace = trace.clone();
        let public = public.to_vec();
        std::panic::catch_unwind(move || check_constraints(&air, &trace, &public)).is_ok()
    }

    #[test]
    fn honest_witness_satisfies() {
        for n in [1, 2, 5, 16, 20] {
            let (air, trace, public, _) = setup(n);
            assert!(satisfied(&air, &trace, &public), "n = {n}");
        }
    }

    #[test]
    fn wrong_root_fails() {
        let (air, trace, mut public, _) = setup(5);
        public[3] += F::ONE;
        assert!(!satisfied(&air, &trace, &public));
    }

    #[test]
    fn wrong_position_fails() {
        let (air, mut trace, public, inst) = setup(5);
        let row = 2 * NUM_ROUNDS;
        let p = inst.positions[2] as usize;
        trace.values[row * WIDTH + NUM_KECCAK_COLS + p] = F::ZERO;
        trace.values[row * WIDTH + NUM_KECCAK_COLS + (p + 1) % 4] = F::ONE;
        assert!(!satisfied(&air, &trace, &public));
    }

    #[test]
    fn no_selector_fails() {
        let (air, mut trace, public, inst) = setup(5);
        let row = 3 * NUM_ROUNDS;
        trace.values[row * WIDTH + NUM_KECCAK_COLS + inst.positions[3] as usize] = F::ZERO;
        assert!(!satisfied(&air, &trace, &public));
    }

    #[test]
    fn unchained_input_fails() {
        // A valid permutation of an input that does not contain the previous digest.
        let mut inst = keccak_xn::generate(5, keccak_xn::DEFAULT_SEED);
        let p = inst.positions[3] as usize;
        inst.inputs[3][4 * p] ^= 1;
        let air = KeccakChainAir::new(5);
        let trace = generate_trace::<F>(&inst);
        let public = KeccakChainAir::public_values::<F>(&inst.root);
        assert!(!satisfied(&air, &trace, &public));
    }

    #[test]
    fn bad_padding_fails() {
        let mut inst = keccak_xn::generate(3, keccak_xn::DEFAULT_SEED);
        inst.inputs[0][20] = 1; // capacity lane
        let air = KeccakChainAir::new(3);
        let mut chained = inst.clone();
        for i in 0..3 {
            if i > 0 {
                let d = keccak_xn::digest(&chained.outputs[i - 1]);
                let p = chained.positions[i] as usize;
                chained.inputs[i][4 * p..4 * p + 4].copy_from_slice(&d);
            }
            chained.outputs[i] = keccak_xn::permute(&chained.inputs[i]);
        }
        chained.root = keccak_xn::digest(&chained.outputs[2]);
        let trace = generate_trace::<F>(&chained);
        let public = KeccakChainAir::public_values::<F>(&chained.root);
        assert!(!satisfied(&air, &trace, &public));
    }

    #[test]
    fn next_row_columns_cover_what_eval_reads() {
        // step_flags, preimage, a and the selectors. The end-to-end tests in
        // multi.rs and uni.rs check that proofs over these declarations still
        // reject broken wiring.
        let cols = next_row_columns();
        assert_eq!(cols.len(), 24 + 100 + 100 + NUM_SEL_COLS);
        assert_eq!(cols[..24], (0..24).collect::<Vec<_>>()[..]);
    }

    #[test]
    fn height_never_multiple_of_24() {
        for n in 1..200 {
            assert_ne!(KeccakChainAir::new(n).height() % NUM_ROUNDS, 0);
        }
    }
}
