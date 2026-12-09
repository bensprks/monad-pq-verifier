//! Experiment 20 AIRs for `UniStarkVerifier` measurements.
//!
//! - `WideAir`: a shape stand-in. `width` columns, all opened at both points, one degree-4
//!   constraint and one transition constraint, so the PCS opening and STARK overhead are those of
//!   a `width`-column degree-4 AIR while constraint evaluation stays negligible.
//! - `Poseidon2PathAir`: a Merkle path under Poseidon2-KoalaBear-16 (Plonky3's default constants),
//!   one 2-to-1 feed-forward compression per row (`digest = (perm(left || right)[0..8] + left) mod P`,
//!   Grassi et al., ePrint 2023/323 §5.2; Andreeva et al., USENIX Security 2026 PA mode). Columns:
//!   the 16 inputs, the S-box outputs of the 8 full rounds (16 each) and 20 partial rounds (1 each),
//!   the sibling digest and the direction bit. Public values: the leaf (8) and the root (8).

use monad_pq_prover::F;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_16_INTERNAL,
    default_koalabear_poseidon2_16,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_symmetric::Permutation;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

type L = GenericPoseidon2LinearLayersKoalaBear;

pub struct WideAir {
    pub width: usize,
}

impl BaseAir<F> for WideAir {
    fn width(&self) -> usize {
        self.width
    }

    fn num_public_values(&self) -> usize {
        0
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(4)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for WideAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();
        let x: AB::Expr = local[0].into();
        let x2 = x.clone() * x.clone();
        builder.assert_eq(local[1], x2.clone() * x2);
        builder.when_transition().assert_eq(next[0], x + AB::Expr::ONE);
    }
}

pub fn wide_trace(width: usize, seed: u64, n: usize) -> (RowMajorMatrix<F>, Vec<F>) {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut values = Vec::with_capacity(width * n);
    let start: u32 = rng.random_range(0..1u32 << 30);
    for r in 0..n {
        let x = F::from_u32(start) + F::from_usize(r);
        let x2 = x * x;
        values.push(x);
        values.push(x2 * x2);
        for _ in 2..width {
            values.push(F::from_u32(rng.random_range(0..0x7f00_0000u32)));
        }
    }
    (RowMajorMatrix::new(values, width), vec![])
}

pub const P2_WIDTH: usize = 16;
const HALF_FULL: usize = 4;
const PARTIAL: usize = 20;
const COL_IN: usize = 0;
const COL_BEGIN: usize = COL_IN + P2_WIDTH;
const COL_PARTIAL: usize = COL_BEGIN + HALF_FULL * P2_WIDTH;
const COL_END: usize = COL_PARTIAL + PARTIAL;
const COL_SIB: usize = COL_END + HALF_FULL * P2_WIDTH;
const COL_BIT: usize = COL_SIB + 8;
pub const P2_PATH_COLS: usize = COL_BIT + 1;

pub struct Poseidon2PathAir;

impl BaseAir<F> for Poseidon2PathAir {
    fn width(&self) -> usize {
        P2_PATH_COLS
    }

    fn num_public_values(&self) -> usize {
        16
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for Poseidon2PathAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let pis = builder.public_values();
        let leaf: Vec<AB::Expr> = (0..8).map(|j| pis[j].into()).collect();
        let root: Vec<AB::Expr> = (0..8).map(|j| pis[8 + j].into()).collect();
        let local = main.current_slice();
        let next = main.next_slice();
        let col = |c: usize| -> AB::Expr { local[c].into() };

        let mut state: [AB::Expr; P2_WIDTH] = core::array::from_fn(|i| col(COL_IN + i));
        L::external_linear_layer(&mut state);
        for r in 0..HALF_FULL {
            for i in 0..P2_WIDTH {
                let x = state[i].clone() + AB::Expr::from(KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL[r][i]);
                let c = COL_BEGIN + r * P2_WIDTH + i;
                builder.assert_eq(col(c), x.cube());
                state[i] = col(c);
            }
            L::external_linear_layer(&mut state);
        }
        for r in 0..PARTIAL {
            let x = state[0].clone() + AB::Expr::from(KOALABEAR_POSEIDON2_RC_16_INTERNAL[r]);
            let c = COL_PARTIAL + r;
            builder.assert_eq(col(c), x.cube());
            state[0] = col(c);
            L::internal_linear_layer(&mut state);
        }
        for r in 0..HALF_FULL {
            for i in 0..P2_WIDTH {
                let x = state[i].clone() + AB::Expr::from(KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL[r][i]);
                let c = COL_END + r * P2_WIDTH + i;
                builder.assert_eq(col(c), x.cube());
                state[i] = col(c);
            }
            L::external_linear_layer(&mut state);
        }
        // Feed-forward compression (ePrint 2023/323 §5.2 / USENIX Security 2026 PA mode):
        // C(a, b) = (permute(a || b) + (a || b))[0..8] = (permute(a || b)[0..8] + a) mod P.
        let out: Vec<AB::Expr> = (0..8).map(|j| state[j].clone() + col(COL_IN + j)).collect();

        let bit = col(COL_BIT);
        builder.assert_bool(bit.clone());

        // First row: inputs are (leaf, sibling) ordered by the row's direction bit.
        let mut first = builder.when_first_row();
        for j in 0..8 {
            let sib = col(COL_SIB + j);
            first.assert_eq(col(COL_IN + j), leaf[j].clone() + bit.clone() * (sib.clone() - leaf[j].clone()));
            first.assert_eq(col(COL_IN + 8 + j), sib.clone() + bit.clone() * (leaf[j].clone() - sib));
        }
        // Transition: the next row hashes this row's digest with the next sibling.
        let nbit: AB::Expr = next[COL_BIT].into();
        let mut tr = builder.when_transition();
        for j in 0..8 {
            let nsib: AB::Expr = next[COL_SIB + j].into();
            tr.assert_eq(next[COL_IN + j], out[j].clone() + nbit.clone() * (nsib.clone() - out[j].clone()));
            tr.assert_eq(next[COL_IN + 8 + j], nsib.clone() + nbit.clone() * (out[j].clone() - nsib));
        }
        let mut last = builder.when_last_row();
        for j in 0..8 {
            last.assert_eq(out[j].clone(), root[j].clone());
        }
    }
}

/// Merkle path of `n` compressions from a random leaf, with the leaf and root as public values.
/// Every row's permutation is checked against Plonky3's `default_koalabear_poseidon2_16`.
pub fn poseidon2_path_trace(seed: u64, n: usize) -> (RowMajorMatrix<F>, Vec<F>) {
    let perm = default_koalabear_poseidon2_16();
    let mut rng = StdRng::seed_from_u64(seed);
    let mut rand_f = || F::from_u32(rng.random_range(0..0x7f00_0000u32));
    let leaf: [F; 8] = core::array::from_fn(|_| rand_f());
    let mut cur = leaf;
    let mut values = Vec::with_capacity(P2_PATH_COLS * n);
    let mut rng2 = StdRng::seed_from_u64(seed ^ 0x9e37_79b9);
    for _ in 0..n {
        let sib: [F; 8] = core::array::from_fn(|_| F::from_u32(rng2.random_range(0..0x7f00_0000u32)));
        let bit = rng2.random_range(0..2u32);
        let mut input = [F::ZERO; P2_WIDTH];
        for j in 0..8 {
            (input[j], input[8 + j]) = if bit == 0 { (cur[j], sib[j]) } else { (sib[j], cur[j]) };
        }
        let mut row = vec![F::ZERO; P2_PATH_COLS];
        row[COL_IN..COL_IN + P2_WIDTH].copy_from_slice(&input);
        let mut s = input;
        L::external_linear_layer(&mut s);
        for r in 0..HALF_FULL {
            for i in 0..P2_WIDTH {
                s[i] = (s[i] + KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL[r][i]).cube();
                row[COL_BEGIN + r * P2_WIDTH + i] = s[i];
            }
            L::external_linear_layer(&mut s);
        }
        for r in 0..PARTIAL {
            s[0] = (s[0] + KOALABEAR_POSEIDON2_RC_16_INTERNAL[r]).cube();
            row[COL_PARTIAL + r] = s[0];
            L::internal_linear_layer(&mut s);
        }
        for r in 0..HALF_FULL {
            for i in 0..P2_WIDTH {
                s[i] = (s[i] + KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL[r][i]).cube();
                row[COL_END + r * P2_WIDTH + i] = s[i];
            }
            L::external_linear_layer(&mut s);
        }
        assert_eq!(s, perm.permute(input), "AIR permutation differs from Plonky3's Poseidon2");
        row[COL_SIB..COL_SIB + 8].copy_from_slice(&sib);
        row[COL_BIT] = F::from_u32(bit);
        values.extend_from_slice(&row);
        // Feed-forward compression: C(a, b) = (permute(a || b)[0..8] + a) mod P.
        cur = core::array::from_fn(|j| s[j] + input[j]);
        if input[..8].iter().any(|&x| x != F::ZERO) {
            assert_ne!(
                &cur[..],
                &s[..8],
                "feed-forward regression: compress must differ from truncated permute"
            );
        }
    }
    let mut pis = leaf.to_vec();
    pis.extend_from_slice(&cur);
    (RowMajorMatrix::new(values, P2_PATH_COLS), pis)
}

/// `Poseidon2PathL0Air`: `Poseidon2PathAir` plus the withdrawal's L0 branch (batched deposits).
/// A hidden flag picks the branch. Flag 0: the path's root must equal the public root (membership in
/// the L1 tree). Flag 1: the first row's first 10 inputs (in the full statement, the leaf row's
/// `P || value, label`) must equal one of `L0_SLOTS` public L0 entries, chosen by a hidden one-hot
/// selector. Extra columns: the flag and the selector. Public values: leaf (8), root (8), then the
/// L0 snapshot, `L0_SLOTS` entries of `L0_ENTRY` elements (zero-padded).
pub const L0_SLOTS: usize = 32;
pub const L0_ENTRY: usize = 10;
const COL_FLAG: usize = P2_PATH_COLS;
const COL_SEL: usize = COL_FLAG + 1;
pub const P2_PATH_L0_COLS: usize = COL_SEL + L0_SLOTS;

pub struct Poseidon2PathL0Air;

impl BaseAir<F> for Poseidon2PathL0Air {
    fn width(&self) -> usize {
        P2_PATH_L0_COLS
    }

    fn num_public_values(&self) -> usize {
        16 + L0_SLOTS * L0_ENTRY
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for Poseidon2PathL0Air {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let pis = builder.public_values();
        let leaf: Vec<AB::Expr> = (0..8).map(|j| pis[j].into()).collect();
        let root: Vec<AB::Expr> = (0..8).map(|j| pis[8 + j].into()).collect();
        let entries: Vec<Vec<AB::Expr>> = (0..L0_SLOTS)
            .map(|s| (0..L0_ENTRY).map(|k| pis[16 + s * L0_ENTRY + k].into()).collect())
            .collect();
        let local = main.current_slice();
        let next = main.next_slice();
        let col = |c: usize| -> AB::Expr { local[c].into() };

        let mut state: [AB::Expr; P2_WIDTH] = core::array::from_fn(|i| col(COL_IN + i));
        L::external_linear_layer(&mut state);
        for r in 0..HALF_FULL {
            for i in 0..P2_WIDTH {
                let x = state[i].clone() + AB::Expr::from(KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL[r][i]);
                let c = COL_BEGIN + r * P2_WIDTH + i;
                builder.assert_eq(col(c), x.cube());
                state[i] = col(c);
            }
            L::external_linear_layer(&mut state);
        }
        for r in 0..PARTIAL {
            let x = state[0].clone() + AB::Expr::from(KOALABEAR_POSEIDON2_RC_16_INTERNAL[r]);
            let c = COL_PARTIAL + r;
            builder.assert_eq(col(c), x.cube());
            state[0] = col(c);
            L::internal_linear_layer(&mut state);
        }
        for r in 0..HALF_FULL {
            for i in 0..P2_WIDTH {
                let x = state[i].clone() + AB::Expr::from(KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL[r][i]);
                let c = COL_END + r * P2_WIDTH + i;
                builder.assert_eq(col(c), x.cube());
                state[i] = col(c);
            }
            L::external_linear_layer(&mut state);
        }
        // Feed-forward compression (ePrint 2023/323 §5.2 / USENIX Security 2026 PA mode):
        // C(a, b) = (permute(a || b) + (a || b))[0..8] = (permute(a || b)[0..8] + a) mod P.
        let out: Vec<AB::Expr> = (0..8).map(|j| state[j].clone() + col(COL_IN + j)).collect();

        let bit = col(COL_BIT);
        builder.assert_bool(bit.clone());
        let flag = col(COL_FLAG);
        builder.assert_bool(flag.clone());
        for s in 0..L0_SLOTS {
            builder.assert_bool(col(COL_SEL + s));
        }

        let mut first = builder.when_first_row();
        for j in 0..8 {
            let sib = col(COL_SIB + j);
            first.assert_eq(col(COL_IN + j), leaf[j].clone() + bit.clone() * (sib.clone() - leaf[j].clone()));
            first.assert_eq(col(COL_IN + 8 + j), sib.clone() + bit.clone() * (leaf[j].clone() - sib));
        }
        // L0 branch: exactly one selector set iff flag = 1, and the selected entry equals the inputs.
        let sel_sum = (0..L0_SLOTS).fold(AB::Expr::ZERO, |acc, s| acc + col(COL_SEL + s));
        first.assert_eq(sel_sum, flag.clone());
        for k in 0..L0_ENTRY {
            let pick = (0..L0_SLOTS).fold(AB::Expr::ZERO, |acc, s| {
                acc + col(COL_SEL + s) * (entries[s][k].clone() - col(COL_IN + k))
            });
            first.assert_zero(pick);
        }

        let nbit: AB::Expr = next[COL_BIT].into();
        let mut tr = builder.when_transition();
        for j in 0..8 {
            let nsib: AB::Expr = next[COL_SIB + j].into();
            tr.assert_eq(next[COL_IN + j], out[j].clone() + nbit.clone() * (nsib.clone() - out[j].clone()));
            tr.assert_eq(next[COL_IN + 8 + j], nsib.clone() + nbit.clone() * (out[j].clone() - nsib));
        }
        // The flag is one value for the whole trace.
        tr.assert_eq(next[COL_FLAG], flag.clone());
        // L1 branch: the root check applies only when flag = 0.
        let mut last = builder.when_last_row();
        for j in 0..8 {
            last.assert_zero((AB::Expr::ONE - flag.clone()) * (out[j].clone() - root[j].clone()));
        }
    }
}

/// `poseidon2_path_trace` plus the L0 branch taken (flag 1): a random L0 snapshot whose entry
/// `seed % L0_SLOTS` is the first row's first `L0_ENTRY` inputs.
pub fn poseidon2_path_l0_trace(seed: u64, n: usize) -> (RowMajorMatrix<F>, Vec<F>) {
    let (path, mut pis) = poseidon2_path_trace(seed, n);
    let pick = (seed as usize) % L0_SLOTS;
    let mut values = Vec::with_capacity(P2_PATH_L0_COLS * n);
    for r in 0..n {
        values.extend_from_slice(&path.values[r * P2_PATH_COLS..(r + 1) * P2_PATH_COLS]);
        values.push(F::ONE);
        for s in 0..L0_SLOTS {
            values.push(if s == pick { F::ONE } else { F::ZERO });
        }
    }
    let mut rng = StdRng::seed_from_u64(seed ^ 0x10_0000);
    for s in 0..L0_SLOTS {
        for k in 0..L0_ENTRY {
            pis.push(if s == pick { path.values[k] } else { F::from_u32(rng.random_range(0..0x7f00_0000u32)) });
        }
    }
    (RowMajorMatrix::new(values, P2_PATH_L0_COLS), pis)
}
