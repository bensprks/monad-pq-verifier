//! Experiment 23 AIR: the withdrawal statement under Rescue-Prime over KoalaBear, exactly the
//! Athena Consortium instance (report v1.0.1, t = 16, alpha = 3, 8 rounds), `k` rounds per row.
//!
//! Compression `C(a, b) = (perm(a || b)[0..8] + a) mod P` (truncated feed-forward). The statement has 36 permutations:
//! `NH = C(n, TAU)`, `C' = C(P', (v'_lo, v'_hi, l))`, `P = C(n, s)`, `L = C(P, (v_lo, v_hi, l))`
//! and 32 path levels from `L` to the root. Public values: root (8), NH (8), C' (8), w_lo, w_hi.
//! Value limbs are 30 bits; `v' = v - w` with a borrow, both limbs of `v'` range-checked here
//! (the deposit contract checks `v`'s limbs, the withdrawal contract `w`'s).
//!
//! A permutation takes `R = 8 / k` rows (a slot). Row columns: the states `X_0..X_k` (16 each),
//! the direction bit `BIT`, the constant registers `G` (n), `H` ((v_lo, v_hi, l)) and `BRW`
//! (borrow), and the bit and accumulator of two 30-bit range checks. Each round is one degree-3
//! meet-in-the-middle constraint per lane, `(M x^3)[a] + c0[a] = ((M^-1 y)[a] - d[a])^3` with
//! `d = M^-1 c1`, so no S-box outputs are stored. Row selectors are periodic columns: the round
//! constants and `LAST` (period `R`), and five one-hot rows (period N). The specification,
//! checked row by row over the base field, is `rescue/withdraw.py`; the constraint order below is
//! the order the Solidity evaluator folds in.

use std::borrow::Cow;

use monad_pq_prover::F;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

include!("rescue_consts.rs");

const T: usize = RESCUE_T;
const D: usize = 8;
const LIMB: usize = 30;
const DEPTH: usize = 32;
const SLOT_NH: usize = 0;
const SLOT_CP: usize = 1;
const SLOT_P: usize = 2;
const SLOT_L: usize = 3;
const SLOT_PATH0: usize = 4;
const SLOTS_USED: usize = SLOT_PATH0 + DEPTH;
/// Range-check window: rows 0..LIMB accumulate the 30 bits, MSB first.
const RC_ROWS: usize = LIMB;
const TAU: [u32; D] = [1, 0, 0, 0, 0, 0, 0, 0];
pub const RESCUE_NUM_PUBLIC: usize = 3 * D + 2;
const P_U32: u32 = 0x7f00_0001;

struct Consts {
    m: [[F; T]; T],
    mi: [[F; T]; T],
    rc: [[F; T]; 2 * RESCUE_ROUNDS],
    /// `d[r] = M^-1 * rc[2r + 1]`.
    d: [[F; T]; RESCUE_ROUNDS],
}

fn matvec(m: &[[F; T]; T], x: &[F; T]) -> [F; T] {
    core::array::from_fn(|a| (0..T).fold(F::ZERO, |acc, b| acc + m[a][b] * x[b]))
}

fn consts() -> Consts {
    let f = |v: u32| F::from_u32(v);
    let m: [[F; T]; T] = core::array::from_fn(|a| core::array::from_fn(|b| f(RESCUE_MDS[a][b])));
    let mi: [[F; T]; T] = core::array::from_fn(|a| core::array::from_fn(|b| f(RESCUE_MDS_INV[a][b])));
    let rc: [[F; T]; 2 * RESCUE_ROUNDS] = core::array::from_fn(|r| core::array::from_fn(|a| f(RESCUE_RC[r][a])));
    let d = core::array::from_fn(|r| matvec(&mi, &rc[2 * r + 1]));
    Consts { m, mi, rc, d }
}

/// The 9 states of one Rescue-Prime permutation (input, then after each round).
fn rescue_states(c: &Consts, input: [F; T]) -> Vec<[F; T]> {
    let mut s = input;
    let mut out = vec![s];
    for r in 0..RESCUE_ROUNDS {
        let cubed: [F; T] = core::array::from_fn(|a| s[a].cube());
        let mid = matvec(&c.m, &cubed);
        let mid: [F; T] = core::array::from_fn(|a| mid[a] + c.rc[2 * r][a]);
        let inv: [F; T] = core::array::from_fn(|a| mid[a].exp_u64(RESCUE_BETA));
        let nxt = matvec(&c.m, &inv);
        s = core::array::from_fn(|a| nxt[a] + c.rc[2 * r + 1][a]);
        out.push(s);
    }
    out
}

fn compress(c: &Consts, a: &[F; D], b: &[F; D]) -> [F; D] {
    let input: [F; T] = core::array::from_fn(|i| if i < D { a[i] } else { b[i - D] });
    let out = rescue_states(c, input).pop().unwrap();
    core::array::from_fn(|i| out[i] + a[i])
}

/// Checks the report's t = 16 test vector (input 0..15) and `M * M^-1 = I`.
pub fn rescue_self_check() {
    let c = consts();
    let out = rescue_states(&c, core::array::from_fn(|i| F::from_usize(i))).pop().unwrap();
    for a in 0..T {
        assert_eq!(out[a].as_canonical_u32(), RESCUE_TEST_VECTOR[a], "Rescue test vector lane {a}");
        for b in 0..T {
            let v = (0..T).fold(F::ZERO, |acc, j| acc + c.m[a][j] * c.mi[j][b]);
            assert_eq!(v, if a == b { F::ONE } else { F::ZERO }, "M * M^-1");
        }
    }
}

pub struct RescueWithdrawAir {
    k: usize,
    r: usize,
    log_n: usize,
    periodic: Vec<Vec<F>>,
}

impl RescueWithdrawAir {
    pub fn new(k: usize, log_n: usize) -> Self {
        assert!(k > 0 && RESCUE_ROUNDS % k == 0, "--rounds-per-row must divide 8");
        let r = RESCUE_ROUNDS / k;
        let n = 1usize << log_n;
        assert!(n >= SLOTS_USED * r && n >= RC_ROWS, "trace too short: need 2^{} rows", (SLOTS_USED * r - 1).ilog2() + 1);
        let c = consts();
        let mut periodic = Vec::new();
        if r > 1 {
            for i in 0..k {
                for a in 0..T {
                    periodic.push((0..r).map(|j| c.rc[2 * (j * k + i)][a]).collect());
                }
            }
            for i in 0..k {
                for a in 0..T {
                    periodic.push((0..r).map(|j| c.d[j * k + i][a]).collect());
                }
            }
            periodic.push((0..r).map(|j| if j == r - 1 { F::ONE } else { F::ZERO }).collect());
            periodic.push((0..r).map(|j| if j == 0 { F::ONE } else { F::ZERO }).collect());
        }
        let s = Self { k, r, log_n, periodic: vec![] };
        for row in s.one_hot_rows() {
            periodic.push((0..n).map(|i| if i == row { F::ONE } else { F::ZERO }).collect());
        }
        Self { periodic, ..s }
    }

    pub fn required_log_height(k: usize) -> usize {
        let rows = (SLOTS_USED * (RESCUE_ROUNDS / k)).max(64);
        (rows - 1).ilog2() as usize + 1
    }

    /// Rows of E1 (end of the nullifier slot), E2 (end of the change-note slot), E3 (end of the
    /// note slot), R29 (last range-check row) and ROOT (end of the last path slot).
    fn one_hot_rows(&self) -> [usize; 5] {
        let end = |s: usize| s * self.r + self.r - 1;
        [end(SLOT_NH), end(SLOT_CP), end(SLOT_P), RC_ROWS - 1, end(SLOT_PATH0 + DEPTH - 1)]
    }

    fn x(&self, i: usize, a: usize) -> usize {
        T * i + a
    }
    fn bit(&self) -> usize {
        T * (self.k + 1)
    }
    fn g(&self) -> usize {
        self.bit() + 1
    }
    fn h(&self) -> usize {
        self.g() + D
    }
    fn brw(&self) -> usize {
        self.h() + D
    }
    fn rab(&self) -> usize {
        self.brw() + 1
    }
    fn raa(&self) -> usize {
        self.brw() + 2
    }
    fn rbb(&self) -> usize {
        self.brw() + 3
    }
    fn rba(&self) -> usize {
        self.brw() + 4
    }
    fn ff(&self) -> usize {
        self.rba() + 1
    }
}

impl BaseAir<F> for RescueWithdrawAir {
    fn width(&self) -> usize {
        if self.r > 1 { self.ff() + D } else { self.rba() + 1 }
    }

    fn num_public_values(&self) -> usize {
        RESCUE_NUM_PUBLIC
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }

    fn num_periodic_columns(&self) -> usize {
        self.periodic.len()
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.periodic)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for RescueWithdrawAir {
    fn eval(&self, builder: &mut AB) {
        let c = consts();
        let (k, r) = (self.k, self.r);
        let main = builder.main();
        let pv: Vec<AB::Expr> = builder.public_values().iter().map(|&v| v.into()).collect();
        let per: Vec<AB::Expr> = builder.periodic_values().iter().map(|&v| v.into()).collect();
        let local = main.current_slice();
        let next = main.next_slice();
        let col = |i: usize| -> AB::Expr { local[i].into() };
        let ncol = |i: usize| -> AB::Expr { next[i].into() };
        let cst = |v: F| -> AB::Expr { AB::Expr::from(v) };

        let c0 = |i: usize, a: usize| if r > 1 { per[i * T + a].clone() } else { cst(c.rc[2 * i][a]) };
        let dd = |i: usize, a: usize| if r > 1 { per[(k + i) * T + a].clone() } else { cst(c.d[i][a]) };
        let base = if r > 1 { 2 * k * T + 2 } else { 0 };
        let last = if r > 1 { per[2 * k * T].clone() } else { AB::Expr::ONE };
        let slot_start = if r > 1 { per[2 * k * T + 1].clone() } else { AB::Expr::ONE };
        let (e1, e2, e3, r29, root_sel) =
            (per[base].clone(), per[base + 1].clone(), per[base + 2].clone(), per[base + 3].clone(), per[base + 4].clone());

        // Rounds.
        for i in 0..k {
            let x3: Vec<AB::Expr> = (0..T).map(|a| col(self.x(i, a)).cube()).collect();
            for a in 0..T {
                let lhs = (0..T).fold(c0(i, a), |acc, b| acc + x3[b].clone() * cst(c.m[a][b]));
                let z = (0..T).fold(-dd(i, a), |acc, b| acc + col(self.x(i + 1, b)) * cst(c.mi[a][b]));
                builder.assert_zero(lhs - z.cube());
            }
        }

        // Links: inside a slot X_k feeds the next row's X_0; at slot ends the feed-forward digest
        // `o(j) = X_k[j] + ff[j]` (or `X_k[j] + X_0[j]` when r == 1) is wired into the next slot's
        // input at the side the next direction bit names (`chain`), except after the nullifier and
        // change-note slots; never from the last row (transition only).
        let xk = |j: usize| col(self.x(k, j));
        let ff_in = |j: usize| if r > 1 { col(self.ff() + j) } else { col(self.x(0, j)) };
        let o = |j: usize| xk(j) + ff_in(j);
        let nx = |j: usize| ncol(self.x(0, j));
        let nbit = ncol(self.bit());
        let chain = last.clone() - e1.clone() - e2.clone();
        {
            let mut tr = builder.when_transition();
            for j in 0..D {
                let wire = (AB::Expr::ONE - nbit.clone()) * (nx(j) - o(j)) + nbit.clone() * (nx(D + j) - o(j));
                let inner = if r > 1 { (AB::Expr::ONE - last.clone()) * (nx(j) - xk(j)) } else { AB::Expr::ZERO };
                tr.assert_zero(inner + chain.clone() * wire);
            }
        }
        if r > 1 {
            for j in D..T {
                builder.assert_zero((AB::Expr::ONE - last.clone()) * (nx(j) - xk(j)));
            }
            for j in 0..D {
                builder.assert_zero(slot_start.clone() * (col(self.ff() + j) - col(self.x(0, j))));
            }
            for j in 0..D {
                builder.assert_zero((AB::Expr::ONE - last.clone()) * (ncol(self.ff() + j) - col(self.ff() + j)));
            }
        }

        // Booleans and constant registers.
        for b in [self.bit(), self.brw(), self.rab(), self.rbb()] {
            builder.assert_bool(col(b));
        }
        for i in (self.g()..self.g() + 2 * D).chain([self.brw()]) {
            builder.assert_zero(ncol(i) - col(i));
        }

        // First row: the nullifier slot hashes (n, TAU); the range-check accumulators start.
        {
            let mut first = builder.when_first_row();
            for j in 0..D {
                first.assert_zero(col(self.x(0, j)) - col(self.g() + j));
            }
            for j in 0..D {
                first.assert_zero(col(self.x(0, D + j)) - cst(F::from_u32(TAU[j])));
            }
            first.assert_zero(col(self.raa()) - col(self.rab()));
            first.assert_zero(col(self.rba()) - col(self.rbb()));
        }
        {
            let mut tr = builder.when_transition();
            tr.assert_zero(ncol(self.raa()) - col(self.raa()).double() - ncol(self.rab()));
            tr.assert_zero(ncol(self.rba()) - col(self.rba()).double() - ncol(self.rbb()));
        }

        let g = |j: usize| col(self.g() + j);
        let h = |j: usize| col(self.h() + j);
        let brw = col(self.brw());
        let vp_lo = h(0) - pv[3 * D].clone() + brw.clone() * cst(F::from_u32(1 << LIMB));
        let vp_hi = h(1) - pv[3 * D + 1].clone() - brw;

        // E1: the nullifier is public; the change-note slot hashes (P', (v'_lo, v'_hi, l)).
        {
            let mut b1 = builder.when(e1);
            for j in 0..D {
                b1.assert_zero(o(j) - pv[D + j].clone());
            }
            b1.assert_zero(nx(D) - vp_lo.clone());
            b1.assert_zero(nx(D + 1) - vp_hi.clone());
            for j in 0..6 {
                b1.assert_zero(nx(D + 2 + j) - h(2 + j));
            }
        }
        // E2: the change note is public; the note slot hashes (n, s).
        {
            let mut b2 = builder.when(e2);
            for j in 0..D {
                b2.assert_zero(o(j) - pv[2 * D + j].clone());
            }
            for j in 0..D {
                b2.assert_zero(nx(j) - g(j));
            }
        }
        // E3: the leaf slot hashes (P, (v_lo, v_hi, l)), P on the left.
        {
            let mut b3 = builder.when(e3);
            b3.assert_zero(nbit);
            for j in 0..D {
                b3.assert_zero(nx(D + j) - h(j));
            }
        }
        // R29: both limbs of v' are the 30-bit accumulators.
        {
            let mut b4 = builder.when(r29);
            b4.assert_zero(col(self.raa()) - vp_lo);
            b4.assert_zero(col(self.rba()) - vp_hi);
        }
        // ROOT: the last path slot's digest is the public root.
        {
            let mut b5 = builder.when(root_sel);
            for j in 0..D {
                b5.assert_zero(o(j) - pv[j].clone());
            }
        }
    }
}

/// A random withdrawal witness and its trace. Padding slots after the root continue the chain
/// with random siblings to the end of the trace.
pub fn rescue_withdraw_trace(air: &RescueWithdrawAir, seed: u64) -> (RowMajorMatrix<F>, Vec<F>) {
    let c = consts();
    let (k, r) = (air.k, air.r);
    let n = 1usize << air.log_n;
    let slots = n / r;
    let mut rng = StdRng::seed_from_u64(seed);
    let mut rf = || F::from_u32(rng.random_range(0..P_U32));
    let nn: [F; D] = core::array::from_fn(|_| rf());
    let s: [F; D] = core::array::from_fn(|_| rf());
    let label: [F; 6] = core::array::from_fn(|_| rf());
    let p_new: [F; D] = core::array::from_fn(|_| rf());
    let mut rng = StdRng::seed_from_u64(seed ^ 0x5eed_0023);
    let v_lo: u32 = rng.random_range(0..1u32 << LIMB);
    let v_hi: u32 = rng.random_range(1..1u32 << LIMB);
    let w_hi: u32 = rng.random_range(0..v_hi);
    let w_lo: u32 = rng.random_range(0..1u32 << LIMB);
    let borrow = u32::from(v_lo < w_lo);
    let vp_lo = v_lo + (borrow << LIMB) - w_lo;
    let vp_hi = v_hi - w_hi - borrow;
    assert!(vp_lo < 1 << LIMB && vp_hi < 1 << LIMB);
    let fu = F::from_u32;
    let vl: [F; D] = core::array::from_fn(|i| match i {
        0 => fu(v_lo),
        1 => fu(v_hi),
        _ => label[i - 2],
    });
    let vpl: [F; D] = core::array::from_fn(|i| match i {
        0 => fu(vp_lo),
        1 => fu(vp_hi),
        _ => label[i - 2],
    });
    let tau: [F; D] = TAU.map(fu);
    let cat = |a: &[F; D], b: &[F; D]| -> [F; T] { core::array::from_fn(|i| if i < D { a[i] } else { b[i - D] }) };

    let mut ins = vec![[F::ZERO; T]; slots];
    let mut bits = vec![0u32; slots];
    ins[SLOT_NH] = cat(&nn, &tau);
    ins[SLOT_CP] = cat(&p_new, &vpl);
    ins[SLOT_P] = cat(&nn, &s);
    let nh = compress(&c, &nn, &tau);
    let cp = compress(&c, &p_new, &vpl);
    let p = compress(&c, &nn, &s);
    ins[SLOT_L] = cat(&p, &vl);
    let mut node = compress(&c, &p, &vl);
    let mut root = [F::ZERO; D];
    for slot in SLOT_PATH0..slots {
        let sib: [F; D] = core::array::from_fn(|_| F::from_u32(rng.random_range(0..P_U32)));
        let b = rng.random_range(0..2u32);
        let (a, bb) = if b == 0 { (node, sib) } else { (sib, node) };
        ins[slot] = cat(&a, &bb);
        bits[slot] = b;
        node = compress(&c, &a, &bb);
        if slot == SLOT_PATH0 + DEPTH - 1 {
            root = node;
        }
    }

    let width = air.width();
    let mut values = vec![F::ZERO; width * n];
    let (mut acc_a, mut acc_b) = (F::ZERO, F::ZERO);
    for slot in 0..slots {
        let st = rescue_states(&c, ins[slot]);
        for j in 0..r {
            let row_idx = slot * r + j;
            let row = &mut values[row_idx * width..(row_idx + 1) * width];
            for i in 0..=k {
                row[air.x(i, 0)..air.x(i, 0) + T].copy_from_slice(&st[j * k + i]);
            }
            if j == 0 {
                row[air.bit()] = fu(bits[slot]);
            }
            row[air.g()..air.g() + D].copy_from_slice(&nn);
            row[air.h()..air.h() + D].copy_from_slice(&vl);
            row[air.brw()] = fu(borrow);
            let bit_at = |v: u32| if row_idx < RC_ROWS { (v >> (LIMB - 1 - row_idx)) & 1 } else { 0 };
            let (ba, bb) = (bit_at(vp_lo), bit_at(vp_hi));
            acc_a = acc_a.double() + fu(ba);
            acc_b = acc_b.double() + fu(bb);
            row[air.rab()] = fu(ba);
            row[air.raa()] = acc_a;
            row[air.rbb()] = fu(bb);
            row[air.rba()] = acc_b;
            if r > 1 {
                row[air.ff()..air.ff() + D].copy_from_slice(&st[0][..D]);
            }
        }
    }
    let mut pis = Vec::with_capacity(RESCUE_NUM_PUBLIC);
    pis.extend_from_slice(&root);
    pis.extend_from_slice(&nh);
    pis.extend_from_slice(&cp);
    pis.push(fu(w_lo));
    pis.push(fu(w_hi));
    (RowMajorMatrix::new(values, width), pis)
}
