//! Withdrawal STARK AIR under Athena Consortium's unmodified `RESCUE(p, 24, 8)` true capacity-8
//! sponge (report v1.0.1, `t = 24, r = 16, c = 8, alpha = 3, 8` rounds), `k = 1` round per row.
//!
//! True sponge 2-to-1 compression (zero feed-forward):
//!   `C(a, b, dom) = perm_24(a[0..8] || b[0..8] || [dom, 0, 0, 0, 0, 0, 0, 0])[0..8]`.
//! Domain tags: `DOMAIN_LEAF = 1`, `DOMAIN_NODE = 2`, `DOMAIN_NH = 3`, `DOMAIN_PK = 4`.
//! The statement has 36 permutations:
//!   `NH = C(n, TAU, DOMAIN_NH)`,
//!   `C' = C(P', (v'_lo, v'_hi, l), DOMAIN_LEAF)`,
//!   `P  = C(n, s, DOMAIN_PK)`,
//!   `L  = C(P, (v_lo, v_hi, l), DOMAIN_LEAF)`,
//!   and 32 Merkle path levels from `L` to `root` (`DOMAIN_NODE`).
//! Public values (32 total):
//!   `root[8] || nullifier[8] || changeNote[8] || withdrawValueLo || withdrawValueHi || recipientLimbs[6]`.
//! The 6 recipient limbs encode the 160-bit EVM `address recipient` as 6 x 27-bit little-endian
//! canonical limbs (`< P`) and are absorbed into the Fiat-Shamir transcript before `alpha` is
//! sampled, binding the withdrawal recipient without adding AIR constraints.
//!
//! For `k = 1` (`r = 8` rows per permutation, `36 * 8 = 288` used rows -> `2^9 = 512` rows), trace
//! width is 73 columns with 164 constraints of degree at most 3.

use std::borrow::Cow;

use monad_pq_prover::F;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

#[allow(clippy::unreadable_literal, dead_code)]
mod rescue24_consts {
    include!("rescue24_consts.rs");
}

use rescue24_consts::{RESCUE_BETA, RESCUE_MDS, RESCUE_MDS_INV, RESCUE_RC, RESCUE_ROUNDS, RESCUE_T};

const T: usize = RESCUE_T;
const D: usize = 8;
const LIMB: usize = 30;
const DEPTH: usize = 32;
const BATCH_SIZE: usize = 64;
const SLOT_NH: usize = 0;
const SLOT_CP: usize = 1;
const SLOT_P: usize = 2;
const SLOT_L: usize = 3;
const SLOT_PATH0: usize = 4;
const SLOTS_USED: usize = SLOT_PATH0 + DEPTH;
const AMOUNT_BITS: usize = 2 * LIMB;
const TAU: [u32; D] = [1, 0, 0, 0, 0, 0, 0, 0];
const DOMAIN_LEAF: u32 = 1;
const DOMAIN_NODE: u32 = 2;
const DOMAIN_NH: u32 = 3;
const DOMAIN_PK: u32 = 4;
pub const RESCUE24_NUM_RECIPIENT_LIMBS: usize = 6;
pub const RESCUE24_NUM_PUBLIC: usize = 3 * D + 2 + RESCUE24_NUM_RECIPIENT_LIMBS;
const P_U32: u32 = 0x7f00_0001;

/// Fixed test recipient addresses bound into proof 0 (EOA) and proof 1 (V2 rollover pool).
pub const TEST_RECIPIENT_0: [u8; 20] = [
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x01,
];
pub const TEST_RECIPIENT_1: [u8; 20] = [
    0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
    0x22, 0x22, 0x22, 0x02,
];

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
    let f = F::from_u32;
    let m: [[F; T]; T] = core::array::from_fn(|a| core::array::from_fn(|b| f(RESCUE_MDS[a][b])));
    let mi: [[F; T]; T] =
        core::array::from_fn(|a| core::array::from_fn(|b| f(RESCUE_MDS_INV[a][b])));
    let rc: [[F; T]; 2 * RESCUE_ROUNDS] =
        core::array::from_fn(|r| core::array::from_fn(|a| f(RESCUE_RC[r][a])));
    let d = core::array::from_fn(|r| matvec(&mi, &rc[2 * r + 1]));
    Consts { m, mi, rc, d }
}

/// The 9 states of one `RESCUE(p, 24, 8)` permutation (input, then after each round).
fn rescue24_states(c: &Consts, input: [F; T]) -> Vec<[F; T]> {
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

fn sponge_input(a: &[F; D], b: &[F; D], domain_tag: u32) -> [F; T] {
    core::array::from_fn(|i| {
        if i < D {
            a[i]
        } else if i < 2 * D {
            b[i - D]
        } else if i == 2 * D {
            F::from_u32(domain_tag)
        } else {
            F::ZERO
        }
    })
}

fn compress24(c: &Consts, a: &[F; D], b: &[F; D], domain_tag: u32) -> [F; D] {
    let out = rescue24_states(c, sponge_input(a, b, domain_tag)).pop().unwrap();
    core::array::from_fn(|i| out[i])
}

/// Encodes a 20-byte EVM address into 6 x 27-bit little-endian canonical KoalaBear limbs (`< P`).
pub fn encode_recipient(addr: [u8; 20]) -> [F; RESCUE24_NUM_RECIPIENT_LIMBS] {
    let mut val = [0u8; 32];
    val[12..32].copy_from_slice(&addr);
    let hi = u128::from_be_bytes(val[0..16].try_into().unwrap());
    let lo = u128::from_be_bytes(val[16..32].try_into().unwrap());
    let mask = (1u128 << 27) - 1;
    let l0 = (lo & mask) as u32;
    let l1 = ((lo >> 27) & mask) as u32;
    let l2 = ((lo >> 54) & mask) as u32;
    let l3 = ((lo >> 81) & mask) as u32;
    // Bits 108..135 span lo[108..128] (20 bits) and hi[0..7] (7 bits).
    let l4 = (((lo >> 108) | ((hi & 0x7f) << 20)) & mask) as u32;
    // Bits 135..160 are hi[7..32] (25 bits).
    let l5 = ((hi >> 7) & ((1u128 << 25) - 1)) as u32;
    [l0, l1, l2, l3, l4, l5].map(F::from_u32)
}

pub struct Rescue24WithdrawAir {
    k: usize,
    r: usize,
    log_n: usize,
    periodic: Vec<Vec<F>>,
}

impl Rescue24WithdrawAir {
    pub fn new(k: usize, log_n: usize) -> Self {
        assert!(k > 0 && RESCUE_ROUNDS.is_multiple_of(k), "rounds-per-row must divide 8");
        let r = RESCUE_ROUNDS / k;
        let n = 1usize << log_n;
        assert!(
            n >= SLOTS_USED * r && n > AMOUNT_BITS,
            "trace too short: need 2^{} rows",
            (SLOTS_USED * r - 1).ilog2() + 1
        );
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

    fn one_hot_rows(&self) -> [usize; 6] {
        let end = |s: usize| s * self.r + self.r - 1;
        [
            end(SLOT_NH),
            end(SLOT_CP),
            end(SLOT_P),
            LIMB - 1,
            AMOUNT_BITS - 1,
            end(SLOT_PATH0 + DEPTH - 1),
        ]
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
    // Amount columns are three adjacent (bit, accumulator) pairs for input, change, and withdrawal.
    fn amount_cols(&self) -> [(usize, usize); 3] {
        let start = self.brw() + 1;
        [
            (start, start + 1),
            (start + 2, start + 3),
            (start + 4, start + 5),
        ]
    }
    fn carry(&self) -> usize {
        self.brw() + 7
    }
}

impl BaseAir<F> for Rescue24WithdrawAir {
    fn width(&self) -> usize {
        self.carry() + 1
    }

    fn num_public_values(&self) -> usize {
        RESCUE24_NUM_PUBLIC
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

impl<AB: AirBuilder<F = F>> Air<AB> for Rescue24WithdrawAir {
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

        let c0 = |i: usize, a: usize| {
            if r > 1 { per[i * T + a].clone() } else { cst(c.rc[2 * i][a]) }
        };
        let dd = |i: usize, a: usize| {
            if r > 1 { per[(k + i) * T + a].clone() } else { cst(c.d[i][a]) }
        };
        let base = if r > 1 { 2 * k * T + 2 } else { 0 };
        let last = if r > 1 { per[2 * k * T].clone() } else { AB::Expr::ONE };
        let slot_start = if r > 1 { per[2 * k * T + 1].clone() } else { AB::Expr::ONE };
        let (e1, e2, e3, r29, r59, root_sel) = (
            per[base].clone(),
            per[base + 1].clone(),
            per[base + 2].clone(),
            per[base + 3].clone(),
            per[base + 4].clone(),
            per[base + 5].clone(),
        );

        // Rounds: M x^3 + c0 = (M^-1 y - d)^3 for all 24 lanes.
        for i in 0..k {
            let x3: Vec<AB::Expr> = (0..T).map(|a| col(self.x(i, a)).cube()).collect();
            for a in 0..T {
                let lhs = (0..T).fold(c0(i, a), |acc, b| acc + x3[b].clone() * cst(c.m[a][b]));
                let z = (0..T)
                    .fold(-dd(i, a), |acc, b| acc + col(self.x(i + 1, b)) * cst(c.mi[a][b]));
                builder.assert_zero(lhs - z.cube());
            }
        }

        // True sponge links: digest is simply `o(j) = X_k[j]` (no feed-forward).
        let xk = |j: usize| col(self.x(k, j));
        let nx = |j: usize| ncol(self.x(0, j));
        let nbit = ncol(self.bit());
        let chain = last.clone() - e1.clone() - e2.clone();
        {
            let mut tr = builder.when_transition();
            for j in 0..D {
                let wire = (AB::Expr::ONE - nbit.clone()) * (nx(j) - xk(j))
                    + nbit.clone() * (nx(D + j) - xk(j));
                let inner = if r > 1 {
                    (AB::Expr::ONE - last.clone()) * (nx(j) - xk(j))
                } else {
                    AB::Expr::ZERO
                };
                tr.assert_zero(inner + chain.clone() * wire);
            }
        }
        if r > 1 {
            for j in D..T {
                builder.assert_zero((AB::Expr::ONE - last.clone()) * (nx(j) - xk(j)));
            }
        }
        // Capacity IV at every slot start: lanes 17..23 are 0; lane 16 is DOMAIN_NODE on all
        // path & padding slots (rows following `last - e1 - e2 - e3`), DOMAIN_LEAF after E1 and E3,
        // DOMAIN_PK after E2, and DOMAIN_NH on first_row.
        for j in (2 * D + 1)..T {
            builder.assert_zero(slot_start.clone() * col(self.x(0, j)));
        }
        {
            let mut tr = builder.when_transition();
            let path_prev = last.clone() - e1.clone() - e2.clone() - e3.clone();
            tr.assert_zero(path_prev * (nx(2 * D) - cst(F::from_u32(DOMAIN_NODE))));
        }

        // Booleans and constant registers.
        let amount_cols = self.amount_cols();
        for b in [self.bit(), self.brw()]
            .into_iter()
            .chain(amount_cols.map(|(bit, _)| bit))
            .chain([self.carry()])
        {
            builder.assert_bool(col(b));
        }
        for i in (self.g()..self.g() + 2 * D).chain([self.brw()]) {
            builder.assert_zero(ncol(i) - col(i));
        }

        // First row: nullifier slot hashes (n, TAU, DOMAIN_NH); range-check accumulators start.
        {
            let mut first = builder.when_first_row();
            for j in 0..D {
                first.assert_zero(col(self.x(0, j)) - col(self.g() + j));
            }
            for (j, &t_j) in TAU.iter().enumerate() {
                first.assert_zero(col(self.x(0, D + j)) - cst(F::from_u32(t_j)));
            }
            first.assert_zero(col(self.x(0, 2 * D)) - cst(F::from_u32(DOMAIN_NH)));
            for (bit, acc) in amount_cols {
                first.assert_zero(col(acc) - col(bit));
            }
            first.assert_zero(col(self.carry()));
        }
        {
            let mut tr = builder.when_transition();
            let keep = AB::Expr::ONE - r29.clone();
            for (bit, acc) in amount_cols {
                tr.assert_zero(ncol(acc) - keep.clone() * col(acc).double() - ncol(bit));
            }
            // MSB first: the next row supplies this bit's carry-in. This equality has no field wrap.
            let [value, change, withdraw] = amount_cols.map(|(bit, _)| col(bit));
            tr.assert_zero(
                value - change - withdraw - ncol(self.carry()) + col(self.carry()).double(),
            );
        }

        let g = |j: usize| col(self.g() + j);
        let h = |j: usize| col(self.h() + j);
        let brw = col(self.brw());
        let vp_lo = h(0) - pv[3 * D].clone() + brw.clone() * cst(F::from_u32(1 << LIMB));
        let vp_hi = h(1) - pv[3 * D + 1].clone() - brw.clone();

        // E1: NH is public; next slot (C') hashes (P', (v'_lo, v'_hi, l), DOMAIN_LEAF).
        {
            let mut b1 = builder.when(e1);
            for j in 0..D {
                b1.assert_zero(xk(j) - pv[D + j].clone());
            }
            b1.assert_zero(nx(D) - vp_lo.clone());
            b1.assert_zero(nx(D + 1) - vp_hi.clone());
            for j in 0..6 {
                b1.assert_zero(nx(D + 2 + j) - h(2 + j));
            }
            b1.assert_zero(nx(2 * D) - cst(F::from_u32(DOMAIN_LEAF)));
        }
        // E2: C' is public; next slot (P) hashes (n, s, DOMAIN_PK).
        {
            let mut b2 = builder.when(e2);
            for j in 0..D {
                b2.assert_zero(xk(j) - pv[2 * D + j].clone());
            }
            for j in 0..D {
                b2.assert_zero(nx(j) - g(j));
            }
            b2.assert_zero(nx(2 * D) - cst(F::from_u32(DOMAIN_PK)));
        }
        // E3: next slot (L) hashes (P, (v_lo, v_hi, l), DOMAIN_LEAF), P on the left.
        {
            let mut b3 = builder.when(e3);
            b3.assert_zero(nbit);
            for j in 0..D {
                b3.assert_zero(nx(D + j) - h(j));
            }
            b3.assert_zero(nx(2 * D) - cst(F::from_u32(DOMAIN_LEAF)));
        }
        // Accumulate 30 bits for each limb. The carry between limbs is the change note's borrow.
        for (selector, limb, change, carry_in) in
            [(r29, 1, vp_hi, brw), (r59, 0, vp_lo, AB::Expr::ZERO)]
        {
            let mut end = builder.when(selector);
            let [value_acc, change_acc, withdraw_acc] = amount_cols.map(|(_, acc)| col(acc));
            end.assert_zero(value_acc - h(limb));
            end.assert_zero(change_acc - change);
            end.assert_zero(withdraw_acc - pv[3 * D + limb].clone());
            end.assert_zero(ncol(self.carry()) - carry_in);
        }
        // ROOT: last path slot's digest is the public root.
        {
            let mut b5 = builder.when(root_sel);
            for (j, pv_j) in pv.iter().enumerate().take(D) {
                b5.assert_zero(xk(j) - pv_j.clone());
            }
        }
    }
}

/// Deterministic note witness for one deposit in the shared epoch-0 test batch.
struct TestNote {
    nn: [F; D],
    s: [F; D],
    p_new: [F; D],
    p_key: [F; D],
    v_lo: u32,
    v_hi: u32,
    w_lo: u32,
    w_hi: u32,
    label0: u32,
    recipient: [u8; 20],
}

fn test_note(c: &Consts, idx: usize) -> TestNote {
    let mut rng = StdRng::seed_from_u64(0x5232_3400 + idx as u64);
    let mut rf = || F::from_u32(rng.random_range(0..P_U32));
    let nn: [F; D] = core::array::from_fn(|_| rf());
    let s: [F; D] = core::array::from_fn(|_| rf());
    let p_new: [F; D] = core::array::from_fn(|_| rf());
    let p_key = compress24(c, &nn, &s, DOMAIN_PK);
    let (v_lo, v_hi, w_lo, w_hi, label0, recipient) = if idx == 0 {
        (500_000, 2, 200_000, 1, 7, TEST_RECIPIENT_0)
    } else {
        // Exercises borrow across the 30-bit limb boundary (`v_lo < w_lo`).
        (100_000, 3, 250_000, 1, 9, TEST_RECIPIENT_1)
    };
    TestNote { nn, s, p_new, p_key, v_lo, v_hi, w_lo, w_hi, label0, recipient }
}

/// Builds a valid withdrawal trace for proof `proof_idx` (`0` or `1` spend leaves `0` and `1` of
/// the same 64-leaf epoch-0 batch in `Rescue24L0Pool`; higher indices use independent random paths).
pub fn rescue24_withdraw_trace(air: &Rescue24WithdrawAir, proof_idx: usize) -> (RowMajorMatrix<F>, Vec<F>) {
    let c = consts();
    let (k, r) = (air.k, air.r);
    let n = 1usize << air.log_n;
    let slots = n / r;
    let fu = F::from_u32;

    // Precompute empty-subtree zeros matching `Rescue24L0Pool.ZEROS`.
    let mut zeros = [[F::ZERO; D]; DEPTH];
    for lvl in 1..DEPTH {
        zeros[lvl] = compress24(&c, &zeros[lvl - 1], &zeros[lvl - 1], DOMAIN_NODE);
    }

    let note = test_note(&c, proof_idx);
    let borrow = u32::from(note.v_lo < note.w_lo);
    let vp_lo = note.v_lo + (borrow << LIMB) - note.w_lo;
    let vp_hi = note.v_hi - note.w_hi - borrow;
    assert!(vp_lo < 1 << LIMB && vp_hi < 1 << LIMB);

    let vl: [F; D] = [fu(note.v_lo), fu(note.v_hi), fu(note.label0), F::ZERO, F::ZERO, F::ZERO, F::ZERO, F::ZERO];
    let vpl: [F; D] = [fu(vp_lo), fu(vp_hi), fu(note.label0), F::ZERO, F::ZERO, F::ZERO, F::ZERO, F::ZERO];
    let tau: [F; D] = TAU.map(fu);

    // Build the 64-leaf epoch-0 batch: leaves 0 and 1 are `test_note(0)` and `test_note(1)`,
    // leaves 2..63 are empty `(0, 0)` deposits.
    let mut leaves = [[F::ZERO; D]; BATCH_SIZE];
    let empty_leaf = compress24(&c, &[F::ZERO; D], &[F::ZERO; D], DOMAIN_LEAF);
    for (idx, leaf) in leaves.iter_mut().enumerate() {
        if idx < 2 {
            let tn = test_note(&c, idx);
            let m = [fu(tn.v_lo), fu(tn.v_hi), fu(tn.label0), F::ZERO, F::ZERO, F::ZERO, F::ZERO, F::ZERO];
            *leaf = compress24(&c, &tn.p_key, &m, DOMAIN_LEAF);
        } else {
            *leaf = empty_leaf;
        }
    }

    let mut path_sibs = [[F::ZERO; D]; DEPTH];
    let mut path_bits = [0u32; DEPTH];
    if proof_idx < 2 {
        let mut cur_lvl = leaves.to_vec();
        let mut idx = proof_idx;
        for level in 0..6 {
            path_bits[level] = (idx & 1) as u32;
            path_sibs[level] = cur_lvl[idx ^ 1];
            cur_lvl = (0..cur_lvl.len() / 2)
                .map(|j| compress24(&c, &cur_lvl[2 * j], &cur_lvl[2 * j + 1], DOMAIN_NODE))
                .collect();
            idx >>= 1;
        }
        for level in 6..DEPTH {
            path_bits[level] = 0;
            path_sibs[level] = zeros[level];
        }
    } else {
        let mut rng = StdRng::seed_from_u64(0x5232_34ff + proof_idx as u64);
        for level in 0..DEPTH {
            path_bits[level] = rng.random_range(0..2u32);
            path_sibs[level] = core::array::from_fn(|_| F::from_u32(rng.random_range(0..P_U32)));
        }
    }

    let mut ins = vec![[F::ZERO; T]; slots];
    let mut bits = vec![0u32; slots];
    ins[SLOT_NH] = sponge_input(&note.nn, &tau, DOMAIN_NH);
    ins[SLOT_CP] = sponge_input(&note.p_new, &vpl, DOMAIN_LEAF);
    ins[SLOT_P] = sponge_input(&note.nn, &note.s, DOMAIN_PK);
    let nh = compress24(&c, &note.nn, &tau, DOMAIN_NH);
    let cp = compress24(&c, &note.p_new, &vpl, DOMAIN_LEAF);
    let p = compress24(&c, &note.nn, &note.s, DOMAIN_PK);
    ins[SLOT_L] = sponge_input(&p, &vl, DOMAIN_LEAF);
    let mut node = compress24(&c, &p, &vl, DOMAIN_LEAF);
    let mut root = [F::ZERO; D];
    for slot in SLOT_PATH0..slots {
        let level = slot - SLOT_PATH0;
        let (b, sib) = if level < DEPTH {
            (path_bits[level], path_sibs[level])
        } else {
            (0, [F::ZERO; D])
        };
        let (a, bb) = if b == 0 { (node, sib) } else { (sib, node) };
        ins[slot] = sponge_input(&a, &bb, DOMAIN_NODE);
        bits[slot] = b;
        node = compress24(&c, &a, &bb, DOMAIN_NODE);
        if slot == SLOT_PATH0 + DEPTH - 1 {
            root = node;
        }
    }

    let width = air.width();
    let mut values = vec![F::ZERO; width * n];
    let amount = |lo, hi| u64::from(lo) | (u64::from(hi) << LIMB);
    let amounts = [
        amount(note.v_lo, note.v_hi),
        amount(vp_lo, vp_hi),
        amount(note.w_lo, note.w_hi),
    ];
    let mut accumulators = [F::ZERO; 3];
    for slot in 0..slots {
        let st = rescue24_states(&c, ins[slot]);
        for j in 0..r {
            let row_idx = slot * r + j;
            let row = &mut values[row_idx * width..(row_idx + 1) * width];
            for i in 0..=k {
                row[air.x(i, 0)..air.x(i, 0) + T].copy_from_slice(&st[j * k + i]);
            }
            if j == 0 {
                row[air.bit()] = fu(bits[slot]);
            }
            row[air.g()..air.g() + D].copy_from_slice(&note.nn);
            row[air.h()..air.h() + D].copy_from_slice(&vl);
            row[air.brw()] = fu(borrow);
            if row_idx == LIMB {
                accumulators = [F::ZERO; 3];
            }
            for ((bit_col, acc_col), (value, acc)) in air
                .amount_cols()
                .into_iter()
                .zip(amounts.into_iter().zip(&mut accumulators))
            {
                let bit = if row_idx < AMOUNT_BITS {
                    (value >> (AMOUNT_BITS - 1 - row_idx)) & 1
                } else {
                    0
                };
                row[bit_col] = fu(bit as u32);
                *acc = acc.double() + row[bit_col];
                row[acc_col] = *acc;
            }
            if row_idx < AMOUNT_BITS {
                let shift = AMOUNT_BITS - row_idx;
                let mask = (1 << shift) - 1;
                row[air.carry()] =
                    fu((((amounts[1] & mask) + (amounts[2] & mask)) >> shift) as u32);
            }
        }
    }

    let mut pis = Vec::with_capacity(RESCUE24_NUM_PUBLIC);
    pis.extend_from_slice(&root);
    pis.extend_from_slice(&nh);
    pis.extend_from_slice(&cp);
    pis.push(fu(note.w_lo));
    pis.push(fu(note.w_hi));
    pis.extend_from_slice(&encode_recipient(note.recipient));
    (RowMajorMatrix::new(values, width), pis)
}

#[cfg(test)]
mod tests {
    use super::*;
    use monad_pq_prover::{Challenger, EF, FriConfig, MyPcs, build_pcs};
    use p3_field::PrimeField32;
    use p3_keccak::Keccak256Hash;
    use p3_uni_stark::{StarkConfig, prove, verify};
    use rescue24_consts::RESCUE_TEST_VECTOR;

    type TestSC = StarkConfig<MyPcs, EF, Challenger>;

    fn test_config() -> TestSC {
        let mut rng = StdRng::seed_from_u64(7);
        let fri = FriConfig {
            log_blowup: 2,
            log_final_poly_len: 5,
            max_log_arity: 2,
            num_queries: 4,
            batch_pow_bits: 0,
            commit_pow_bits: 0,
            query_pow_bits: 0,
        };
        let (pcs, _) = build_pcs(&mut rng, &fri);
        TestSC::new(pcs, Challenger::from_hasher(vec![], Keccak256Hash {}))
            .with_ood_proof_of_work_bits(0)
    }

    #[test]
    fn athena_t24_test_vector_and_mds_inverse() {
        let c = consts();
        let out = rescue24_states(&c, core::array::from_fn(F::from_usize)).pop().unwrap();
        for a in 0..T {
            assert_eq!(out[a].as_canonical_u32(), RESCUE_TEST_VECTOR[a], "lane {a}");
            for b in 0..T {
                let v = (0..T).fold(F::ZERO, |acc, j| acc + c.m[a][j] * c.mi[j][b]);
                assert_eq!(v, if a == b { F::ONE } else { F::ZERO }, "M * M^-1 ({a},{b})");
            }
        }
    }

    #[test]
    fn withdraw_air_satisfies_constraints_and_shared_epoch0_root() {
        let air = Rescue24WithdrawAir::new(1, 9);
        assert_eq!(air.width(), 73);
        assert_eq!(air.num_public_values(), 32);
        let (t0, p0) = rescue24_withdraw_trace(&air, 0);
        let (t1, p1) = rescue24_withdraw_trace(&air, 1);
        // Proof 0 and Proof 1 spend leaves 0 and 1 of the exact same epoch-0 batch.
        assert_eq!(&p0[0..8], &p1[0..8], "proof 0 and proof 1 must share epoch-0 root");
        assert_ne!(&p0[8..16], &p1[8..16], "distinct nullifiers");

        let config = test_config();
        for (trace, pis) in [(t0, p0), (t1, p1)] {
            let proof = prove(&config, &air, trace, &pis).expect("prove valid witness");
            verify(&config, &air, &proof, &pis).expect("verify valid witness");
        }
    }

    #[test]
    fn withdraw_air_rejects_amount_boundary_mutations() {
        use p3_air::check_all_constraints;

        let air = Rescue24WithdrawAir::new(1, 9);
        let (trace, mut pis) = rescue24_withdraw_trace(&air, 1);
        let rejects = |trace: &RowMajorMatrix<F>, pis: &[F]| {
            !check_all_constraints(&air, trace, pis, Some(1)).failures.is_empty()
        };
        for row in [0, LIMB, AMOUNT_BITS] {
            let mut bad = trace.clone();
            let carry = &mut bad.values[row * air.width() + air.carry()];
            *carry = F::ONE - *carry;
            assert!(rejects(&bad, &pis), "carry on row {row}");
        }
        pis[24] = F::from_u32(1 << LIMB);
        assert!(rejects(&trace, &pis), "withdrawal limb outside the 30-bit range");
    }

    #[test]
    fn cube_map_is_bijection_on_koalabear() {
        // Since P = 2^31 - 2^24 + 1 is prime and 3 * RESCUE_BETA == 2 * (P - 1) + 1,
        // Fermat's Little Theorem guarantees (y^3)^BETA == y for every y in F_P, so every
        // inverse-S-box hint in `Rescue24HintedSwar` is unique.
        assert_eq!(3u64 * RESCUE_BETA, 2u64 * u64::from(P_U32 - 1) + 1);
        for sample in [0u32, 1, 2, 3, 42, 0x3fff_ffff, P_U32 - 2, P_U32 - 1] {
            let y = F::from_u32(sample);
            assert_eq!(y.cube().exp_u64(RESCUE_BETA), y);
            assert_eq!(y.exp_u64(RESCUE_BETA).cube(), y);
        }
    }

    #[test]
    fn withdraw_air_rejects_security_mutations() {
        use p3_air::check_all_constraints;

        let air = Rescue24WithdrawAir::new(1, 9);
        let w = air.width();
        let (trace, pis) = rescue24_withdraw_trace(&air, 1);
        let rejects = |t: &RowMajorMatrix<F>, p: &[F]| {
            !check_all_constraints(&air, t, p, Some(1)).failures.is_empty()
        };

        // 1. Value underflow (`w_hi > v_hi`, withdrawing more than note balance).
        let mut underflow_pis = pis.clone();
        underflow_pis[25] = F::from_u32(10);
        assert!(rejects(&trace, &underflow_pis), "underflow w > v must fail");

        // 2. Wrong borrow register `brw`.
        let mut bad_brw = trace.clone();
        for row in 0..(1usize << air.log_n) {
            bad_brw.values[row * w + air.brw()] = F::ONE - bad_brw.values[row * w + air.brw()];
        }
        assert!(rejects(&bad_brw, &pis), "wrong borrow bit must fail");

        // 3. Mutating change-note `label` (attempting to launder note label into change note).
        let mut bad_label = trace.clone();
        bad_label.values[SLOT_CP * 8 * w + air.x(0, D + 2)] += F::ONE;
        assert!(rejects(&bad_label, &pis), "mutated change-note label must fail");

        // 4. Non-zero capacity lane (lane 17) at slot start.
        let mut bad_cap = trace.clone();
        bad_cap.values[SLOT_PATH0 * 8 * w + air.x(0, 17)] = F::ONE;
        assert!(rejects(&bad_cap, &pis), "non-zero capacity lane must fail");

        // 5. Wrong domain tag (lane 16) on Merkle path slot.
        let mut bad_dom = trace.clone();
        bad_dom.values[SLOT_PATH0 * 8 * w + air.x(0, 16)] = F::from_u32(DOMAIN_LEAF);
        assert!(rejects(&bad_dom, &pis), "wrong domain tag must fail");
    }

    #[test]
    #[should_panic]
    fn withdraw_air_rejects_flipped_direction_bit() {
        let air = Rescue24WithdrawAir::new(1, 9);
        let (mut trace, pis) = rescue24_withdraw_trace(&air, 0);
        // Flip the direction bit of Merkle path level 0 (row = SLOT_PATH0 * 8 = 32).
        let w = air.width();
        let idx = SLOT_PATH0 * 8 * w + air.bit();
        trace.values[idx] = F::ONE - trace.values[idx];
        let config = test_config();
        let proof = prove(&config, &air, trace, &pis).expect("prove");
        verify(&config, &air, &proof, &pis).expect("should fail");
    }
}
