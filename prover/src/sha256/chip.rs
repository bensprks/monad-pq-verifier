//! Narrow serialized SHA-256 compression chip: 137 columns, 4 rows per round, 256 rows per block.
//!
//! # Encoding
//!
//! Bits are committed as signs `s = 1 - 2b` in `{1, -1}` (booleanity `s^2 = 1`), so a three-way XOR
//! is a product `s1 * s2 * s3` (two multiplications, degree 3) and a logical shift multiplies by `1`.
//! A 16-bit limb of signs `s_0..s_15` packs to `(2^16 - 1 - sum 2^i s_i) / 2`. 32-bit words live in
//! registers as two 16-bit limbs `(lo, hi)`; additions carry explicitly with carries in `[0, 3]`.
//!
//! # Rows
//!
//! Round `t` of a block occupies rows `R0..R3` (`4t..4t+3` within the block). The 64-column ALU holds
//! two words' signs per row (`X`, `Y`), re-decomposed from the registers every round:
//!
//! | Row | `X` | `Y` | Constraints (window = this row and the next) |
//! |---|---|---|---|
//! | `R0` | `c` | `b` | `TA' = Σ0(a') + Maj(a', b, c)`, `TB' = h + K_t + W_t` |
//! | `R1` | `a` | `e` | `A' = TA + TB + Σ1(e) + Ch(e, f', g')`, `E' = TB + d + Σ1(e) + Ch(e, f', g')`, shift `B..D`, `F..H` |
//! | `R2` | `f` | `g` | `TB = act·A`, `TA = act·E`; in rounds 60–63 rotate the `H_in` FIFOs adding `TB`, `TA` |
//! | `R3` | `W_{t+1}` | `W_{t+14}` | `TA = σ1(Y) + W_{t+9} + σ0(X) + W_t`; shift the `W` window pushing `TA` |
//!
//! (`'` marks a next-row value.) Registers `A..H` hold round `t`'s state in `R0, R1` and round
//! `t + 1`'s in `R2, R3`. The block boundary is the window from `R3` of round 63 to `R0` of the next
//! block: `A..H` reset to the new `H_in`, the `W` window is free (the next message block) and `act`
//! may fall from 1 to 0. Rounds 48–63 keep extending the schedule; those words are never used.
//!
//! The finalisation `H_out = H_in + state` runs in `R2` of rounds 60–63, which see the final `d, h`,
//! then `c, g`, `b, f`, `a, e` in `A`, `E`. `H_in` is two 4-word FIFOs `P = [H3, H2, H1, H0]` and
//! `Q = [H7, H6, H5, H4]`; each finalisation step pops the front, adds `act·A` (resp. `act·E`) and
//! pushes it at the back, so after four steps both FIFOs are back in order. An inactive block
//! (`act = 0`) still runs its rounds but leaves `H_in` unchanged.
//!
//! # Range checks and limb canonicity
//!
//! Every value decomposed in the ALU has canonical 16-bit limbs. The words never decomposed are
//! `W_0` of each block and `H3`, `H7` of each block's input (they are only added). Their limbs are
//! pinned by the limb equations they appear in to small integers whose value is correct mod `2^32`,
//! which is all SHA-256 uses; a consumer of the digest must still range-check its limbs (the test AIR
//! binds them to public values).
//!
//! # Composition interface
//!
//! [`eval`] takes the selectors as expressions so a host AIR can supply them as periodic columns
//! ([`periodic_columns`], as the test AIR does) or as committed selector columns gated by its own
//! phase flag ([`Selectors::on`]). See `docs/SHA256.md` for the column map, which columns are free
//! in which phase, and where the message words are exposed.

use p3_air::AirBuilder;
use p3_field::{Algebra, Field, PrimeCharacteristicRing, TwoAdicField};

use super::{Block, IV, K, big_sigma0, big_sigma1, ch, maj, schedule, small_sigma0, small_sigma1};
use crate::F;

/// Signs of the first ALU word (`X[i]` for bit `i`, least significant first).
pub const X: usize = 0;
/// Signs of the second ALU word.
pub const Y: usize = 32;
/// Working registers `A..H`, two limbs `(lo, hi)` each.
pub const REG: usize = 64;
pub const REG_A: usize = REG;
pub const REG_B: usize = REG + 2;
pub const REG_C: usize = REG + 4;
pub const REG_D: usize = REG + 6;
pub const REG_E: usize = REG + 8;
pub const REG_F: usize = REG + 10;
pub const REG_G: usize = REG + 12;
pub const REG_H: usize = REG + 14;
/// Message-schedule window `W[0..16] = W_t..W_{t+15}`, two limbs each.
pub const W: usize = 80;
/// `H_in` FIFO `P = [H3, H2, H1, H0]`, two limbs each.
pub const HP: usize = 112;
/// `H_in` FIFO `Q = [H7, H6, H5, H4]`, two limbs each.
pub const HQ: usize = 120;
/// Time-multiplexed temporaries (two limbs each), see the module table.
pub const TA: usize = 128;
pub const TB: usize = 130;
/// Four carries in `[0, 3]`.
pub const CARRY: usize = 132;
/// 1 while the current block is hashed, 0 for trailing blocks.
pub const ACT: usize = 136;
pub const WIDTH: usize = 137;

pub const ROWS_PER_ROUND: usize = 4;
pub const ROUNDS: usize = 64;
pub const ROWS_PER_BLOCK: usize = ROWS_PER_ROUND * ROUNDS;
/// Rounds whose `R2` row performs one finalisation step.
pub const FIRST_FIN_ROUND: usize = 60;

/// Indices of the chip's periodic columns as [`periodic_columns`] returns them.
pub const PER_SEL0: usize = 0;
pub const PER_SEL1: usize = 1;
pub const PER_SEL2: usize = 2;
pub const PER_K_LO: usize = 3;
pub const PER_K_HI: usize = 4;
pub const PER_FIN: usize = 5;
pub const PER_LAST: usize = 6;
pub const NUM_PERIODIC: usize = 7;

/// Selector and constant inputs to [`eval`].
///
/// `sel[j]` must be 1 on row `R_j` of every round and 0 elsewhere (one-hot); `k_lo`, `k_hi` must
/// equal the limbs of `K_t` on `R0` rows; `fin` must be 1 on `R2` rows of rounds 60–63 and 0 on
/// other `R2` rows; `last` must be 1 on the `R3` row of round 63 and 0 on other `R3` rows.
/// `k_lo`, `k_hi`, `fin` and `last` are only read multiplied by the matching `sel[j]`.
///
/// `on` gates the constraints that hold `A..H`, `W`, `H_in` and `act` between updates. `None` (the
/// standalone chip) holds them on every row. A host AIR with other phases passes its boolean phase
/// flag and selectors `sel[j] = on * periodic_j` (committed, so the products stay degree ≤ 4); then
/// every chip constraint except the sign and carry range checks vanishes where `on = 0`.
pub struct Selectors<E> {
    pub sel: [E; 4],
    pub k_lo: E,
    pub k_hi: E,
    pub fin: E,
    pub last: E,
    pub on: Option<E>,
}

impl<E: PrimeCharacteristicRing + Clone> Selectors<E> {
    /// Selectors from the periodic values in [`periodic_columns`] order (`sel[3]` is derived).
    pub fn from_periodic(p: &[E]) -> Self {
        let s3 = E::ONE - p[PER_SEL0].clone() - p[PER_SEL1].clone() - p[PER_SEL2].clone();
        Self {
            sel: [
                p[PER_SEL0].clone(),
                p[PER_SEL1].clone(),
                p[PER_SEL2].clone(),
                s3,
            ],
            k_lo: p[PER_K_LO].clone(),
            k_hi: p[PER_K_HI].clone(),
            fin: p[PER_FIN].clone(),
            last: p[PER_LAST].clone(),
            on: None,
        }
    }
}

/// Period-4 row selectors and period-256 round constants for [`Selectors::from_periodic`].
///
/// A round-indexed column only matters on one row per round, so its other 192 values are chosen to
/// make its interpolant have degree 63 (64 coefficients) instead of 255; codegen drops the zero
/// coefficients, so each costs 63 Horner steps on chain.
pub fn periodic_columns() -> Vec<Vec<F>> {
    let one_hot = |j: usize| (0..4).map(|i| F::from_bool(i == j)).collect::<Vec<_>>();
    let k_lo: [u32; 64] = core::array::from_fn(|t| K[t] & 0xffff);
    let k_hi: [u32; 64] = core::array::from_fn(|t| K[t] >> 16);
    let fin: [u32; 64] = core::array::from_fn(|t| u32::from(t >= FIRST_FIN_ROUND));
    let last: [u32; 64] = core::array::from_fn(|t| u32::from(t == ROUNDS - 1));
    vec![
        one_hot(0),
        one_hot(1),
        one_hot(2),
        round_column(0, &k_lo),
        round_column(0, &k_hi),
        round_column(2, &fin),
        round_column(3, &last),
    ]
}

/// Period-256 column equal to `vals[t]` on row `4t + sub_row`, extended to the other rows by the
/// degree-63 polynomial through those 64 points.
pub fn round_column(sub_row: usize, vals: &[u32; 64]) -> Vec<F> {
    let w64 = F::two_adic_generator(6);
    let w256 = F::two_adic_generator(8);
    assert_eq!(w256.exp_power_of_2(2), w64);
    // h(w64^t) = vals[t]; column[r] = h(w256^(r - sub_row)).
    let inv64 = F::from_u32(64).inverse();
    let w64_inv = w64.inverse();
    let coeffs: Vec<F> = (0..64)
        .map(|k| {
            let step = w64_inv.exp_u64(k as u64);
            let mut x = F::ONE;
            let mut acc = F::ZERO;
            for &v in vals {
                acc += F::from_u32(v) * x;
                x *= step;
            }
            acc * inv64
        })
        .collect();
    (0..256)
        .map(|r| {
            let x = w256.exp_u64(((r + 256 - sub_row) % 256) as u64);
            coeffs.iter().rev().fold(F::ZERO, |acc, &c| acc * x + c)
        })
        .collect()
}

fn c<E: PrimeCharacteristicRing>(v: u32) -> E {
    E::from_u32(v)
}

/// `(2^16 - 1 - sum_i 2^i v_i) / 2` for sign-like `v_i`, Horner from the top bit: the value of the
/// bits `b_i = (1 - v_i) / 2`. Sixteen sign columns packed this way are a range-checked 16-bit limb.
pub fn limb_of_signs<E: Algebra<F>>(v: &[E]) -> E {
    let acc = v
        .iter()
        .rev()
        .cloned()
        .reduce(|acc, x| acc.double() + x)
        .expect("16 bits");
    (c::<E>(0xffff) - acc) * F::TWO.inverse()
}

/// Limbs of a word given `u_i = 2 s_i`, where `s_i` is the output sign of bit `i`.
fn limbs_of_doubled_signs<E: Algebra<F>>(u: &[E]) -> [E; 2] {
    let quarter = F::from_u32(4).inverse();
    let half_ffff = F::from_u32(0xffff) * F::TWO.inverse();
    let limb = |v: &[E]| {
        let acc = v
            .iter()
            .rev()
            .cloned()
            .reduce(|acc, x| acc.double() + x)
            .expect("16 bits");
        E::from(half_ffff) - acc * quarter
    };
    [limb(&u[..16]), limb(&u[16..])]
}

fn word_limbs<E: Algebra<F>>(s: &[E]) -> [E; 2] {
    [limb_of_signs(&s[..16]), limb_of_signs(&s[16..])]
}

/// Limbs of `ROTR(x, r1) ^ ROTR(x, r2) ^ (ROTR or SHR)(x, r3)` from the signs of `x`.
fn xor3_limbs<E: Algebra<F>>(s: &[E], r1: usize, r2: usize, r3: usize, shr3: bool) -> [E; 2] {
    let v: Vec<E> = (0..32)
        .map(|i| {
            let p = s[(i + r1) % 32].clone() * s[(i + r2) % 32].clone();
            if !shr3 {
                p * s[(i + r3) % 32].clone()
            } else if i + r3 < 32 {
                p * s[i + r3].clone()
            } else {
                p
            }
        })
        .collect();
    word_limbs(&v)
}

fn ch_limbs<E: Algebra<F>>(e: &[E], f: &[E], g: &[E]) -> [E; 2] {
    let u: Vec<E> = (0..32)
        .map(|i| (f[i].clone() + g[i].clone()) + e[i].clone() * (g[i].clone() - f[i].clone()))
        .collect();
    limbs_of_doubled_signs(&u)
}

fn maj_limbs<E: Algebra<F>>(a: &[E], b: &[E], cc: &[E]) -> [E; 2] {
    let u: Vec<E> = (0..32)
        .map(|i| {
            a[i].clone() + b[i].clone() + cc[i].clone()
                - a[i].clone() * b[i].clone() * cc[i].clone()
        })
        .collect();
    limbs_of_doubled_signs(&u)
}

/// Emits the chip's constraints on the window `(local, next)`.
///
/// Every constraint is degree <= 4 given degree-1 selectors, and holds on the wrap-around window
/// (last row to first) when the last row is an `R3` row of round 63 and the first row starts a block
/// whose `A..H` equal its `H_in`: the only constraints not implied there are multiplied by
/// `is_transition`.
pub fn eval<AB: AirBuilder<F = F>>(
    builder: &mut AB,
    local: &[AB::Var],
    next: &[AB::Var],
    s: &Selectors<AB::Expr>,
) {
    type E<AB> = <AB as AirBuilder>::Expr;
    let l = |i: usize| -> E<AB> { local[i].into() };
    let n = |i: usize| -> E<AB> { next[i].into() };
    let two16: E<AB> = c(1 << 16);
    let carry = |k: usize| l(CARRY + k);
    let [s0, s1, s2, s3] = s.sel.clone();
    let on = s.on.clone();
    let gated = |x: E<AB>| match &on {
        Some(on) => on.clone() * x,
        None => x,
    };

    let lx: Vec<E<AB>> = (0..32).map(|i| l(X + i)).collect();
    let ly: Vec<E<AB>> = (0..32).map(|i| l(Y + i)).collect();
    let nx: Vec<E<AB>> = (0..32).map(|i| n(X + i)).collect();
    let ny: Vec<E<AB>> = (0..32).map(|i| n(Y + i)).collect();

    // Signs and carries are range-checked on every row.
    for i in 0..64 {
        builder.assert_zero(l(i) * l(i) - E::<AB>::ONE);
    }
    for k in 0..4 {
        let x = carry(k);
        builder.assert_zero(
            x.clone()
                * (x.clone() - c::<E<AB>>(1))
                * (x.clone() - c::<E<AB>>(2))
                * (x - c::<E<AB>>(3)),
        );
    }

    // Decomposition links: X and Y are the signs of the row's two operands.
    let px = word_limbs(&lx);
    let py = word_limbs(&ly);
    for h in 0..2 {
        builder.assert_zero(
            gated(px[h].clone())
                - (s0.clone() * l(REG_C + h)
                    + s1.clone() * l(REG_A + h)
                    + s2.clone() * l(REG_G + h)
                    + s3.clone() * l(W + 2 + h)),
        );
        builder.assert_zero(
            gated(py[h].clone())
                - (s0.clone() * l(REG_B + h)
                    + s1.clone() * l(REG_E + h)
                    + s2.clone() * l(REG_H + h)
                    + s3.clone() * l(W + 28 + h)),
        );
    }

    // R0 -> R1: TA' = Σ0(a) + Maj(a, b, c), TB' = h + K_t + W_t.
    let sig0 = xor3_limbs(&nx, 2, 13, 22, false);
    let mj = maj_limbs(&nx, &ly, &lx);
    builder.assert_zero(
        s0.clone() * (n(TA) - sig0[0].clone() - mj[0].clone() + two16.clone() * carry(0)),
    );
    builder.assert_zero(
        s0.clone()
            * (n(TA + 1) - sig0[1].clone() - mj[1].clone() - carry(0) + two16.clone() * carry(1)),
    );
    builder.assert_zero(
        s0.clone() * (n(TB) - l(REG_H) - s.k_lo.clone() - l(W) + two16.clone() * carry(2)),
    );
    builder.assert_zero(
        s0.clone()
            * (n(TB + 1) - l(REG_H + 1) - s.k_hi.clone() - l(W + 1) - carry(2)
                + two16.clone() * carry(3)),
    );

    // R1 -> R2: new a, e; shift the chains. At the block boundary all eight reset to H_in.
    let sig1 = xor3_limbs(&ly, 6, 11, 25, false);
    let chv = ch_limbs(&ly, &nx, &ny);
    let t1 = |h: usize| sig1[h].clone() + chv[h].clone();
    let new_a = [
        l(TA) + l(TB) + t1(0) - two16.clone() * carry(0),
        l(TA + 1) + l(TB + 1) + t1(1) + carry(0) - two16.clone() * carry(1),
    ];
    let new_e = [
        l(TB) + l(REG_D) + t1(0) - two16.clone() * carry(2),
        l(TB + 1) + l(REG_D + 1) + t1(1) + carry(2) - two16.clone() * carry(3),
    ];
    let bb = s3.clone() * s.last.clone();
    let chain: [(usize, Option<usize>, usize); 8] = [
        (REG_A, None, HP + 6),
        (REG_B, Some(REG_A), HP + 4),
        (REG_C, Some(REG_B), HP + 2),
        (REG_D, Some(REG_C), HP),
        (REG_E, None, HQ + 6),
        (REG_F, Some(REG_E), HQ + 4),
        (REG_G, Some(REG_F), HQ + 2),
        (REG_H, Some(REG_G), HQ),
    ];
    for (reg, src, reset) in chain {
        for h in 0..2 {
            let update = match src {
                Some(src) => l(src + h),
                None if reg == REG_A => new_a[h].clone(),
                None => new_e[h].clone(),
            };
            builder.assert_zero(
                gated(n(reg + h) - l(reg + h))
                    - s1.clone() * (update - l(reg + h))
                    - bb.clone() * (n(reset + h) - l(reg + h)),
            );
        }
    }

    // R2: act-gated finalisation operands, and in rounds 60-63 one FIFO step of H_in += state.
    let act = l(ACT);
    for h in 0..2 {
        builder.assert_zero(s2.clone() * (l(TB + h) - act.clone() * l(REG_A + h)));
        builder.assert_zero(s2.clone() * (l(TA + h) - act.clone() * l(REG_E + h)));
    }
    let fin = s2.clone() * s.fin.clone();
    let tr = builder.is_transition();
    for (fifo, addend, c0) in [(HP, TB, 0usize), (HQ, TA, 2usize)] {
        for k in 0..4 {
            for h in 0..2 {
                let col = fifo + 2 * k + h;
                let src = if k < 3 {
                    l(col + 2)
                } else if h == 0 {
                    l(fifo + h) + l(addend + h) - two16.clone() * carry(c0)
                } else {
                    l(fifo + h) + l(addend + h) + carry(c0) - two16.clone() * carry(c0 + 1)
                };
                builder.assert_zero(
                    tr.clone() * (gated(n(col) - l(col)) - fin.clone() * (src - l(col))),
                );
            }
        }
    }

    // R3: next schedule word into TA; shift the W window (free across the block boundary).
    let ssig0 = xor3_limbs(&lx, 7, 18, 3, true);
    let ssig1 = xor3_limbs(&ly, 17, 19, 10, true);
    builder.assert_zero(
        s3.clone()
            * (l(TA) - ssig1[0].clone() - l(W + 18) - ssig0[0].clone() - l(W)
                + two16.clone() * carry(0)),
    );
    builder.assert_zero(
        s3.clone()
            * (l(TA + 1) - ssig1[1].clone() - l(W + 19) - ssig0[1].clone() - l(W + 1) - carry(0)
                + two16.clone() * carry(1)),
    );
    let keep = on.clone().unwrap_or(E::<AB>::ONE) - bb;
    for k in 0..16 {
        for h in 0..2 {
            let col = W + 2 * k + h;
            let src = if k < 15 { l(col + 2) } else { l(TA + h) };
            builder.assert_zero(keep.clone() * (n(col) - l(col) - s3.clone() * (src - l(col))));
        }
    }

    // act is boolean, constant within a block, and never rises again.
    builder.assert_zero(act.clone() * (act.clone() - E::<AB>::ONE));
    builder.assert_zero(keep * (n(ACT) - act.clone()));
    builder.assert_zero(gated(tr * n(ACT) * (E::<AB>::ONE - act)));
}

fn sign(bit: u32) -> F {
    if bit & 1 == 1 { F::NEG_ONE } else { F::ONE }
}

fn set_word(row: &mut [F], col: usize, w: u32) {
    row[col] = F::from_u32(w & 0xffff);
    row[col + 1] = F::from_u32(w >> 16);
}

fn set_signs(row: &mut [F], col: usize, w: u32) {
    for i in 0..32 {
        row[col + i] = sign(w >> i);
    }
}

/// Sum of 32-bit words with 16-bit limbs: `(sum mod 2^32, lo carry, hi carry)`.
fn add_limbs(terms: &[u32]) -> (u32, u32, u32) {
    let lo: u32 = terms.iter().map(|t| t & 0xffff).sum();
    let hi: u32 = terms.iter().map(|t| t >> 16).sum::<u32>() + (lo >> 16);
    ((lo & 0xffff) | ((hi & 0xffff) << 16), lo >> 16, hi >> 16)
}

/// Appends the 256 rows of one block to `trace` and returns the chaining value after it
/// (`h_in` itself when `act` is false). Rows follow the module-level layout.
pub fn block_rows(trace: &mut Vec<F>, h_in: [u32; 8], block: &Block, act: bool) -> [u32; 8] {
    let w = schedule(block, ROUNDS + 16);
    // a[t + 3] = a_t for t in -3..=64; a_0..a_-3 = H0..H3, e_0..e_-3 = H4..H7.
    let mut a = vec![h_in[3], h_in[2], h_in[1], h_in[0]];
    let mut e = vec![h_in[7], h_in[6], h_in[5], h_in[4]];
    let mut p = [h_in[3], h_in[2], h_in[1], h_in[0]];
    let mut q = [h_in[7], h_in[6], h_in[5], h_in[4]];
    let actf = F::from_bool(act);
    let base = trace.len();
    trace.resize(base + ROWS_PER_BLOCK * WIDTH, F::ZERO);

    for t in 0..ROUNDS {
        let regs_t = [
            a[t + 3],
            a[t + 2],
            a[t + 1],
            a[t],
            e[t + 3],
            e[t + 2],
            e[t + 1],
            e[t],
        ];
        let (av, bv, cv, dv) = (a[t + 3], a[t + 2], a[t + 1], a[t]);
        let (ev, fv, gv, hv) = (e[t + 3], e[t + 2], e[t + 1], e[t]);
        let (t2, t2c0, t2c1) = add_limbs(&[big_sigma0(av), maj(av, bv, cv)]);
        let (hkw, hc0, hc1) = add_limbs(&[hv, K[t], w[t]]);
        let s1c = [big_sigma1(ev), ch(ev, fv, gv)];
        let (na, nac0, nac1) = add_limbs(&[t2, hkw, s1c[0], s1c[1]]);
        let (ne, nec0, nec1) = add_limbs(&[hkw, dv, s1c[0], s1c[1]]);
        a.push(na);
        e.push(ne);
        let regs_t1 = [
            a[t + 4],
            a[t + 3],
            a[t + 2],
            a[t + 1],
            e[t + 4],
            e[t + 3],
            e[t + 2],
            e[t + 1],
        ];
        let (tw, twc0, twc1) = add_limbs(&[
            small_sigma1(w[t + 14]),
            w[t + 9],
            small_sigma0(w[t + 1]),
            w[t],
        ]);

        for j in 0..ROWS_PER_ROUND {
            let off = base + (ROWS_PER_ROUND * t + j) * WIDTH;
            let row = &mut trace[off..off + WIDTH];
            let regs = if j < 2 { regs_t } else { regs_t1 };
            for (k, &v) in regs.iter().enumerate() {
                set_word(row, REG + 2 * k, v);
            }
            for k in 0..16 {
                set_word(row, W + 2 * k, w[t + k]);
            }
            for k in 0..4 {
                set_word(row, HP + 2 * k, p[k]);
                set_word(row, HQ + 2 * k, q[k]);
            }
            row[ACT] = actf;
            let (xw, yw, ta, tb, carries) = match j {
                0 => (cv, bv, 0, 0, [t2c0, t2c1, hc0, hc1]),
                1 => (av, ev, t2, hkw, [nac0, nac1, nec0, nec1]),
                2 => {
                    let (ta, tb) = if act {
                        (regs_t1[4], regs_t1[0])
                    } else {
                        (0, 0)
                    };
                    let mut carries = [0; 4];
                    if t >= FIRST_FIN_ROUND {
                        let (np, pc0, pc1) = add_limbs(&[p[0], tb]);
                        let (nq, qc0, qc1) = add_limbs(&[q[0], ta]);
                        carries = [pc0, pc1, qc0, qc1];
                        p = [p[1], p[2], p[3], np];
                        q = [q[1], q[2], q[3], nq];
                    }
                    (regs_t1[6], regs_t1[7], ta, tb, carries)
                }
                _ => (w[t + 1], w[t + 14], tw, 0, [twc0, twc1, 0, 0]),
            };
            set_signs(row, X, xw);
            set_signs(row, Y, yw);
            set_word(row, TA, ta);
            set_word(row, TB, tb);
            for (k, &cv) in carries.iter().enumerate() {
                row[CARRY + k] = F::from_u32(cv);
            }
        }
    }
    let h_out = [p[3], p[2], p[1], p[0], q[3], q[2], q[1], q[0]];
    debug_assert!(!act || h_out == super::compress(h_in, block));
    debug_assert!(act || h_out == h_in);
    h_out
}

/// `H_in` FIFO contents at the first row of a block whose input chaining value is `h`.
pub fn fifo_words(h: [u32; 8]) -> [u32; 8] {
    [h[3], h[2], h[1], h[0], h[7], h[6], h[5], h[4]]
}

/// Initial FIFO contents of the first block.
pub fn iv_fifo() -> [u32; 8] {
    fifo_words(IV)
}
