//! Narrow Keccak-f[1600] AIRs: 16 rows per round, one 320-bit work area per row.
//!
//! Plonky3 constraints read the current and the next row only. A narrow layout cannot hold
//! a round's 1,600-bit state on one row, so lanes must move between rows. The two AIRs here
//! share every row, column and bitwise constraint and differ only in how lanes move:
//!
//! - [`Routing::Bus`] (LogUp): lanes travel as 3-limb messages on one LogUp bus
//!   (`p3-lookup`, proved with `p3-batch-stark`). This costs a permutation trace, so one
//!   more committed tree.
//! - [`Routing::RegisterFile`] (lookup-free): the state rides along every row as 25 packed
//!   lanes plus the 5 column parities, in 90 columns. Each row type reads and writes fixed
//!   slots; every other slot is copied to the next row.
//!
//! # Schedule (period 16; the row type is a periodic one-hot selector)
//!
//! | row | type | work area (5 × 64 bits) |
//! |---|---|---|
//! | 2x | column x, part A | A'[x][0], A'[x][1], A'[x][2], C[x], C'[x] |
//! | 2x+1 | column x, part B | A'[x][3], A'[x][4], C[x-1], C[x+1], — |
//! | 10+Y | plane Y | B[0][Y] … B[4][Y] |
//! | 15 | idle | — (register file: permute slots back to lane order) |
//!
//! Column rows check theta as `p3-keccak-air` does (C' = xor3(C[x], C[x-1], rot C[x+1]);
//! A = xor3(A', C, C'); xor_y A'[x][y] = C'[x] through a degree-3 parity check), with part A's
//! constraints reading part B as the next row. Plane rows check chi and iota. Rho and pi are
//! wiring between the column rows' outputs and the plane rows' inputs. Every constraint has
//! degree at most 4, counting a periodic selector as degree 1.
//!
//! Lanes are packed as three limbs of 22, 21 and 21 bits, each equal to a recomposition of
//! boolean columns, so every packed value is canonical.

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use p3_maybe_rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::keccak::{self, R, RC, RC_POS, ROUNDS, lane, pi_dest, pi_src};

pub const ROWS_PER_ROUND: usize = 16;
pub const IDLE: usize = 15;
pub const NBITS: usize = 320;
pub const BITS: usize = 0;
pub const CHI7: usize = NBITS;
pub const FLAGS: usize = CHI7 + 7;
pub const COMMON: usize = FLAGS + ROUNDS;
/// Register file: 25 state lanes then 5 parity lanes, 3 limbs each.
pub const REG: usize = COMMON;
pub const REG_LANES: usize = 30;
/// Bus: round counter, fresh-input flag, then 6 payload lanes.
pub const RID: usize = COMMON;
pub const FRESH: usize = COMMON + 1;
pub const PAY: usize = COMMON + 2;
pub const PAY_LANES: usize = 6;
pub const LIMBS: [(usize, usize); 3] = [(0, 22), (22, 43), (43, 64)];
pub const BUS: &str = "keccak-lanes";
const KIND_A: u64 = 1;
const KIND_B: u64 = 2;
const KIND_C: u64 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Routing {
    RegisterFile,
    Bus,
}

const fn col_a(x: usize) -> usize {
    2 * x
}
const fn col_b(x: usize) -> usize {
    2 * x + 1
}
const fn plane(y: usize) -> usize {
    10 + y
}
const fn slot((x, y): (usize, usize)) -> usize {
    lane(x, y)
}

pub fn limbs(v: u64) -> [u64; 3] {
    LIMBS.map(|(lo, hi)| (v >> lo) & ((1u64 << (hi - lo)) - 1))
}

/// Rounds in `2^log_height` rows, and how many trailing rounds of a dummy permutation lead
/// the trace so that it ends on a final round.
pub fn plan(log_height: usize, real: usize) -> (usize, usize) {
    let rounds = (1usize << log_height) / ROWS_PER_ROUND;
    assert!(
        rounds >= real * ROUNDS,
        "2^{log_height} rows hold {rounds} rounds, fewer than {real} permutations need"
    );
    (rounds, (rounds - real * ROUNDS) % ROUNDS)
}

#[derive(Clone, Debug)]
pub struct NarrowAir {
    pub routing: Routing,
    /// Round index of the trace's first row.
    pub first_round: usize,
}

impl NarrowAir {
    pub fn new(routing: Routing, log_height: usize, real: usize) -> Self {
        let (_, tail) = plan(log_height, real);
        Self { routing, first_round: (ROUNDS - tail) % ROUNDS }
    }

    pub const fn columns(routing: Routing) -> usize {
        match routing {
            Routing::RegisterFile => REG + 3 * REG_LANES,
            Routing::Bus => PAY + 3 * PAY_LANES,
        }
    }

    /// The trace of `inputs` in `2^log_height` rows: the last rounds of a zero-input
    /// permutation, the inputs' permutations, then zero-input permutations.
    pub fn trace<F: PrimeField64>(&self, inputs: &[[u64; 25]], log_height: usize) -> RowMajorMatrix<F> {
        let perms: Vec<Vec<keccak::Round>> = inputs.iter().map(|i| keccak::rounds(*i)).collect();
        self.trace_of_rounds(&perms, log_height)
    }

    /// As [`Self::trace`], from each permutation's rounds (which tests may tamper with).
    pub fn trace_of_rounds<F: PrimeField64>(&self, perms: &[Vec<keccak::Round>], log_height: usize) -> RowMajorMatrix<F> {
        let (rounds, tail) = plan(log_height, perms.len());
        let dummy = keccak::rounds([0; 25]);
        let mut schedule: Vec<(&keccak::Round, usize)> = (ROUNDS - tail..ROUNDS).map(|r| (&dummy[r], r)).collect();
        for perm in perms {
            schedule.extend(perm.iter().enumerate().map(|(r, rd)| (rd, r)));
        }
        while schedule.len() < rounds {
            schedule.extend(dummy.iter().enumerate().map(|(r, rd)| (rd, r)));
        }
        assert_eq!(schedule.len(), rounds);
        let w = Self::columns(self.routing);
        let mut values = F::zero_vec(rounds * ROWS_PER_ROUND * w);
        values
            .par_chunks_mut(ROWS_PER_ROUND * w)
            .zip(schedule.par_iter())
            .enumerate()
            .for_each(|(g, (rows, &(rd, r)))| self.fill_round(rows, w, rd, r, g));
        RowMajorMatrix::new(values, w)
    }

    fn fill_round<F: PrimeField64>(&self, rows: &mut [F], w: usize, rd: &keccak::Round, r: usize, g: usize) {
        fn set_bits<F: PrimeField64>(row: &mut [F], at: usize, v: u64) {
            for z in 0..64 {
                row[BITS + at + z] = F::from_u64((v >> z) & 1);
            }
        }
        fn set_limbs<F: PrimeField64>(row: &mut [F], at: usize, v: u64) {
            for (l, limb) in limbs(v).into_iter().enumerate() {
                row[at + l] = F::from_u64(limb);
            }
        }
        let bus = self.routing == Routing::Bus;
        // Register file as it stands on each row, before that row's writes.
        let mut reg = [0u64; REG_LANES];
        reg[..25].copy_from_slice(&rd.a);
        reg[25..].copy_from_slice(&rd.c);
        for t in 0..ROWS_PER_ROUND {
            let row = &mut rows[t * w..(t + 1) * w];
            row[FLAGS + r] = F::ONE;
            if bus {
                row[RID] = F::from_usize(g);
                row[FRESH] = F::from_bool(g == 0 || r == 0);
            } else {
                for (s, &v) in reg.iter().enumerate() {
                    set_limbs(row, REG + 3 * s, v);
                }
            }
            if t < 10 {
                let x = t / 2;
                let part_a = t % 2 == 0;
                let ys = if part_a { 0..3 } else { 3..5 };
                for y in ys {
                    let k = if part_a { y } else { y - 3 };
                    set_bits(row, 64 * k, rd.a_prime[lane(x, y)]);
                    let b = rd.b[slot(pi_dest(x, y))];
                    if bus {
                        set_limbs(row, PAY + 3 * k, rd.a[lane(x, y)]);
                        set_limbs(row, PAY + 3 * (3 + k), b);
                    }
                    reg[lane(x, y)] = b;
                }
                if part_a {
                    set_bits(row, 192, rd.c[x]);
                    set_bits(row, 256, rd.c_prime[x]);
                } else {
                    set_bits(row, 128, rd.c[(x + 4) % 5]);
                    set_bits(row, 192, rd.c[(x + 1) % 5]);
                }
            } else if t < IDLE {
                let by = t - 10;
                for bx in 0..5 {
                    set_bits(row, 64 * bx, rd.b[lane(bx, by)]);
                    if bus {
                        set_limbs(row, PAY + 3 * bx, rd.out[lane(bx, by)]);
                    }
                    reg[slot(pi_src(bx, by))] = rd.out[lane(bx, by)];
                }
                for (k, &z) in RC_POS.iter().enumerate() {
                    row[CHI7 + k] = F::from_u64((rd.chi[lane(0, by)] >> z) & 1);
                }
            }
        }
    }

    fn eval_core<AB: AirBuilder>(&self, builder: &mut AB) {
        let main = builder.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let sel: Vec<AB::Expr> = builder.periodic_values().iter().map(|&v| v.into()).collect();
        let lv = |i: usize| -> AB::Expr { local[i].into() };
        let nv = |i: usize| -> AB::Expr { next[i].into() };
        let pow2 = |k: usize| AB::Expr::from_u64(1u64 << k);
        let sum = |it: &mut dyn Iterator<Item = AB::Expr>| it.fold(AB::Expr::ZERO, |a, b| a + b);
        let s_a = sum(&mut (0..5).map(|x| sel[col_a(x)].clone()));
        let s_b = sum(&mut (0..5).map(|x| sel[col_b(x)].clone()));
        let s_p = sum(&mut (0..5).map(|y| sel[plane(y)].clone()));
        let s_idle = sel[IDLE].clone();
        let reg = self.routing == Routing::RegisterFile;
        let rl = |s: usize, l: usize| REG + 3 * s + l;
        let rec_bits =
            |base: usize, lo: usize, hi: usize| sum(&mut (lo..hi).map(|z| pow2(z - lo) * lv(BITS + base + z)));

        for i in 0..NBITS {
            builder.assert_bool(lv(BITS + i));
        }
        for k in 0..7 {
            builder.assert_bool(lv(CHI7 + k));
        }

        // Round flags: one-hot, starting at `first_round`, rotating after each idle row.
        for r in 0..ROUNDS {
            builder.assert_bool(lv(FLAGS + r));
            builder
                .when_transition()
                .assert_zero(s_idle.clone() * (nv(FLAGS + (r + 1) % ROUNDS) - lv(FLAGS + r)));
            builder
                .when_transition()
                .assert_zero((AB::Expr::ONE - s_idle.clone()) * (nv(FLAGS + r) - lv(FLAGS + r)));
        }
        builder.when_first_row().assert_one(sum(&mut (0..ROUNDS).map(|r| lv(FLAGS + r))));
        builder.when_first_row().assert_one(lv(FLAGS + self.first_round));

        // ---- Column rows: theta, on part A with part B as the next row. ----
        let ap = |y: usize, z: usize| if y < 3 { lv(BITS + 64 * y + z) } else { nv(BITS + 64 * (y - 3) + z) };
        let c = |z: usize| lv(BITS + 192 + z);
        let cp = |z: usize| lv(BITS + 256 + z);
        let c_minus = |z: usize| nv(BITS + 128 + z);
        let c_plus = |z: usize| nv(BITS + 192 + z);
        for z in 0..64 {
            let xor = c(z).xor3(&c_minus(z), &c_plus((z + 63) % 64));
            builder.assert_zero(s_a.clone() * (cp(z) - xor));
        }
        let four = AB::Expr::from_u64(4);
        for z in 0..64 {
            let d = sum(&mut (0..5).map(|y| ap(y, z))) - cp(z);
            builder.assert_zero(s_a.clone() * d.clone() * (d.clone() - AB::Expr::TWO) * (d - four.clone()));
        }
        for y in 0..5 {
            for (l, &(lo, hi)) in LIMBS.iter().enumerate() {
                let theta_in = sum(&mut (lo..hi).map(|z| pow2(z - lo) * ap(y, z).xor3(&c(z), &cp(z))));
                let input = if reg {
                    sum(&mut (0..5).map(|x| sel[col_a(x)].clone() * lv(rl(lane(x, y), l))))
                } else if y < 3 {
                    s_a.clone() * lv(PAY + 3 * y + l)
                } else {
                    s_a.clone() * nv(PAY + 3 * (y - 3) + l)
                };
                builder.assert_zero(input - s_a.clone() * theta_in);
            }
        }
        // B lanes leave the column rows: rho is wiring, pi picks the slot (or message).
        let rot_limb = |base: usize, r: u32, lo: usize, hi: usize| {
            sum(&mut (lo..hi).map(|j| pow2(j - lo) * lv(BITS + base + (j + 64 - r as usize) % 64)))
        };
        for y in 0..5 {
            let (k, base) = if y < 3 { (y, 64 * y) } else { (y - 3, 64 * (y - 3)) };
            for (l, &(lo, hi)) in LIMBS.iter().enumerate() {
                let mut acc = AB::Expr::ZERO;
                for x in 0..5 {
                    let s = sel[if y < 3 { col_a(x) } else { col_b(x) }].clone();
                    let target = if reg { nv(rl(lane(x, y), l)) } else { lv(PAY + 3 * (3 + k) + l) };
                    acc += s * (target - rot_limb(base, R[x][y], lo, hi));
                }
                builder.assert_zero(acc);
            }
        }

        // ---- Plane rows: chi, then iota on lane (0, 0). ----
        let b = |bx: usize, z: usize| lv(BITS + 64 * bx + z);
        let chi = |bx: usize, z: usize| b(bx, z).xor(&b((bx + 1) % 5, z).andn(&b((bx + 2) % 5, z)));
        for (k, &z) in RC_POS.iter().enumerate() {
            builder.assert_zero(s_p.clone() * (lv(CHI7 + k) - chi(0, z)));
        }
        let rc: Vec<AB::Expr> = RC_POS
            .iter()
            .map(|&z| {
                let bit = sum(&mut (0..ROUNDS).filter(|&r| (RC[r] >> z) & 1 == 1).map(|r| lv(FLAGS + r)));
                sel[plane(0)].clone() * bit
            })
            .collect();
        let out_bit = |bx: usize, z: usize| match RC_POS.iter().position(|&p| p == z) {
            Some(k) if bx == 0 => lv(CHI7 + k).xor(&rc[k]),
            _ => chi(bx, z),
        };
        for bx in 0..5 {
            for (l, &(lo, hi)) in LIMBS.iter().enumerate() {
                let out = sum(&mut (lo..hi).map(|z| pow2(z - lo) * out_bit(bx, z)));
                let target = if reg {
                    sum(&mut (0..5).map(|by| sel[plane(by)].clone() * nv(rl(slot(pi_src(bx, by)), l))))
                } else {
                    s_p.clone() * lv(PAY + 3 * bx + l)
                };
                builder.assert_zero(target - s_p.clone() * out);
            }
        }

        if !reg {
            return;
        }
        // ---- Register file. ----
        for (l, &(lo, hi)) in LIMBS.iter().enumerate() {
            // Parities: part A's C[x], part B's C[x-1] and C[x+1] are the C registers.
            let read = sum(&mut (0..5).map(|x| sel[col_a(x)].clone() * lv(rl(25 + x, l))));
            builder.assert_zero(read - s_a.clone() * rec_bits(192, lo, hi));
            let read = sum(&mut (0..5).map(|x| sel[col_b(x)].clone() * lv(rl(25 + (x + 4) % 5, l))));
            builder.assert_zero(read - s_b.clone() * rec_bits(128, lo, hi));
            let read = sum(&mut (0..5).map(|x| sel[col_b(x)].clone() * lv(rl(25 + (x + 1) % 5, l))));
            builder.assert_zero(read - s_b.clone() * rec_bits(192, lo, hi));
            // Plane rows read B[X][Y] from the slot of the lane pi brings there.
            for bx in 0..5 {
                let read = sum(&mut (0..5).map(|by| sel[plane(by)].clone() * lv(rl(slot(pi_src(bx, by)), l))));
                builder.assert_zero(read - s_p.clone() * rec_bits(64 * bx, lo, hi));
            }
            // Idle row: move each next-round lane back to its own slot, except after a final
            // round, where the next permutation's input is free.
            for bx in 0..5 {
                for by in 0..5 {
                    builder.when_transition().assert_zero(
                        s_idle.clone()
                            * (AB::Expr::ONE - lv(FLAGS + ROUNDS - 1))
                            * (nv(rl(lane(bx, by), l)) - lv(rl(slot(pi_src(bx, by)), l))),
                    );
                }
            }
            // Every slot a row does not write is copied to the next row.
            for x in 0..5 {
                for y in 0..5 {
                    let column_writer = sel[if y < 3 { col_a(x) } else { col_b(x) }].clone();
                    let plane_writer = sel[plane(pi_dest(x, y).1)].clone();
                    let keep = AB::Expr::ONE - column_writer - plane_writer - s_idle.clone();
                    builder.assert_zero(keep * (nv(rl(lane(x, y), l)) - lv(rl(lane(x, y), l))));
                }
                let keep = AB::Expr::ONE - s_idle.clone();
                builder.assert_zero(keep * (nv(rl(25 + x, l)) - lv(rl(25 + x, l))));
            }
        }
    }

    /// Bus routing: 6 payload slots and 5 slots that read a fixed 64-bit range of the work
    /// area. A message is `[kind, round id, p, q, limb0, limb1, limb2]`; each slot multiplexes
    /// its messages by the periodic row selector.
    fn eval_bus<AB: InteractionBuilder>(&self, builder: &mut AB) {
        let main = builder.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let sel: Vec<AB::Expr> = builder.periodic_values().iter().map(|&v| v.into()).collect();
        let lv = |i: usize| -> AB::Expr { local[i].into() };
        let nv = |i: usize| -> AB::Expr { next[i].into() };
        let pow2 = |k: usize| AB::Expr::from_u64(1u64 << k);
        let s_idle = sel[IDLE].clone();

        // Round id: 0 on the first row, +1 after each idle row.
        builder.when_first_row().assert_zero(lv(RID));
        builder.when_transition().assert_zero(nv(RID) - lv(RID) - s_idle.clone());
        // FRESH: the round's A input is not the previous round's output (a permutation's
        // first round, or the trace's first round). Constant within a round.
        builder.assert_bool(lv(FRESH));
        builder.when_first_row().assert_one(lv(FRESH));
        builder.when_transition().assert_zero(s_idle.clone() * (nv(FRESH) - nv(FLAGS)));
        builder
            .when_transition()
            .assert_zero((AB::Expr::ONE - s_idle) * (nv(FRESH) - lv(FRESH)));

        let recv_a = AB::Expr::ONE - lv(FRESH);
        let send_a = AB::Expr::ONE - lv(FLAGS + ROUNDS - 1);

        struct Msg {
            t: usize,
            kind: u64,
            next_round: bool,
            p: usize,
            q: usize,
            count: i32,
            gate: Option<bool>, // Some(true): A receive, Some(false): A send
        }
        let mut slots: Vec<Vec<Msg>> = (0..PAY_LANES + 5).map(|_| Vec::new()).collect();
        let fixed = |k: usize| PAY_LANES + k;
        for x in 0..5 {
            for y in 0..5 {
                let (t, k) = if y < 3 { (col_a(x), y) } else { (col_b(x), y - 3) };
                slots[k].push(Msg { t, kind: KIND_A, next_round: false, p: x, q: y, count: -1, gate: Some(true) });
                let (bx, by) = pi_dest(x, y);
                slots[3 + k].push(Msg { t, kind: KIND_B, next_round: false, p: bx, q: by, count: 1, gate: None });
            }
            let t = col_a(x);
            slots[fixed(3)].push(Msg { t, kind: KIND_C, next_round: false, p: x, q: 0, count: 2, gate: None });
            let t = col_b(x);
            let (pm, pp) = ((x + 4) % 5, (x + 1) % 5);
            slots[fixed(2)].push(Msg { t, kind: KIND_C, next_round: false, p: pm, q: 0, count: -1, gate: None });
            slots[fixed(3)].push(Msg { t, kind: KIND_C, next_round: false, p: pp, q: 0, count: -1, gate: None });
        }
        for by in 0..5 {
            for bx in 0..5 {
                let t = plane(by);
                slots[bx].push(Msg { t, kind: KIND_A, next_round: true, p: bx, q: by, count: 1, gate: Some(false) });
                slots[fixed(bx)].push(Msg { t, kind: KIND_B, next_round: false, p: bx, q: by, count: -1, gate: None });
            }
        }
        let _ = nv;
        for (j, msgs) in slots.iter().enumerate() {
            let k = |v: u64| AB::Expr::from_u64(v);
            let (mut kind, mut rid, mut p, mut q) = (AB::Expr::ZERO, lv(RID), AB::Expr::ZERO, AB::Expr::ZERO);
            let mut count = AB::Expr::ZERO;
            let mut weight = 0u32;
            for m in msgs {
                let s = sel[m.t].clone();
                kind += s.clone() * k(m.kind);
                if m.next_round {
                    rid += s.clone();
                }
                p += s.clone() * k(m.p as u64);
                q += s.clone() * k(m.q as u64);
                let gate = match m.gate {
                    Some(true) => recv_a.clone(),
                    Some(false) => send_a.clone(),
                    None => AB::Expr::ONE,
                };
                count += s * AB::Expr::from_i32(m.count) * gate;
                weight = weight.max(m.count.unsigned_abs());
            }
            let limbs: Vec<AB::Expr> = if j < PAY_LANES {
                (0..3).map(|l| lv(PAY + 3 * j + l)).collect()
            } else {
                let base = 64 * (j - PAY_LANES);
                LIMBS
                    .iter()
                    .map(|&(lo, hi)| (lo..hi).fold(AB::Expr::ZERO, |a, z| a + pow2(z - lo) * lv(BITS + base + z)))
                    .collect()
            };
            let mut fields = vec![kind, rid, p, q];
            fields.extend(limbs);
            builder.push_interaction(BUS, fields, Count::bounded(count, weight));
        }
    }
}

fn selectors<F: PrimeCharacteristicRing>() -> Vec<Vec<F>> {
    (0..ROWS_PER_ROUND)
        .map(|t| (0..ROWS_PER_ROUND).map(|i| F::from_bool(i == t)).collect())
        .collect()
}

/// Lookup-free: a plain AIR, proved by uni-stark or the LeanZK layout.
#[derive(Clone, Debug)]
pub struct RegisterFileAir(pub NarrowAir);

impl RegisterFileAir {
    pub fn new(log_height: usize, real: usize) -> Self {
        Self(NarrowAir::new(Routing::RegisterFile, log_height, real))
    }
}

/// LogUp: needs a builder that records bus interactions, so it is proved by batch-stark.
#[derive(Clone, Debug)]
pub struct BusAir(pub NarrowAir);

impl BusAir {
    pub fn new(log_height: usize, real: usize) -> Self {
        Self(NarrowAir::new(Routing::Bus, log_height, real))
    }
}

macro_rules! base_air {
    ($t:ty, $routing:expr) => {
        impl<F: PrimeCharacteristicRing + Sync> BaseAir<F> for $t {
            fn width(&self) -> usize {
                NarrowAir::columns($routing)
            }
            fn num_periodic_columns(&self) -> usize {
                ROWS_PER_ROUND
            }
            fn periodic_columns(&self) -> Cow<'_, [Vec<F>]>
            where
                F: Clone,
            {
                Cow::Owned(selectors())
            }
        }
    };
}
base_air!(RegisterFileAir, Routing::RegisterFile);
base_air!(BusAir, Routing::Bus);

impl<AB: AirBuilder> Air<AB> for RegisterFileAir {
    fn eval(&self, builder: &mut AB) {
        self.0.eval_core(builder);
    }
}

impl<AB: InteractionBuilder> Air<AB> for BusAir {
    fn eval(&self, builder: &mut AB) {
        self.0.eval_core(builder);
        self.0.eval_bus(builder);
    }
}
