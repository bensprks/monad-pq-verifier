//! The three arithmetizations compared, behind one interface: trace generation, where each
//! permutation's input and output sit in the committed trace, and static shape.

use core::borrow::Borrow;

use p3_field::PrimeField64;
use p3_keccak_air::{KeccakCols, NUM_KECCAK_COLS, U64_LIMBS, generate_trace_rows};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use serde::{Deserialize, Serialize};

use crate::keccak::{ROUNDS, lane, pi_src};
use crate::narrow::{self, LIMBS, NarrowAir, PAY, REG, ROWS_PER_ROUND, Routing};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Design {
    /// (a) Narrow, 16 rows per round, lanes routed over a LogUp bus.
    LogupBus,
    /// (b) Narrow, 16 rows per round, lanes carried in a 90-column register file.
    RegisterFile,
    /// (c) Upstream `p3-keccak-air`: one row per round.
    Wide,
}

impl Design {
    pub const ALL: [Design; 3] = [Design::LogupBus, Design::RegisterFile, Design::Wide];

    pub fn name(self) -> &'static str {
        match self {
            Design::LogupBus => "logup-bus",
            Design::RegisterFile => "register-file",
            Design::Wide => "wide",
        }
    }

    pub fn parse(s: &str) -> Self {
        Self::ALL.into_iter().find(|d| d.name() == s).unwrap_or_else(|| panic!("unknown design {s}"))
    }

    pub fn main_width(self) -> usize {
        match self {
            Design::LogupBus => NarrowAir::columns(Routing::Bus),
            Design::RegisterFile => NarrowAir::columns(Routing::RegisterFile),
            Design::Wide => NUM_KECCAK_COLS,
        }
    }

    pub fn rows_per_round(self) -> usize {
        match self {
            Design::Wide => 1,
            _ => ROWS_PER_ROUND,
        }
    }

    /// Smallest power-of-two height holding `perms` permutations plus `spare` other rows.
    pub fn log_height(self, perms: usize, spare: usize) -> usize {
        (perms * ROUNDS * self.rows_per_round() + spare).next_power_of_two().trailing_zeros() as usize
    }

    pub fn trace<F: PrimeField64>(self, inputs: &[[u64; 25]], log_height: usize) -> RowMajorMatrix<F> {
        match self {
            Design::LogupBus => NarrowAir::new(Routing::Bus, log_height, inputs.len()).trace(inputs, log_height),
            Design::RegisterFile => {
                NarrowAir::new(Routing::RegisterFile, log_height, inputs.len()).trace(inputs, log_height)
            }
            Design::Wide => {
                // `generate_trace_rows` pads to the next power of two with zero-input
                // permutations (the last one possibly cut short).
                let mut all = inputs.to_vec();
                all.resize((1 << log_height) / ROUNDS, [0; 25]);
                let t = generate_trace_rows::<F>(all, 0);
                assert_eq!(t.height(), 1 << log_height);
                t
            }
        }
    }

    /// The first `count` permutations' inputs and outputs as the trace commits them.
    pub fn io<F: PrimeField64>(self, trace: &RowMajorMatrix<F>, count: usize) -> Vec<([u64; 25], [u64; 25])> {
        let log_height = trace.height().trailing_zeros() as usize;
        let w = trace.width();
        let row = |i: usize| &trace.values[i * w..(i + 1) * w];
        let pack = |at: &dyn Fn(usize) -> u64, bits: &[(usize, usize)]| {
            bits.iter().enumerate().fold(0u64, |acc, (l, &(lo, _))| acc | (at(l) << lo))
        };
        let u = |f: F| f.as_canonical_u64();
        match self {
            Design::Wide => {
                let limbs16: Vec<(usize, usize)> = (0..U64_LIMBS).map(|l| (16 * l, 16 * (l + 1))).collect();
                (0..count)
                    .map(|k| {
                        let first: &KeccakCols<F> = row(k * ROUNDS).borrow();
                        let last: &KeccakCols<F> = row(k * ROUNDS + ROUNDS - 1).borrow();
                        let input = core::array::from_fn(|i| {
                            let (x, y) = (i % 5, i / 5);
                            pack(&|l| u(first.a[y][x][l]), &limbs16)
                        });
                        let output = core::array::from_fn(|i| {
                            let (x, y) = (i % 5, i / 5);
                            pack(&|l| u(last.a_prime_prime_prime(y, x, l)), &limbs16)
                        });
                        (input, output)
                    })
                    .collect()
            }
            Design::LogupBus | Design::RegisterFile => {
                let (_, tail) = narrow::plan(log_height, count);
                let reg = self == Design::RegisterFile;
                (0..count)
                    .map(|k| {
                        let g0 = tail + k * ROUNDS;
                        let g23 = g0 + ROUNDS - 1;
                        let input = core::array::from_fn(|i| {
                            let (x, y) = (i % 5, i / 5);
                            if reg {
                                let r = row(16 * g0);
                                pack(&|l| u(r[REG + 3 * lane(x, y) + l]), &LIMBS)
                            } else {
                                // Bus: part A carries y = 0..3, part B y = 3..5, in P0..P2.
                                let (t, k) = if y < 3 { (2 * x, y) } else { (2 * x + 1, y - 3) };
                                let r = row(16 * g0 + t);
                                pack(&|l| u(r[PAY + 3 * k + l]), &LIMBS)
                            }
                        });
                        let output = core::array::from_fn(|i| {
                            let (bx, by) = (i % 5, i / 5);
                            if reg {
                                let r = row(16 * g23 + narrow::IDLE);
                                let s = lane(pi_src(bx, by).0, pi_src(bx, by).1);
                                pack(&|l| u(r[REG + 3 * s + l]), &LIMBS)
                            } else {
                                let r = row(16 * g23 + 10 + by);
                                pack(&|l| u(r[PAY + 3 * bx + l]), &LIMBS)
                            }
                        });
                        (input, output)
                    })
                    .collect()
            }
        }
    }
}
