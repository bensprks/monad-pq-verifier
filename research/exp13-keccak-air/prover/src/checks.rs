//! Each AIR against Keccak-f[1600]: the committed inputs and outputs must match the reference
//! permutation, `tiny-keccak` and the Keccak team's known answers; every constraint (and, for
//! the LogUp AIR, the bus) must hold; and single-cell mutations must break them.

use std::panic::{AssertUnwindSafe, catch_unwind};

use p3_air::check_all_constraints;
use p3_field::PrimeCharacteristicRing;
use p3_keccak_air::{KeccakAir, KeccakCols, NUM_KECCAK_COLS};
use p3_lookup::Lookups;
use p3_lookup::debug_util::{LookupDebugInstance, check_lookups};
use p3_matrix::dense::RowMajorMatrix;
use serde_json::{Value, json};

use crate::config::{EF, F};
use crate::design::Design;
use crate::keccak::{self, KAT_ZERO, KAT_ZERO_TWICE};
use crate::narrow::{self, BusAir, CHI7, FLAGS, NarrowAir, PAY, REG, RID, RegisterFileAir, Routing};

/// Whether the trace satisfies every constraint (and balances the bus, for LogUp).
pub fn holds(design: Design, trace: &RowMajorMatrix<F>, log_height: usize, perms: usize) -> bool {
    match design {
        Design::Wide => check_all_constraints(&KeccakAir {}, trace, &[], Some(1)).failures.is_empty(),
        Design::RegisterFile => {
            check_all_constraints(&RegisterFileAir::new(log_height, perms), trace, &[], Some(1)).failures.is_empty()
        }
        Design::LogupBus => {
            let air = BusAir::new(log_height, perms);
            if !check_all_constraints(&air, trace, &[], Some(1)).failures.is_empty() {
                return false;
            }
            let lookups = Lookups::<F>::from_air::<EF, _>(&air).expect("lookups");
            let periodic = <BusAir as p3_air::BaseAir<F>>::periodic_columns(&air).into_owned();
            let challenges = [F::from_u32(7), F::from_u32(11)];
            let inst = LookupDebugInstance {
                main_trace: trace,
                preprocessed_trace: &None,
                public_values: &[],
                periodic_columns: &periodic,
                lookups: &lookups,
                permutation_challenges: &challenges,
            };
            let hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(|_| {}));
            let ok = catch_unwind(AssertUnwindSafe(|| check_lookups(&[inst]))).is_ok();
            std::panic::set_hook(hook);
            ok
        }
    }
}

/// Cells to perturb: `(label, row, column)`. Boolean cells are flipped (so booleanity still
/// holds and only the gated constraints can catch them); other cells get +1.
fn mutations(design: Design, log_height: usize, perms: usize) -> Vec<(&'static str, usize, usize)> {
    match design {
        Design::Wide => {
            let idx: Vec<usize> = (0..NUM_KECCAK_COLS).collect();
            let c: &KeccakCols<usize> = core::borrow::Borrow::borrow(&idx[..]);
            let h = 1usize << log_height;
            vec![
                ("input limb", 0, c.a[1][2][1]),
                ("theta bit", 30 % h, c.a_prime[3][4][17]),
                ("parity bit", 50 % h, c.c[2][40]),
                ("chi output limb", 77 % h, c.a_prime_prime[4][1][2]),
                ("iota bit", 23, c.a_prime_prime_0_0_bits[63]),
                ("output limb", 23, c.a_prime_prime_prime_0_0_limbs[0]),
                ("round flag", 100 % h, c.step_flags[4]),
            ]
        }
        Design::RegisterFile | Design::LogupBus => {
            let (_, tail) = narrow::plan(log_height, perms);
            let r = |k: usize, round: usize, t: usize| 16 * (tail + 24 * (k % perms) + round) + t;
            let mut v = vec![
                ("theta bit (part A)", r(0, 3, 4), 70),
                ("theta bit (part B)", r(1, 5, 7), 100),
                ("parity C bit", r(2, 0, 2), 200),
                ("C' bit", r(2, 7, 6), 300),
                ("chi input bit", r(3, 11, 12), 150),
                ("iota chi bit", r(4, 9, 10), CHI7 + 6),
                ("round flag", r(5, 2, 9), FLAGS + 2),
            ];
            if design == Design::RegisterFile {
                v.extend([
                    ("input register", r(1, 0, 0), REG + 3 * 7 + 1),
                    ("register carried", r(6, 12, 3), REG + 3 * 21 + 2),
                    ("C register", r(6, 12, 5), REG + 3 * 27),
                    ("output register", r(0, 23, 15), REG + 3 * 13),
                ]);
            } else {
                v.extend([
                    ("input payload", r(1, 0, 2), PAY + 1),
                    ("B payload", r(6, 12, 3), PAY + 3 * 4 + 2),
                    ("output payload", r(0, 23, 11), PAY + 3 * 2),
                    ("round id", r(3, 4, 0), RID),
                ]);
            }
            v
        }
    }
}

pub fn check(design: Design, perms: usize, seed: u64) -> Value {
    let inputs = keccak::inputs(perms, seed);
    let log_height = design.log_height(perms, 0);
    let trace = design.trace::<F>(&inputs, log_height);
    let io = design.io(&trace, perms);
    let mut io_ok = true;
    for (i, ((input, output), want_in)) in io.iter().zip(&inputs).enumerate() {
        let mut tk = *want_in;
        tiny_keccak::keccakf(&mut tk);
        let ok = input == want_in && *output == keccak::keccak_f(*want_in) && *output == tk;
        let kat = match i {
            0 => *output == KAT_ZERO,
            1 => *output == KAT_ZERO_TWICE,
            _ => true,
        };
        io_ok &= ok && kat;
    }
    let honest = holds(design, &trace, log_height, perms);
    let muts: Vec<Value> = mutations(design, log_height, perms)
        .into_iter()
        .map(|(label, row, col)| {
            let mut t = trace.clone();
            let w = t.width;
            let is_bit = match design {
                Design::Wide => {
                    let idx: Vec<usize> = (0..NUM_KECCAK_COLS).collect();
                    let c: &KeccakCols<usize> = core::borrow::Borrow::borrow(&idx[..]);
                    let bit_cols = [c.c[0][0]..=c.c_prime[4][63], c.a_prime[0][0][0]..=c.a_prime[4][4][63]];
                    bit_cols.iter().any(|r| r.contains(&col))
                        || (c.a_prime_prime_0_0_bits[0]..=c.a_prime_prime_0_0_bits[63]).contains(&col)
                        || (c.step_flags[0]..=c.step_flags[23]).contains(&col)
                }
                _ => col < FLAGS + 24,
            };
            let cell = &mut t.values[row * w + col];
            *cell = if is_bit { F::ONE - *cell } else { *cell + F::ONE };
            json!({"cell": label, "row": row, "column": col, "flipped_bit": is_bit, "rejected": !holds(design, &t, log_height, perms)})
        })
        .collect();
    // A spliced permutation: every row is a correct round, but round 12 of the first
    // permutation starts from its true input with one bit flipped. Only the routing between
    // rounds (bus, register file, or the wide AIR's next-row constraint) can catch it.
    let splice = match design {
        Design::Wide => None,
        Design::RegisterFile | Design::LogupBus => {
            let routing = if design == Design::LogupBus { Routing::Bus } else { Routing::RegisterFile };
            let mut perms: Vec<Vec<keccak::Round>> = inputs.iter().map(|i| keccak::rounds(*i)).collect();
            let mut a = perms[0][12].a;
            a[7] ^= 1 << 33;
            for r in 12..keccak::ROUNDS {
                let rd = keccak::round(a, r);
                a = rd.out;
                perms[0][r] = rd;
            }
            let t = NarrowAir::new(routing, log_height, perms.len()).trace_of_rounds::<F>(&perms, log_height);
            let constraints_only = match design {
                Design::LogupBus => {
                    check_all_constraints(&BusAir::new(log_height, perms.len()), &t, &[], Some(1)).failures.is_empty()
                }
                _ => check_all_constraints(&RegisterFileAir::new(log_height, perms.len()), &t, &[], Some(1))
                    .failures
                    .is_empty(),
            };
            Some(json!({
                "rejected": !holds(design, &t, log_height, perms.len()),
                "row_constraints_alone_hold": constraints_only,
            }))
        }
    };
    let all_rejected = muts.iter().all(|m| m["rejected"].as_bool().unwrap())
        && splice.as_ref().is_none_or(|s| s["rejected"].as_bool().unwrap());
    json!({
        "design": design.name(),
        "perms": perms,
        "log_height": log_height,
        "width": design.main_width(),
        "io_matches_reference_tiny_keccak_and_kats": io_ok,
        "constraints_hold": honest,
        "mutations": muts,
        "spliced_round": splice,
        "all_mutations_rejected": all_rejected,
        "pass": io_ok && honest && all_rejected,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_design_passes_on_a_small_batch() {
        for design in Design::ALL {
            let out = check(design, 2, 7);
            assert!(out["pass"].as_bool().unwrap(), "{out:#}");
        }
    }
}
