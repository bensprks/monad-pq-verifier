//! Proven soundness from Plonky3's `p3-security` (unique decoding and Johnson-regime list
//! decoding), and the fewest FRI queries that reach a target.
//!
//! The report takes the AIR's shape, not the AIR: committed widths, quotient chunks, the
//! number of constraints and their degree. A LogUp argument adds its fingerprint term
//! (`p3_security::logup`), `ε ≤ N·(W + 2)/|EF|` with `N` the bus interactions per row times
//! the trace length and `W` the widest message.

use p3_batch_stark::num_batched_openings;
use p3_security::GrindingSites;
use p3_security::fri::FriRegime;
use p3_security::logup::{self, LogUpAir};
use p3_security::report::{SecurityReport, SecurityTerm};
use p3_security::shape::{InstanceShape, StarkAirParams};
use p3_security::stark::proven_security_report;
use p3_uni_stark::OpeningShape;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::config::{COLLISION_BITS, EXT, FIELD_BITS, Fri, RANDOM_CODEWORDS};

/// What the soundness report needs to know about one AIR instance.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Shape {
    pub log_height: usize,
    pub main_width: usize,
    pub constraints: usize,
    pub degree: usize,
    /// Committed quotient chunks (extension-field polynomials).
    pub quotient_chunks: usize,
    /// LogUp fraction columns (extension field), not counting the running sum.
    pub lookup_columns: usize,
    /// Bus interactions per row (denominators), both sides.
    pub interactions: usize,
    /// Widest bus message.
    pub message_width: usize,
}

/// Zero-knowledge layout of the opening proof.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Layout {
    /// `HidingFriPcs` as Plonky3's uni-/batch-stark use it: trace domain doubled, random
    /// codewords in every commitment, a randomizer commitment.
    Hiding,
    /// The LeanZK layout (see `docs/LEANZK.md`): random trailing trace rows instead of
    /// doubling, `quotient_chunks` committed together with the randomizer.
    Lean,
}

impl Shape {
    pub fn batched_openings(&self, layout: Layout) -> usize {
        match layout {
            Layout::Hiding => num_batched_openings(
                self.main_width,
                true,
                0,
                false,
                self.quotient_chunks,
                self.lookup_columns,
                EXT,
                OpeningShape::hiding(RANDOM_CODEWORDS),
            ),
            // LeanZK: main and lookup columns at two points, the quotient chunks and the
            // randomizer at one, no random codewords.
            Layout::Lean => {
                let aux = if self.lookup_columns > 0 { (self.lookup_columns + 1) * EXT } else { 0 };
                2 * (self.main_width + aux) + (self.quotient_chunks + 1) * EXT
            }
        }
    }

    /// log2 of the committed polynomials' domain before the blowup.
    pub fn log_committed(&self, layout: Layout) -> usize {
        match layout {
            Layout::Hiding => self.log_height + 1,
            Layout::Lean => self.log_height,
        }
    }

    pub fn logup_air(&self) -> LogUpAir {
        LogUpAir { num_interactions: self.interactions, num_interactions_per_proof: 0, max_message_width: self.message_width }
    }
}

pub fn grinding(fri: &Fri) -> GrindingSites {
    GrindingSites {
        out_of_domain: fri.side_pow_bits,
        batch_combination: fri.side_pow_bits,
        lookup_challenge: fri.side_pow_bits,
        ..GrindingSites::NONE
    }
}

fn instance(shape: &Shape, layout: Layout) -> InstanceShape {
    InstanceShape {
        log_trace_length: shape.log_committed(layout),
        modulus_bits: FIELD_BITS,
        collision_resistance: COLLISION_BITS,
        num_batched_functions: shape.batched_openings(layout),
    }
}

/// The LogUp fingerprint term, charged on the committed (doubled, for hiding) length.
pub fn logup_term(shape: &Shape, layout: Layout, fri: &Fri) -> Option<SecurityTerm> {
    logup::security_term(&shape.logup_air(), &instance(shape, layout), &grinding(fri))
}

pub fn report(shape: &Shape, layout: Layout, fri: &Fri) -> SecurityReport {
    let regime = FriRegime {
        log_blowup: fri.log_blowup,
        num_queries: fri.num_queries,
        log_final_poly_len: fri.log_final_poly_len,
        max_log_arity: fri.max_log_arity,
        commit_pow_bits: fri.commit_pow_bits,
        query_pow_bits: fri.query_pow_bits,
    };
    // LeanZK divides by Z_H / Z_S (S: the random rows and the row before them), which raises
    // the DEEP-ALI identity's degree by |S| < n; charge a whole extra trace degree.
    let degree = shape.degree + usize::from(layout == Layout::Lean);
    let air = StarkAirParams {
        num_constraints: shape.constraints,
        max_constraint_degree: degree,
        num_quotient_chunks: shape.quotient_chunks,
        max_combo: 2,
    };
    let extras: Vec<SecurityTerm> = logup_term(shape, layout, fri).into_iter().collect();
    proven_security_report(&regime, &air, &instance(shape, layout), &extras, &grinding(fri))
}

pub fn bits(shape: &Shape, layout: Layout, fri: &Fri) -> f64 {
    report(shape, layout, fri).security_bits()
}

/// The fewest queries (at most 1,000) reaching `target` proven bits, or `None`.
pub fn solve_queries(shape: &Shape, layout: Layout, fri: &Fri, target: f64) -> Option<usize> {
    let at = |q: usize| bits(shape, layout, &Fri { num_queries: q, ..fri.clone() });
    let cap = 1000;
    if at(cap) < target {
        return None;
    }
    let (mut lo, mut hi) = (1, cap);
    while lo < hi {
        let mid = (lo + hi) / 2;
        if at(mid) >= target {
            hi = mid
        } else {
            lo = mid + 1
        }
    }
    Some(lo)
}

pub fn summary(shape: &Shape, layout: Layout, fri: &Fri) -> serde_json::Value {
    let r = report(shape, layout, fri);
    let (regime, binding) = r.binding();
    json!({
        "proven_bits": r.security_bits(),
        "regime": format!("{regime:?}"),
        "binding_term": binding.label,
        "logup_bits": logup_term(shape, layout, fri).map(|t| t.bits.bits()),
        "batched_openings": shape.batched_openings(layout),
    })
}
