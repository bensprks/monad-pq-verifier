//! Fewest FRI queries reaching a proven-soundness target, from Plonky3's `p3-security` at the
//! pinned revision (`0d80373`). A port of Experiment 13's `security.rs` without the batch-stark
//! dependency: `num_batched_openings` is inlined from `p3_uni_stark::security`.
//!
//! Reads one JSON object per line on stdin and writes one per line on stdout:
//!
//! ```text
//! {"id": .., "layout": "hiding"|"lean", "log_height": 13, "main_width": 441, "main_next": true,
//!  "constraints": 770, "degree": 4, "quotient_chunks": 8, "lookup_columns": 0, "interactions": 0,
//!  "message_width": 0, "log_blowup": 6, "max_log_arity": 3, "log_final_poly_len": 3,
//!  "query_pow_bits": 20, "commit_pow_bits": 16, "side_pow_bits": 20, "target": 100.0}
//! ```
//!
//! `num_queries` in the input, if present, is evaluated as given; otherwise the fewest queries
//! (at most 1,000) reaching `target` are solved for.

use std::io::{self, BufRead, Write};

use p3_security::GrindingSites;
use p3_security::fri::FriRegime;
use p3_security::logup::{self, LogUpAir};
use p3_security::report::SecurityTerm;
use p3_security::shape::{InstanceShape, StarkAirParams};
use p3_security::stark::proven_security_report;
use serde::Deserialize;
use serde_json::json;

const EXT: usize = 5;
const RANDOM_CODEWORDS: usize = 5;
/// log2 of |KoalaBear^5| rounded down.
const FIELD_BITS: usize = 154;
/// Keccak-256 digests.
const COLLISION_BITS: usize = 128;

#[derive(Deserialize, Clone)]
struct Query {
    id: serde_json::Value,
    layout: String,
    log_height: usize,
    main_width: usize,
    #[serde(default = "yes")]
    main_next: bool,
    constraints: usize,
    degree: usize,
    quotient_chunks: usize,
    #[serde(default)]
    lookup_columns: usize,
    #[serde(default)]
    interactions: usize,
    #[serde(default)]
    message_width: usize,
    log_blowup: usize,
    max_log_arity: usize,
    log_final_poly_len: usize,
    query_pow_bits: usize,
    commit_pow_bits: usize,
    side_pow_bits: usize,
    #[serde(default)]
    num_queries: Option<usize>,
    #[serde(default)]
    target: f64,
}

fn yes() -> bool {
    true
}

/// `p3_uni_stark::security::num_batched_openings` with `OpeningShape::hiding(5)`, plus a
/// LogUp aux trace (opened at two points) as `p3_batch_stark` counts it.
fn batched_openings(q: &Query, lean: bool) -> usize {
    let pts = if q.main_next { 2 } else { 1 };
    let aux = if q.lookup_columns > 0 { (q.lookup_columns + 1) * EXT } else { 0 };
    if lean {
        pts * (q.main_width + aux) + (q.quotient_chunks + 1) * EXT
    } else {
        let main = pts * (q.main_width + RANDOM_CODEWORDS);
        let aux = if aux > 0 { pts * (aux + RANDOM_CODEWORDS) } else { 0 };
        let quotient = q.quotient_chunks * (EXT + RANDOM_CODEWORDS);
        let random = EXT + RANDOM_CODEWORDS;
        main + aux + quotient + random
    }
}

fn bits(q: &Query, num_queries: usize) -> (f64, String, Option<f64>) {
    let lean = q.layout == "lean";
    let regime = FriRegime {
        log_blowup: q.log_blowup,
        num_queries,
        log_final_poly_len: q.log_final_poly_len,
        max_log_arity: q.max_log_arity,
        commit_pow_bits: q.commit_pow_bits,
        query_pow_bits: q.query_pow_bits,
    };
    // LeanZK divides by Z_H / Z_S, raising the DEEP-ALI identity's degree by |S| < n: charge a
    // whole extra trace degree (as Experiment 13 does).
    let degree = q.degree + usize::from(lean);
    let air = StarkAirParams {
        num_constraints: q.constraints,
        max_constraint_degree: degree,
        num_quotient_chunks: q.quotient_chunks,
        max_combo: if q.main_next { 2 } else { 1 },
    };
    let shape = InstanceShape {
        log_trace_length: q.log_height + usize::from(!lean),
        modulus_bits: FIELD_BITS,
        collision_resistance: COLLISION_BITS,
        num_batched_functions: batched_openings(q, lean),
    };
    let grinding = GrindingSites {
        out_of_domain: q.side_pow_bits,
        batch_combination: q.side_pow_bits,
        lookup_challenge: q.side_pow_bits,
        ..GrindingSites::NONE
    };
    let logup_air = LogUpAir {
        num_interactions: q.interactions,
        num_interactions_per_proof: 0,
        max_message_width: q.message_width,
    };
    let extras: Vec<SecurityTerm> = logup::security_term(&logup_air, &shape, &grinding).into_iter().collect();
    let logup_bits = extras.first().map(|t| t.bits.bits());
    let r = proven_security_report(&regime, &air, &shape, &extras, &grinding);
    let (reg, binding) = r.binding();
    (r.security_bits(), format!("{reg:?} / {}", binding.label), logup_bits)
}

fn main() {
    let stdin = io::stdin();
    let mut out = io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line.expect("stdin");
        if line.trim().is_empty() {
            continue;
        }
        let q: Query = serde_json::from_str(&line).expect("query json");
        let nq = match q.num_queries {
            Some(n) => Some(n),
            None => {
                if bits(&q, 1000).0 < q.target {
                    None
                } else {
                    let (mut lo, mut hi) = (1usize, 1000usize);
                    while lo < hi {
                        let mid = (lo + hi) / 2;
                        if bits(&q, mid).0 >= q.target {
                            hi = mid
                        } else {
                            lo = mid + 1
                        }
                    }
                    Some(lo)
                }
            }
        };
        let rec = match nq {
            Some(n) => {
                let (b, binding, lb) = bits(&q, n);
                json!({"id": q.id, "num_queries": n, "proven_bits": b, "binding": binding, "logup_bits": lb,
                       "batched_openings": batched_openings(&q, q.layout == "lean")})
            }
            None => json!({"id": q.id, "num_queries": null}),
        };
        writeln!(out, "{rec}").expect("stdout");
    }
}
