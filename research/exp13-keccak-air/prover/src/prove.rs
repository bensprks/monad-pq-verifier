//! Real proofs of each design under `HidingFriPcs`, verified, timed and counted part by part.

use std::time::Instant;

use p3_air::symbolic::{AirLayout, SymbolicExpression, get_symbolic_constraints};
use p3_batch_stark::{ProverData, StarkInstance, prove_batch, verify_batch};
use p3_keccak_air::KeccakAir;
use p3_lookup::InteractionSymbolicBuilder;
use p3_matrix::Matrix;
use serde_json::{Value, json};

use crate::config::{Config, EF, EXT, F, Fri, RANDOM_CODEWORDS, config};
use crate::count::Count;
use crate::design::Design;
use crate::narrow::{BusAir, RegisterFileAir};
use crate::ops::{self, Ops};
use crate::security::{self, Layout, Shape};

/// Peak resident memory of this process (Linux `VmHWM`), or on wasm32 the size of linear
/// memory, which only grows.
#[cfg(target_arch = "wasm32")]
pub fn peak_rss_bytes() -> Option<u64> {
    Some(core::arch::wasm32::memory_size(0) as u64 * 65536)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn peak_rss_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib * 1024)
}

/// Static facts about a design's AIR, from Plonky3's symbolic evaluation.
pub struct Static {
    pub constraints: Vec<SymbolicExpression<F>>,
    pub interactions: usize,
    pub message_width: usize,
    /// Every field and count expression of the bus interactions.
    pub interaction_exprs: Vec<SymbolicExpression<F>>,
}

pub fn symbolic(design: Design, log_height: usize, perms: usize) -> Static {
    match design {
        Design::Wide => {
            let air = KeccakAir {};
            Static {
                constraints: get_symbolic_constraints::<F, _>(&air, AirLayout::from_air::<F>(&air)),
                interactions: 0,
                message_width: 0,
                interaction_exprs: vec![],
            }
        }
        Design::RegisterFile => {
            let air = RegisterFileAir::new(log_height, perms);
            Static {
                constraints: get_symbolic_constraints::<F, _>(&air, AirLayout::from_air::<F>(&air)),
                interactions: 0,
                message_width: 0,
                interaction_exprs: vec![],
            }
        }
        Design::LogupBus => {
            let air = BusAir::new(log_height, perms);
            let b = InteractionSymbolicBuilder::<F, EF>::from_air(&air, AirLayout::from_air::<F>(&air));
            let inter = b.global_interactions();
            let mut exprs = Vec::new();
            for i in inter {
                exprs.extend(i.fields.iter().cloned());
                exprs.push(i.count.clone());
            }
            Static {
                constraints: b.base_constraints(),
                interactions: inter.len(),
                message_width: inter.iter().map(|i| i.fields.len()).max().unwrap_or(0),
                interaction_exprs: exprs,
            }
        }
    }
}

/// Max constraint degree, counting a periodic column as degree 1 (Plonky3's own degree
/// model is trace-size aware and lands in the same quotient bucket).
pub fn degree(constraints: &[SymbolicExpression<F>]) -> usize {
    constraints.iter().map(|c| c.degree_multiple()).max().unwrap_or(0)
}

/// Quotient chunks `HidingFriPcs` commits for a constraint degree (Plonky3's
/// `log2_ceil(d + is_zk - 1)` bucket, doubled for zero knowledge).
pub fn hiding_chunks(degree: usize) -> usize {
    let log = (degree.max(2)).next_power_of_two().trailing_zeros() as usize;
    1 << (log + 1)
}

/// Extension-field operations to evaluate the LogUp side at the out-of-domain point: the
/// field and count expressions, each message's fingerprint (`W` multiply-adds by powers of
/// beta, plus alpha), and per fraction column `k` packed messages: the product of
/// denominators, the cross-multiplied numerator and the column identity.
pub fn logup_ops(s: &Static, columns: usize) -> Ops {
    let mut o = ops::count(&s.interaction_exprs);
    o.constraints = columns + 1;
    let n = s.interactions;
    o.mul += n * s.message_width;
    o.add += n * (s.message_width + 1);
    if columns > 0 {
        let k = n.div_ceil(columns);
        o.mul += columns * (2 * k * k);
        o.add += columns * (k + 1) + columns + 1;
    }
    o
}

fn opening_parts(op: &<crate::config::Pcs as p3_commit::Pcs<EF, crate::config::Challenger>>::Proof) -> Value {
    let (random_openings, fri) = op;
    let inputs: Vec<Value> = fri
        .input_openings
        .iter()
        .map(|b| {
            let widths: Vec<usize> = b.opened_values[0].iter().map(Vec::len).collect();
            json!({
                "matrix_widths": widths,
                "rows": Count::of(&b.opened_values),
                "salts": Count::of(&b.opening_proof.0),
                "paths": Count::of(&b.opening_proof.1),
            })
        })
        .collect();
    let rounds: Vec<Value> = fri
        .commit_phase_openings
        .iter()
        .map(|r| {
            json!({
                "arity": r.sibling_values.first().map_or(0, |s| s.len() + 1),
                "siblings": Count::of(&r.sibling_values),
                "salts": Count::of(&r.opening_proof.0),
                "paths": Count::of(&r.opening_proof.1),
            })
        })
        .collect();
    json!({
        "random_openings": Count::of(random_openings),
        "fri_commitments": Count::of(&fri.commit_phase_commits),
        "final_poly": Count::of(&fri.final_poly),
        "pow_witnesses": Count::of(&fri.batch_pow_witness) + Count::of(&fri.query_pow_witness)
            + Count::of(&fri.commit_pow_witnesses),
        "inputs": inputs,
        "rounds": rounds,
    })
}

/// Commitments of one proof as the repository exporter lays them out (one matrix per tree;
/// `public` columns plus the PCS's own random codewords): `(public width, points)`.
pub fn exporter_batches(shape: &Shape) -> Vec<(usize, usize)> {
    let mut b = vec![(EXT, 1), (shape.main_width, 2)];
    if shape.lookup_columns > 0 {
        b.push(((shape.lookup_columns + 1) * EXT, 2));
    }
    // Quotient chunks merged into one matrix with the same column count as the proof's
    // chunk matrices and their random codewords.
    b.push((shape.quotient_chunks * (EXT + RANDOM_CODEWORDS) - RANDOM_CODEWORDS, 1));
    b
}

pub struct Proved {
    pub record: Value,
    pub shape: Shape,
}

/// Prove `inputs` under `fri`, verify, and record sizes, timings and shape.
pub fn prove(design: Design, inputs: &[[u64; 25]], log_height: usize, fri: &Fri) -> Proved {
    let cfg: Config = config(fri);
    let t = Instant::now();
    let trace = design.trace::<F>(inputs, log_height);
    let trace_ms = t.elapsed().as_secs_f64() * 1e3;
    assert_eq!(trace.width(), design.main_width());
    let (bytes, prove_ms, verify_ms, verified, parts, opened, chunks, perm_cols, commitments, extras) = match design {
        Design::Wide | Design::RegisterFile => {
            macro_rules! uni {
                ($air:expr) => {{
                    let air = $air;
                    let t = Instant::now();
                    let proof = p3_uni_stark::prove(&cfg, &air, trace, &[]).expect("prove");
                    let prove_ms = t.elapsed().as_secs_f64() * 1e3;
                    let bytes = postcard::to_allocvec(&proof).expect("serialize");
                    let decoded: p3_uni_stark::Proof<Config> = postcard::from_bytes(&bytes).expect("deserialize");
                    let t = Instant::now();
                    let verified = p3_uni_stark::verify(&cfg, &air, &decoded, &[]).is_ok();
                    let verify_ms = t.elapsed().as_secs_f64() * 1e3;
                    let ov = &proof.opened_values;
                    (
                        bytes.len(),
                        prove_ms,
                        verify_ms,
                        verified,
                        opening_parts(&proof.opening_proof),
                        Count::of(&proof.opened_values),
                        ov.quotient_chunks.len(),
                        0usize,
                        Count::of(&proof.commitments),
                        Count::of(&proof.ood_pow_witness),
                    )
                }};
            }
            if design == Design::Wide { uni!(KeccakAir {}) } else { uni!(RegisterFileAir::new(log_height, inputs.len())) }
        }
        Design::LogupBus => {
            let air = BusAir::new(log_height, inputs.len());
            let instances = vec![StarkInstance { air: &air, trace: &trace, public_values: vec![] }];
            let t = Instant::now();
            let prover_data = ProverData::from_instances(&cfg, &instances).expect("prover data");
            let proof = prove_batch(&cfg, &instances, &prover_data).expect("prove");
            let prove_ms = t.elapsed().as_secs_f64() * 1e3;
            let bytes = postcard::to_allocvec(&proof).expect("serialize");
            let decoded: p3_batch_stark::BatchProof<Config> = postcard::from_bytes(&bytes).expect("deserialize");
            let t = Instant::now();
            let verified =
                verify_batch(&cfg, &[air.clone()], &decoded, &[vec![]], &prover_data.common).is_ok();
            let verify_ms = t.elapsed().as_secs_f64() * 1e3;
            let inst = &proof.opened_values.instances[0];
            (
                bytes.len(),
                prove_ms,
                verify_ms,
                verified,
                opening_parts(&proof.opening_proof),
                Count::of(&proof.opened_values),
                inst.base_opened_values.quotient_chunks.len(),
                inst.permutation_local.len(),
                Count::of(&proof.commitments),
                Count::of(&proof.ood_pow_witness)
                    + Count::of(&proof.lookup_pow_witness)
                    + Count::of(&proof.lookup_terminals),
            )
        }
    };
    let rss = peak_rss_bytes();
    let st = symbolic(design, log_height, inputs.len());
    let deg = degree(&st.constraints);
    // `permutation_local` holds one opened value per base column of the permutation trace.
    let lookup_columns = (perm_cols / EXT).saturating_sub(1);
    let shape = Shape {
        log_height,
        main_width: design.main_width(),
        constraints: st.constraints.len() + if perm_cols > 0 { lookup_columns + 3 } else { 0 },
        degree: deg,
        quotient_chunks: chunks,
        lookup_columns,
        interactions: st.interactions,
        message_width: st.message_width,
    };
    let flat = commitments.flat_bytes()
        + opened.flat_bytes()
        + extras.flat_bytes()
        + ["random_openings", "fri_commitments", "final_poly", "pow_witnesses"]
            .iter()
            .map(|k| parts[*k]["bytes"].as_u64().unwrap() as usize)
            .sum::<usize>()
        + ["inputs", "rounds"]
            .iter()
            .flat_map(|k| parts[*k].as_array().unwrap().iter())
            .flat_map(|o| o.as_object().unwrap().values())
            .filter(|v| v.is_object())
            .map(|v| v["bytes"].as_u64().unwrap() as usize)
            .sum::<usize>();
    let record = json!({
        "design": design.name(),
        "layout": "hiding",
        "perms": inputs.len(),
        "fri": fri,
        "shape": shape,
        "security": security::summary(&shape, Layout::Hiding, fri),
        "exporter_batches": exporter_batches(&shape),
        "verified": verified,
        "postcard_bytes": bytes,
        "flat_bytes": flat,
        "parts": {
            "commitments": commitments,
            "ood_openings": opened,
            "stark_extras": extras,
            "opening": parts,
        },
        "trace_ms": trace_ms,
        "prove_ms": prove_ms,
        "verify_ms": verify_ms,
        "peak_rss_bytes": rss,
    });
    Proved { record, shape }
}
