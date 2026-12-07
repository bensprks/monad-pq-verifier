//! `flock-counts`: what a Flock verifier for keccak-xN has to compute, read from experiment 04's
//! own circuit builder and soundness search. It builds circuits and WHIR schedules; it never proves.
//!
//! Prints one JSON document: for each configuration, the circuit's gate counts (the lincheck
//! verifier walks every gate, `p3-flock/src/circuit/mod.rs: walk_rows`), the witness shape, and
//! the WHIR schedule experiment 04 measured (queries, folding, grinding per round).

use keccak_xn_flock::circuit;
use keccak_xn_flock::security::{self, Shape};
use p3_flock::gadgets::keccak::KeccakF1600;
use p3_flock::{Batch, Circuit, Gadget, Port};
use serde_json::{Value, json};

/// Flock's own grinding before the zerocheck challenge in experiment 04: none.
const POW_BITS: usize = 0;

/// Bits of all output ports of a circuit.
fn output_bits(c: &Circuit) -> usize {
    (0..)
        .map(Port::Output)
        .map_while(|p| c.port(p))
        .map(|r| 64 * r.len())
        .sum()
}

/// The PIOP shape, as experiment 04's `shape()` builds it.
fn shape_of(c: &Circuit, batch: &Batch<'_>, log_instances: usize, public: bool) -> Shape {
    Shape {
        log_n: batch.log_n(),
        k_log: c.k_log(),
        log_instances,
        public_region_log_words: public
            .then(|| (c.const_pos() / 64).next_power_of_two().trailing_zeros() as usize),
        zerocheck_pow_bits: POW_BITS,
    }
}

fn schedule(shape: &Shape, profile: u32, log_inv_rate: usize) -> Value {
    let params = security::pcs_params(profile, log_inv_rate, shape);
    security::report(shape, &params, profile)
}

fn chain(n: usize, profile: u32, log_inv_rate: usize) -> Value {
    let (c, counts) = circuit::build(n);
    let batch = Batch::new(&c, 0).expect("a batch the zerocheck takes");
    let shape = shape_of(&c, &batch, 0, true);
    let outputs = output_bits(&c);
    json!({
        "variant": "chain", "n": n, "profile": profile, "log_inv_rate": log_inv_rate,
        "instances": 1,
        "log_n": shape.log_n, "k_log": shape.k_log, "log_instances": 0,
        "const_pos": c.const_pos(),
        "gates_per_instance": {
            "and": c.num_ands(),
            "and_counted_by_builder_wrapper": counts.ands,
            "and_for_selection_and_chaining": counts.wiring_ands,
            "xor": counts.xor,
            "free_input_bits": counts.free_inputs,
            "output_copies": outputs,
        },
        // Rows with a gate, as experiment 04 counts constraints: inputs, the constant, products, output copies.
        "rows_per_instance": counts.free_inputs + 1 + c.num_ands() + outputs,
        "soundness": schedule(&shape, profile, log_inv_rate),
    })
}

fn batch(n: usize, profile: u32, log_inv_rate: usize) -> Value {
    let c = KeccakF1600::circuit();
    let log_instances = n.next_power_of_two().trailing_zeros() as usize;
    let b = Batch::new(&c, log_instances).expect("a batch the zerocheck takes");
    let shape = shape_of(&c, &b, log_instances, false);
    // XOR gates of one permutation, from experiment 04's own Keccak (the chain at N = 1 has no wiring).
    let (_, one) = circuit::build(1);
    json!({
        "variant": "batch", "n": n, "profile": profile, "log_inv_rate": log_inv_rate,
        "instances": 1usize << log_instances,
        "log_n": shape.log_n, "k_log": shape.k_log, "log_instances": log_instances,
        "const_pos": c.const_pos(),
        "gates_per_instance": {
            "and": c.num_ands(),
            "xor_one_permutation_exp04_builder": one.xor,
            "free_input_bits": 64 * c.n_input_words(),
            "output_copies": output_bits(&c),
        },
        "rows_per_instance": 64 * c.n_input_words() + 1 + c.num_ands() + output_bits(&c),
        "soundness": schedule(&shape, profile, log_inv_rate),
    })
}

fn main() {
    let mut out = Vec::new();
    for &(n, profile, rate) in &[(20, 128, 3), (20, 128, 1), (20, 100, 1), (16, 128, 3), (64, 128, 3)] {
        out.push(chain(n, profile, rate));
    }
    out.push(batch(20, 128, 3));
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "source": "experiment 04's keccak-xn-flock crate (circuit::build, security::pcs_params, security::report); Plonky3 0d80373",
            "configurations": out,
        }))
        .expect("json")
    );
}
