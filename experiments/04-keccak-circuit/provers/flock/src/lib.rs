//! keccak-xN with Plonky3's Flock (`p3-flock`): Boolean R1CS over GF(2), witness bits packed 64 per
//! GF(2^64) element and committed with WHIR over the additive binary Reed-Solomon code. Not ZK.
//!
//! Two variants:
//!
//! - `chain` (default, the contract's `prove_report`): the whole statement as one circuit instance:
//!   N permutations, padding constants, a private 2-bit position per node selecting where the previous
//!   digest goes (one-hot selector, one product per selected bit), and the root as a public output port.
//! - `batch`: upstream's `KeccakF1600` gadget on `2^ceil(log2 N)` independent instances, no wiring and
//!   no public input: "permutations only", the layout the Quantum Pools browser figure used.

pub mod circuit;
pub mod security;

#[cfg(feature = "wasm")]
mod wasm;

use keccak_xn::DEFAULT_SEED;
use p3_flock::gadgets::keccak::KeccakF1600;
use p3_flock::{
    Batch, Circuit, FlockChallenger, FlockConfig, FlockProof, Gadget, Port, PublicPorts, Witness,
    prove, verify,
};
use p3_keccak::Keccak256Hash;
use serde_json::{Value, json};

/// Which layout to prove.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    /// The full statement in one instance (C1-C5).
    Chain,
    /// N independent permutations, padded to a power of two (C1 only).
    Batch,
}

impl Variant {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "chain" => Some(Self::Chain),
            "batch" => Some(Self::Batch),
            _ => None,
        }
    }
}

/// Milliseconds since an arbitrary origin.
#[cfg(all(target_arch = "wasm32", feature = "wasm"))]
fn now_ms() -> f64 {
    wasm::now()
}

/// Milliseconds since an arbitrary origin.
#[cfg(not(all(target_arch = "wasm32", feature = "wasm")))]
fn now_ms() -> f64 {
    use std::sync::OnceLock;
    use std::time::Instant;
    static T0: OnceLock<Instant> = OnceLock::new();
    T0.get_or_init(Instant::now).elapsed().as_secs_f64() * 1e3
}

/// Worker threads the prover may use.
fn threads() -> usize {
    #[cfg(not(target_arch = "wasm32"))]
    {
        p3_maybe_rayon::prelude::current_num_threads()
    }
    #[cfg(target_arch = "wasm32")]
    {
        1
    }
}

/// Flock's own grinding before the zerocheck challenge: none.
const POW_BITS: usize = 0;

/// A fresh Fiat-Shamir sponge (domain-separated per experiment).
fn sponge() -> FlockChallenger {
    FlockChallenger::from_hasher(b"monad-pq-verifier/exp04/keccak-xn".to_vec(), Keccak256Hash)
}

/// The contract's report: the full statement (`chain`), or `batch` when built with `variant-batch`.
pub fn prove_report(n: u32, profile: u32) -> String {
    let variant = if cfg!(feature = "variant-batch") {
        Variant::Batch
    } else {
        Variant::Chain
    };
    prove_report_variant(n, profile, variant)
}

/// Either variant at upstream's default rate 1/2.
pub fn prove_report_variant(n: u32, profile: u32, variant: Variant) -> String {
    prove_report_with(n, profile, variant, security::DEFAULT_LOG_INV_RATE)
}

/// Generate the witness, prove, verify the serialized proof, and report as one JSON line.
///
/// `log_inv_rate` sets the first codeword's rate (upstream default 1, rate 1/2); WHIR re-derives
/// its queries and grinding for the same proven target.
pub fn prove_report_with(n: u32, profile: u32, variant: Variant, log_inv_rate: usize) -> String {
    assert!(n >= 1, "N must be at least 1");
    assert!(profile == 100 || profile == 128, "profile is 100 or 128");
    let n = n as usize;

    // Setup: the circuit is a function of N alone (prover and verifier both build it), and so is
    // the commitment's target, raised until the whole union bound reaches the profile.
    let t = now_ms();
    let (circuit, counts, log_instances) = match variant {
        Variant::Chain => {
            let (c, counts) = circuit::build(n);
            (c, Some(counts), 0)
        }
        Variant::Batch => (
            KeccakF1600::circuit(),
            None,
            n.next_power_of_two().trailing_zeros() as usize,
        ),
    };
    let circuit_ms = now_ms() - t;
    let batch = Batch::new(&circuit, log_instances).expect("a batch the zerocheck takes");
    let log_n = batch.log_n();
    let shape = shape(&circuit, variant, log_n, log_instances);
    let config = FlockConfig {
        pcs: security::pcs_params(profile, log_inv_rate, &shape),
        pow_bits: POW_BITS,
    };

    // Witness: the shared reference witness, then Flock's packed z, A z, B z.
    let t = now_ms();
    let inst = keccak_xn::generate(n, DEFAULT_SEED);
    let (witness, statement, verifier_statement) = match variant {
        Variant::Chain => {
            let words = circuit::input_words(&inst);
            let padding = vec![0u64; words.len()];
            let witness = Witness::generate(
                &circuit,
                0,
                std::slice::from_ref(&words),
                &padding,
                |w: &Vec<u64>, out: &mut [u64]| out.copy_from_slice(w),
            );
            let st = root_statement(&batch, &circuit, &inst.root);
            (witness, st.clone(), st)
        }
        Variant::Batch => {
            let rows: Vec<KeccakF1600> = inst.inputs.iter().map(|s| KeccakF1600(*s)).collect();
            let padding = KeccakF1600([0; 25]);
            let witness = KeccakF1600::witness(&circuit, log_instances, &rows, &padding);
            (witness, PublicPorts::default(), PublicPorts::default())
        }
    };
    let witness_ms = now_ms() - t;
    debug_assert_eq!(witness.z().len(), 1 << (log_n - 6));

    let t = now_ms();
    let proof = prove(&config, &batch, &statement, witness, &mut sponge()).expect("prove");
    let prove_ms = now_ms() - t;
    let bytes = postcard::to_allocvec(&proof).expect("serialize");

    // The verifier gets the bytes, N and the root only.
    let t = now_ms();
    let verified = postcard::from_bytes::<FlockProof>(&bytes)
        .ok()
        .is_some_and(|p| verify(&config, &batch, &verifier_statement, &p, &mut sponge()).is_ok());
    let verify_ms = now_ms() - t;

    let report = build_report(
        n,
        profile,
        variant,
        &circuit,
        counts,
        &shape,
        &config,
        bytes.len(),
        breakdown(&proof, &bytes),
        verified,
        [circuit_ms, witness_ms, prove_ms, verify_ms],
    );
    report.to_string()
}

/// What the soundness terms depend on. For the chain, the public root lies in the first `2^p` words.
fn shape(
    circuit: &Circuit,
    variant: Variant,
    log_n: usize,
    log_instances: usize,
) -> security::Shape {
    let public_region_log_words = match variant {
        Variant::Chain => Some(
            (circuit.const_pos() / 64)
                .next_power_of_two()
                .trailing_zeros() as usize,
        ),
        Variant::Batch => None,
    };
    security::Shape {
        log_n,
        k_log: circuit.k_log(),
        log_instances,
        public_region_log_words,
        zerocheck_pow_bits: POW_BITS,
    }
}

/// The statement of the chain: the root as the public output port.
fn root_statement(batch: &Batch<'_>, circuit: &Circuit, root: &[u64; 4]) -> PublicPorts {
    let range = circuit.port(Port::Output(0)).expect("the root port");
    PublicPorts::new(batch, &[Port::Output(0)], |_, row| {
        row[range.clone()].copy_from_slice(root);
    })
}

/// Postcard length of a value.
fn len<T: serde::Serialize>(v: &T) -> usize {
    postcard::to_allocvec(v).map_or(0, |v| v.len())
}

/// Serialized bytes of each part of the proof.
fn breakdown(proof: &FlockProof, bytes: &[u8]) -> Value {
    json!({
        "commitment": len(&proof.commitment),
        "zerocheck": len(&proof.piop.zerocheck),
        "lincheck": len(&proof.piop.lincheck),
        "opening (WHIR + ring switch)": len(&proof.opening),
        "total": bytes.len(),
    })
}

#[allow(clippy::too_many_arguments)]
fn build_report(
    n: usize,
    profile: u32,
    variant: Variant,
    circuit: &Circuit,
    counts: Option<circuit::GateCounts>,
    shape: &security::Shape,
    config: &FlockConfig,
    proof_bytes: usize,
    proof_breakdown: Value,
    verified: bool,
    [circuit_ms, witness_ms, prove_ms, verify_ms]: [f64; 4],
) -> String {
    let (log_n, log_instances) = (shape.log_n, shape.log_instances);
    let instances = 1usize << log_instances;
    let k_log = circuit.k_log();
    let ands = circuit.num_ands();
    let input_words = circuit.n_input_words();
    let output_bits: usize = (0..)
        .map(Port::Output)
        .map_while(|p| circuit.port(p))
        .map(|r| 64 * r.len())
        .sum();
    let committed_bits = 1usize << log_n;
    let committed_elements = committed_bits / 64;
    let useful = circuit.useful_bits() * instances;
    // Rows with a gate: input bits, the constant, the products, the output copies.
    let free_inputs = counts.map_or(64 * input_words, |c| c.free_inputs);
    let constraints_per_instance = free_inputs + 1 + ands + output_bits;
    let (variant_name, workload) = match variant {
        Variant::Chain => (
            "chain-one-instance",
            json!({"C1": true, "C2": true, "C3": true, "C4": true, "C5": true}),
        ),
        Variant::Batch => (
            "batch-permutations-only",
            json!({"C1": true, "C2": false, "C3": false, "C4": false, "C5": false}),
        ),
    };
    let soundness = security::report(shape, &config.pcs, profile);
    let gates = counts.map(|c| {
        json!({
            "and (committed)": ands,
            "and_counted_by_wrapper": c.ands,
            "and_for_selection_and_chaining": c.wiring_ands,
            "xor (free, uncommitted)": c.xor,
            "free_input_bits": c.free_inputs,
            "output_copies": output_bits,
        })
    });
    json!({
        "approach": "p3-flock",
        "variant": format!("{variant_name}-johnson-rate1/{}-{profile}", 1u32 << config.pcs.log_inv_rate),
        "statement": match variant {
            Variant::Chain => "full keccak-xN (C1-C5), one circuit instance",
            Variant::Batch => "permutations only: N independent Keccak-f[1600] instances (padded to a power of two), no public input",
        },
        "n": n,
        "profile": profile,
        "field": "GF(2^64) committed (Poly64, polynomial basis; 64 witness bits per element); challenges GF(2^192)",
        "field_bits": 64,
        "extension_degree": 3,
        "pcs": "WHIR (Johnson regime) over the additive binary RS code, Keccak-256 Merkle, not hiding",
        "constraints": constraints_per_instance * instances,
        "constraints_note": "Boolean R1CS rows A z * B z = z that carry a gate (inputs, constant, products, output copies), all instances",
        "and_gates": ands * instances,
        "gates": gates,
        "columns": null,
        "rows": null,
        "instances": instances,
        "k_log": k_log,
        "log_n": log_n,
        "committed_elements": committed_elements,
        "committed_bits": committed_bits,
        "committed_breakdown": {
            "witness z, GF(2^64) elements (LDE not counted)": committed_elements,
            "of which bits carrying data": useful,
            "zero padding bits": committed_bits - useful,
        },
        "proof_bytes": proof_bytes,
        "proof_breakdown_bytes": proof_breakdown,
        "zk": false,
        "zk_mechanism": "none: Flock's proof is not zero-knowledge (flock/src/proof.rs:12); the WHIR bit commitment is binding, not hiding (binary-pcs/README.md, plain Keccak-256 Merkle leaves, raw codeword symbols opened, final codeword sent in the clear); the lincheck sends 64 witness evaluations (lincheck/mod.rs:39)",
        "soundness": soundness,
        "workload": workload,
        "verified": verified,
        "threads": threads(),
        "timings_ms": {
            "circuit_build": circuit_ms,
            "witness": witness_ms,
            "prove": prove_ms,
            "verify": verify_ms,
        },
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_the_spec() {
        // First and last iota constants, and a few rho offsets, from FIPS 202.
        let rc = circuit::round_constants();
        assert_eq!(rc[0], 1);
        assert_eq!(rc[1], 0x8082);
        assert_eq!(rc[23], 0x8000_0000_8000_8008);
        let rho = circuit::rho_offsets();
        assert_eq!(&rho[..5], &[0, 1, 62, 28, 27]);
        assert_eq!(rho[24], 14);
    }

    #[test]
    fn chain_proves_and_a_wrong_root_is_rejected() {
        let n = 3;
        let (c, _) = circuit::build(n);
        let batch = Batch::new(&c, 0).unwrap();
        let inst = keccak_xn::generate(n, DEFAULT_SEED);
        let words = circuit::input_words(&inst);
        let pad = vec![0u64; words.len()];
        let w = Witness::generate(
            &c,
            0,
            std::slice::from_ref(&words),
            &pad,
            |w: &Vec<u64>, o: &mut [u64]| o.copy_from_slice(w),
        );
        // The circuit computes the reference root.
        let range = c.port(Port::Output(0)).unwrap();
        assert_eq!(&w.z()[range.clone()], &inst.root);
        let config = FlockConfig {
            pcs: security::pcs_params(100, 1, &shape(&c, Variant::Chain, batch.log_n(), 0)),
            pow_bits: POW_BITS,
        };
        let st = root_statement(&batch, &c, &inst.root);
        let proof = prove(&config, &batch, &st, w, &mut sponge()).unwrap();
        assert!(verify(&config, &batch, &st, &proof, &mut sponge()).is_ok());
        let mut bad = inst.root;
        bad[0] ^= 1;
        let st_bad = root_statement(&batch, &c, &bad);
        assert!(verify(&config, &batch, &st_bad, &proof, &mut sponge()).is_err());
    }

    #[test]
    fn a_wrong_position_does_not_reach_the_root() {
        // Flipping one node's position bit changes the circuit's root: the selection is constrained.
        let n = 3;
        let (c, _) = circuit::build(n);
        let inst = keccak_xn::generate(n, DEFAULT_SEED);
        let mut words = circuit::input_words(&inst);
        words[16 * n] ^= 1;
        let pad = vec![0u64; words.len()];
        let w = Witness::generate(
            &c,
            0,
            std::slice::from_ref(&words),
            &pad,
            |w: &Vec<u64>, o: &mut [u64]| o.copy_from_slice(w),
        );
        let range = c.port(Port::Output(0)).unwrap();
        assert_ne!(&w.z()[range], &inst.root);
    }
}
