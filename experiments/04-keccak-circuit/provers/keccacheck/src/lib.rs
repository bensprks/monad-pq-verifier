//! keccak-xN with reilabs/keccacheck (ePrint 2025/1764): a GKR prover for
//! Keccak-f[1600] over BN254's scalar field whose input bits are committed with
//! WHIR. Only the inner Rust proof (GKR + WHIR) is measured; upstream wraps it
//! in Groth16 with gnark, which is out of scope here.
//!
//! keccacheck proves a batch of 2^k independent permutations. The verifier
//! receives every output state in the clear and checks a claim on them; the
//! input states stay behind the WHIR commitment. Nothing links instance i's
//! input to instance i-1's output, so of the workload this enforces C1 (all
//! permutations) and, because the outputs are public, C5 (the root check is a
//! comparison against the revealed last output). It is not zero-knowledge.

use std::sync::atomic::Ordering;

use ark_bn254::Fr;
use ark_ff::{BigInt, BigInteger, PrimeField};
use gkr::keccacheck_whir::protocol_utils::{
    WHIR_POW_BITS, WHIR_SECURITY_LEVEL, WHIR_SOUNDNESS, whir_config,
};
use gkr::keccacheck_whir::{prover, verifier};
use gkr::transcript::Sponge;
use keccak_xn::{DIGEST_LANES, Instance, STATE_LANES};
use serde_json::{Value, json};

#[cfg(feature = "wasm")]
pub mod wasm;

/// Lanes of one Keccak state, as keccacheck's word layout counts them.
const LANES: usize = STATE_LANES;
/// Bits per lane: keccacheck commits each input lane bit by bit.
const LANE_BITS: usize = 64;
/// Bytes of one serialized BN254 Fr element (32-byte little-endian, as upstream's
/// FFI does in rust/ffi/src/lib.rs:140-143).
const FR_BYTES: usize = 32;
/// Merkle digest: one Poseidon2-BN254 field element.
const DIGEST_BITS: f64 = 254.0;

/// WHIR soundness setting (circuit_whir `SoundnessType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Soundness {
    /// Johnson-bound list decoding. Upstream's default, and proven.
    ProvableList,
    /// Unique decoding. Proven.
    UniqueDecoding,
    /// List decoding up to capacity. Conjectured, and the conjecture is disproven
    /// in general: reference only.
    ConjectureList,
}

impl Soundness {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "provable" | "ProvableList" | "johnson" => Some(Self::ProvableList),
            "unique" | "UniqueDecoding" => Some(Self::UniqueDecoding),
            "conjecture" | "ConjectureList" => Some(Self::ConjectureList),
            _ => None,
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::ProvableList => 0,
            Self::UniqueDecoding => 1,
            Self::ConjectureList => 2,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::ProvableList => "ProvableList",
            Self::UniqueDecoding => "UniqueDecoding",
            Self::ConjectureList => "ConjectureList",
        }
    }
}

/// WHIR settings for one run.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    pub profile: u32,
    pub security_bits: usize,
    pub pow_bits: usize,
    pub soundness: Soundness,
}

impl Settings {
    /// Profile 100 is upstream's own configuration (100 bits, 10 PoW bits,
    /// ProvableList); profile 128 changes only the security level.
    pub fn for_profile(profile: u32) -> Self {
        let security_bits = match profile {
            100 => 100,
            128 => 128,
            other => panic!("profile must be 100 or 128, got {other}"),
        };
        Self { profile, security_bits, pow_bits: 10, soundness: Soundness::ProvableList }
    }

    fn apply(&self) {
        WHIR_SECURITY_LEVEL.store(self.security_bits, Ordering::Relaxed);
        WHIR_POW_BITS.store(self.pow_bits, Ordering::Relaxed);
        WHIR_SOUNDNESS.store(self.soundness.code(), Ordering::Relaxed);
    }
}

/// Milliseconds on the prover's own clock.
#[cfg(not(target_arch = "wasm32"))]
fn now_ms() -> f64 {
    use std::sync::OnceLock;
    use std::time::Instant;
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_secs_f64() * 1e3
}

#[cfg(all(target_arch = "wasm32", feature = "wasm"))]
fn now_ms() -> f64 {
    wasm::performance_now()
}

#[cfg(all(target_arch = "wasm32", not(feature = "wasm")))]
fn now_ms() -> f64 {
    0.0
}

/// keccacheck's batch: instance-major input words, padded with all-zero states
/// to a power of two (keccacheck needs 2^k instances, k >= 0).
fn batch_inputs(inst: &Instance) -> (Vec<u64>, usize) {
    let padded = inst.n.next_power_of_two();
    let mut data = Vec::with_capacity(padded * LANES);
    for s in &inst.inputs {
        data.extend_from_slice(s);
    }
    data.resize(padded * LANES, 0);
    (data, padded)
}

/// Expected outputs in keccacheck's lane-major layout (lane j of instance i at
/// `j * padded + i`), padding instances included.
fn batch_outputs(inst: &Instance, padded: usize) -> Vec<u64> {
    let pad_out = keccak_xn::permute(&[0u64; LANES]);
    let mut out = vec![0u64; padded * LANES];
    for i in 0..padded {
        let s = if i < inst.n { &inst.outputs[i] } else { &pad_out };
        for j in 0..LANES {
            out[j * padded + i] = s[j];
        }
    }
    out
}

/// The output claim's evaluation point. keccacheck takes it as an argument
/// (upstream's benchmark derives it with blake3 from the inputs, rust/benchmark/
/// src/main.rs:54-72); here it is a Fiat–Shamir hash of the public outputs, with
/// keccacheck's own Poseidon2 sponge, so prover and verifier derive the same
/// point and it is fixed by the statement.
fn output_challenge(output: &[u64], log_instances: usize) -> Vec<Fr> {
    let mut sponge = Sponge::new();
    sponge.absorb(Fr::from(output.len() as u64));
    for &w in output {
        sponge.absorb(Fr::from(w));
    }
    (0..log_instances).map(|_| sponge.squeeze()).collect()
}

/// Proof bytes: the GKR transcript as 32-byte little-endian field elements,
/// then WHIR's flat proof (u64 length + NARG string + u64 length + hints), the
/// concatenation upstream's FFI hands to gnark (rust/ffi/src/lib.rs:140-147).
fn serialize_proof(gkr_proof: &[Fr], whir_proof: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(gkr_proof.len() * FR_BYTES + whir_proof.len());
    for f in gkr_proof {
        out.extend_from_slice(&f.into_bigint().to_bytes_le());
    }
    out.extend_from_slice(whir_proof);
    out
}

/// Inverse of [`serialize_proof`]. The GKR part's length is a function of the
/// instance count; rejects non-canonical field elements.
fn deserialize_proof(bytes: &[u8], gkr_len: usize) -> Option<(Vec<Fr>, Vec<u8>)> {
    let split = gkr_len.checked_mul(FR_BYTES)?;
    if bytes.len() < split {
        return None;
    }
    let mut gkr_proof = Vec::with_capacity(gkr_len);
    for chunk in bytes[..split].chunks_exact(FR_BYTES) {
        let mut limbs = [0u64; 4];
        for (l, b) in limbs.iter_mut().zip(chunk.chunks_exact(8)) {
            *l = u64::from_le_bytes(b.try_into().unwrap());
        }
        gkr_proof.push(Fr::from_bigint(BigInt::new(limbs))?);
    }
    Some((gkr_proof, bytes[split..].to_vec()))
}

/// Lengths of the WHIR flat proof's two parts (protocol_utils.rs:37-47).
fn whir_parts(whir_proof: &[u8]) -> (usize, usize) {
    let narg = u64::from_le_bytes(whir_proof[..8].try_into().unwrap()) as usize;
    let hints =
        u64::from_le_bytes(whir_proof[8 + narg..16 + narg].try_into().unwrap()) as usize;
    (narg, hints)
}

/// WHIR's own round-by-round soundness table (circuit_whir
/// src/protocols/whir/config.rs:524-693) and the parameters it was built from.
fn whir_summary(num_vars: usize) -> (Value, f64) {
    let (cfg, _) = whir_config(num_vars);
    let table = cfg.to_string();
    let rbr_bits: Vec<f64> = table
        .lines()
        .filter(|l| l.contains(" bits -- "))
        .filter_map(|l| l.split_whitespace().next()?.parse::<f64>().ok())
        .collect();
    let min_bits = rbr_bits.iter().copied().fold(f64::INFINITY, f64::min);
    // One entry per committed codeword: its rate, the folding that follows, the
    // queries made to it, and the PoW that tops those queries up (for codeword
    // i that is round i's `pow`, or `final_pow` for the last one).
    let ic = &cfg.initial_committer;
    let mut commitments = vec![(
        "initial".to_string(),
        ic.expansion,
        cfg.initial_sumcheck.num_rounds,
        ic.in_domain_samples,
        ic.out_domain_samples,
        f64::from(cfg.initial_sumcheck.round_pow.difficulty()),
    )];
    for (i, r) in cfg.round_configs.iter().enumerate() {
        commitments.push((
            format!("round {i}"),
            r.irs_committer.expansion,
            r.sumcheck.num_rounds,
            r.irs_committer.in_domain_samples,
            r.irs_committer.out_domain_samples,
            f64::from(r.sumcheck.round_pow.difficulty()),
        ));
    }
    let query_pow: Vec<f64> = cfg
        .round_configs
        .iter()
        .map(|r| f64::from(r.pow.difficulty()))
        .chain(std::iter::once(f64::from(cfg.final_pow.difficulty())))
        .collect();
    let codewords: Vec<Value> = commitments
        .into_iter()
        .zip(query_pow)
        .map(|((name, expansion, fold, queries, ood, fold_pow), q_pow)| {
            json!({
                "codeword": name,
                "log_inv_rate": expansion.trailing_zeros(),
                "fold": fold,
                "folding_pow_bits": fold_pow,
                "ood_samples": ood,
                "queries": queries,
                "query_pow_bits": q_pow,
            })
        })
        .collect();
    let summary = json!({
        "security_level": cfg.security_level,
        "soundness_type": format!("{}", cfg.soundness_type),
        "num_variables": num_vars,
        "batch_size": ic.num_vectors,
        "folding_factor": "ConstantFromSecondRound(2, 4)",
        "starting_log_inv_rate": ic.expansion.trailing_zeros(),
        "merkle_hash": "Poseidon2 over BN254 Fr (keccacheck gkr/src/poseidon/hash_engine.rs), 1-element digest",
        "codewords": codewords,
        "final_sumcheck_rounds": cfg.final_sumcheck.num_rounds,
        "rbr_bits": rbr_bits,
        "rbr_min_bits": min_bits,
    });
    (summary, min_bits)
}

/// Generate the witness, prove, verify, and return the JSON report.
pub fn prove_report(n: usize, profile: u32) -> String {
    prove_report_with(n, Settings::for_profile(profile))
}

pub fn prove_report_with(n: usize, settings: Settings) -> String {
    settings.apply();

    let t0 = now_ms();
    let inst = keccak_xn::generate(n, keccak_xn::DEFAULT_SEED);
    let t_witness = now_ms() - t0;

    // Prove.
    let t1 = now_ms();
    let (data, padded) = batch_inputs(&inst);
    let log_instances = padded.trailing_zeros() as usize;
    let num_vars = 6 + log_instances;
    let expected_output = batch_outputs(&inst, padded);
    let r = output_challenge(&expected_output, log_instances);
    let (gkr_proof, whir_proof, _input, output) = prover::prove(&data, r);
    let proof = serialize_proof(&gkr_proof, &whir_proof);
    let t_prove = now_ms() - t1;
    let gkr_len = gkr_proof.len();
    let (whir_narg, whir_hints) = whir_parts(&whir_proof);
    drop((gkr_proof, whir_proof, data));

    // Verify from the serialized bytes. keccacheck's verifier panics on a bad
    // proof (asserts and unwraps), so natively the panic is caught; in WASM it
    // traps.
    let t2 = now_ms();
    let verified = verify(&proof, gkr_len, &output, num_vars, log_instances)
        && root_matches(&output, padded, &inst);
    let t_verify = now_ms() - t2;
    let outputs_match_witness = output == expected_output;

    let committed = LANES * LANE_BITS * padded;
    let (whir, whir_min_bits) = whir_summary(num_vars);
    let gkr_bits_estimate = 240.0;
    // What the components would give if they were composed soundly; see
    // `known_issues` for why the composed argument has no proven bound.
    let component_bits = whir_min_bits.min(DIGEST_BITS / 2.0).min(gkr_bits_estimate);
    let conjectures: Vec<&str> = match settings.soundness {
        Soundness::ConjectureList => vec![
            "WHIR ConjectureList: Reed–Solomon list decoding / proximity gaps up to capacity (disproven in general); bits are not proven",
        ],
        _ => vec![],
    };
    let regime = match settings.soundness {
        Soundness::ProvableList => "Johnson (WHIR ProvableList)",
        Soundness::UniqueDecoding => "unique decoding (WHIR UniqueDecoding)",
        Soundness::ConjectureList => "conjectured list decoding up to capacity (WHIR ConjectureList)",
    };
    let variant = format!(
        "bn254-gkr-whir-{}-{}bits-pow{}-poseidon2",
        settings.soundness.name().to_lowercase(),
        settings.security_bits,
        settings.pow_bits
    );
    let threads = rayon::current_num_threads();

    let report = json!({
        "approach": "keccacheck-gkr-whir",
        "variant": variant,
        "n": n,
        "profile": settings.profile,
        "field": "BN254 Fr",
        "field_bits": 254,
        "extension_degree": 1,
        "pcs": "WHIR (reilabs/circuit_whir), one batch of 25 multilinear polynomials, Poseidon2-BN254 Merkle, rate 1/2, folding 2 then 4",
        "constraints": null,
        "columns": null,
        "rows": null,
        "padded_instances": padded,
        "num_vars": num_vars,
        "committed_elements": committed,
        "committed_breakdown": {
            "input-state bits: 25 lanes x 64 bits x padded instances, one BN254 Fr per bit (LDE not counted)": committed
        },
        "proof_bytes": proof.len(),
        "proof_breakdown": {
            "gkr_field_elements": gkr_len,
            "gkr_bytes": gkr_len * FR_BYTES,
            "whir_narg_bytes": whir_narg,
            "whir_hint_bytes": whir_hints,
            "whir_length_prefix_bytes": 16
        },
        "public_output_bytes": output.len() * 8,
        "public_output_note": "keccacheck's verifier takes all 25 output lanes of every instance (padding included) in the clear: 200 bytes per instance, not counted in proof_bytes",
        "zk": false,
        "zk_mechanism": "none: GKR sumcheck messages are written unmasked to the transcript, the WHIR commitment is the non-hiding protocols::whir (not whir_zk), and every output state is a public input",
        "soundness": {
            "regime": regime,
            "proven_bits": null,
            "proven_bits_if_fixed": if conjectures.is_empty() { json!(component_bits) } else { Value::Null },
            "whir_rbr_min_bits": whir_min_bits,
            "digest_collision_bits": DIGEST_BITS / 2.0,
            "gkr_bits_estimate": gkr_bits_estimate,
            "conjectures": conjectures,
            "assumptions": [
                "Poseidon2 over BN254 (t=16 sponge for Fiat–Shamir, compression for Merkle and PoW) modelled as a random oracle: an algebraic hash, beyond the generic assumptions"
            ],
            "known_issues": [
                "Soundness issue: as built at keccacheck ec20ea4, an experiment kept outside this repository got upstream's unmodified verifier to accept a proof it should reject. The inner proof is therefore not counted as sound. The details are not published here."
            ],
            "notes": "proven_bits is null because of the issue in known_issues. proven_bits_if_fixed is what the components give if it is fixed: min(WHIR round-by-round bits from circuit_whir's own analysis, digest/2 = 127 for a 254-bit Poseidon2 digest, GKR sumcheck error (estimate, ~2^-240 over BN254)). Round-by-round, before the hash-query budget. WHIR PoW grinds with Poseidon2."
        },
        "whir": whir,
        "workload": {"C1": true, "C2": false, "C3": false, "C4": false, "C5": true},
        "workload_notes": "Permutations only (C1 as designed; see soundness.known_issues), plus C5 as a verifier-side comparison of the revealed last output with R. Inputs are committed but padding/capacity (C2), the position selector (C3) and chaining (C4) are not constrained. The revealed outputs expose every digest on the path.",
        "verified": verified,
        "outputs_match_witness": outputs_match_witness,
        "threads": threads,
        "timings_ms": {"witness": t_witness, "prove": t_prove, "verify": t_verify}
    });
    report.to_string()
}

fn verify(proof: &[u8], gkr_len: usize, output: &[u64], num_vars: usize, log_instances: usize) -> bool {
    let Some((gkr_proof, whir_proof)) = deserialize_proof(proof, gkr_len) else {
        return false;
    };
    let r = output_challenge(output, log_instances);
    let run = move || verifier::verify(num_vars, output, &gkr_proof, whir_proof, r);
    #[cfg(not(target_arch = "wasm32"))]
    {
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).is_ok();
        std::panic::set_hook(hook);
        ok
    }
    #[cfg(target_arch = "wasm32")]
    {
        run();
        true
    }
}

/// C5: lanes 0..4 of the last real instance's (public) output equal the root.
fn root_matches(output: &[u64], padded: usize, inst: &Instance) -> bool {
    (0..DIGEST_LANES).all(|j| output[j * padded + inst.n - 1] == inst.root[j])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_round_trip_and_tamper() {
        Settings::for_profile(100).apply();
        let inst = keccak_xn::generate(3, keccak_xn::DEFAULT_SEED);
        let (data, padded) = batch_inputs(&inst);
        let log = padded.trailing_zeros() as usize;
        let expected = batch_outputs(&inst, padded);
        let (gkr_proof, whir_proof, _, output) =
            prover::prove(&data, output_challenge(&expected, log));
        assert_eq!(output, expected);
        let proof = serialize_proof(&gkr_proof, &whir_proof);
        assert!(verify(&proof, gkr_proof.len(), &output, 6 + log, log));
        assert!(root_matches(&output, padded, &inst));

        // A different public output must be rejected.
        let mut bad = output.clone();
        bad[0] ^= 1;
        assert!(!verify(&proof, gkr_proof.len(), &bad, 6 + log, log));
        // A flipped proof byte must be rejected.
        let mut bad_proof = proof.clone();
        bad_proof[5] ^= 1;
        assert!(!verify(&bad_proof, gkr_proof.len(), &output, 6 + log, log));
    }
}
