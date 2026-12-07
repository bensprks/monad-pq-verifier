//! keccak-xN with ProveKit: our Noir circuit (`circuit/`) compiled to R1CS by
//! ProveKit's ACIR→R1CS compiler and proven with its Spartan–WHIR prover over
//! the BN254 scalar field (used only as a prime field; no curve operations).
//!
//! Native: `prepare` compiles the Noir package and builds the prover key
//! (cached under `keys/`); `prove_report` loads it, solves the witness, proves
//! and verifies. WASM (feature `wasm`): the same, from a key embedded at build
//! time (`keys/keccak_x20.bin`, written by the native `prepare --n 20`).

use acir::native_types::WitnessMap;
use acvm::pwg::{ACVMStatus, ACVM};
use anyhow::{anyhow, bail, ensure, Context, Result};
use bn254_blackbox_solver::Bn254BlackBoxSolver;
use noirc_abi::{input_parser::InputValue, InputMap};
use provekit_backend_bn254::{
    Bn254Field, FieldElement, NoirElement, NoirProver, Prove, ProvekitProof, Verifier, Verify,
};
use provekit_common::{
    utils::next_power_of_two, whir_protocol_params, HashConfig, WhirR1CSScheme,
    WitnessCommitmentMode, MIN_WHIR_NUM_VARIABLES,
};
use serde_json::{json, Value};
use whir::{
    algebra::embedding::Identity,
    protocols::{
        params::{
            DecodingRegime, FoldingFactor, KneeWeight, PowBudget, RateSchedule, SecuritySpec,
            TuningSpec,
        },
        whir::Config as BlindingConfig,
        zook::ProtocolConfig as ZookConfig,
    },
};

#[cfg(not(target_arch = "wasm32"))]
pub mod native;
/// The contract entry point (native): prepare (cached), witness, prove,
/// verify; returns the JSON report.
#[cfg(not(target_arch = "wasm32"))]
pub use native::prove_report;
#[cfg(all(target_arch = "wasm32", feature = "wasm"))]
mod wasm;

/// Upstream revisions this crate is pinned to.
pub const PROVEKIT_REV: &str = "893f6d5866d52124e12c4a90a71c0f4d625f083b";
pub const NOIR_REV: &str = "v1.0.0-beta.26";
pub const WHIR_REV: &str = "d2b16529d0a4fad4f53d088281e9062898d35f5b";

/// Merkle commitments, Fiat–Shamir sponge, public-input binding and grinding
/// all use Keccak (ProveKit's default is Skyscraper).
pub const HASH: HashConfig = HashConfig::Keccak;

/// Witness commitment mode: hiding (ProveKit's default).
pub const WITNESS_MODE: WitnessCommitmentMode = WitnessCommitmentMode::ZeroKnowledge;

/// ProveKit's own constants (provekit/common/src/whir_r1cs.rs:79-94): 10 PoW
/// bits per slot, rate 1/4, folding factor 3, blinding-domain floor 2^6.
const POW_BITS: u32 = 10;
const STARTING_LOG_INV_RATE: u32 = 2;
const FOLDING_FACTOR: usize = 3;
const MIN_BLINDING_NUM_VARIABLES: usize = 2 * FOLDING_FACTOR;

/// Name of the Noir package for `n`.
pub fn package_name(n: usize) -> String {
    format!("keccak_x{n}")
}

/// ABI inputs of `keccak_x{n}` from the shared reference witness.
///
/// `msgs[i]` is lanes 0..15 of node i's input state as 32 u32 halves
/// (lo, hi, ...); `sel[i-1]` the one-hot child position of node i; `root` the
/// public digest as four u64 lanes.
pub fn input_map(inst: &keccak_xn::Instance) -> InputMap {
    let fe = |v: u64| InputValue::Field(NoirElement::from(u128::from(v)));
    let msgs = inst
        .inputs
        .iter()
        .map(|s| {
            InputValue::Vec(
                s[..keccak_xn::MSG_LANES]
                    .iter()
                    .flat_map(|&lane| [fe(lane & 0xffff_ffff), fe(lane >> 32)])
                    .collect(),
            )
        })
        .collect();
    let sel = inst.positions[1..]
        .iter()
        .map(|&p| InputValue::Vec((0..4).map(|q| fe(u64::from(q == p))).collect()))
        .collect();
    let root = inst.root.iter().map(|&l| fe(l)).collect();
    InputMap::from([
        ("msgs".to_string(), InputValue::Vec(msgs)),
        ("sel".to_string(), InputValue::Vec(sel)),
        ("root".to_string(), InputValue::Vec(root)),
    ])
}

/// `Prover.toml` for `nargo execute` / `provekit-cli prove`, same inputs as
/// [`input_map`].
pub fn prover_toml(inst: &keccak_xn::Instance) -> String {
    let mut out = String::from("# keccak-xN reference witness, keccak_xn::DEFAULT_SEED\n");
    out.push_str(&format!(
        "root = [{}]\n",
        inst.root.iter().map(|l| format!("\"{l}\"")).collect::<Vec<_>>().join(", ")
    ));
    out.push_str("sel = [\n");
    for &p in &inst.positions[1..] {
        let row: Vec<_> = (0..4).map(|q| (q == p).to_string()).collect();
        out.push_str(&format!("  [{}],\n", row.join(", ")));
    }
    out.push_str("]\nmsgs = [\n");
    for s in &inst.inputs {
        let row: Vec<_> = s[..keccak_xn::MSG_LANES]
            .iter()
            .flat_map(|&lane| [lane & 0xffff_ffff, lane >> 32])
            .map(|h| format!("\"{h}\""))
            .collect();
        out.push_str(&format!("  [{}],\n", row.join(", ")));
    }
    out.push_str("]\n");
    out
}

/// Rebuild the two WHIR configurations of `scheme` for a security target in
/// bits, mirroring `WhirR1CSScheme::new_witness_config_for_size` and
/// `new_blinding_config_for_size` (provekit/common/src/whir_r1cs.rs:325-362),
/// which hard-code 128 bits. Everything else (Johnson regime, 10 PoW bits per
/// slot, rate 1/4, folding 3, hiding mode, adaptive rate schedule) is kept.
pub fn set_security_bits(scheme: &mut WhirR1CSScheme<Bn254Field>, bits: u32) -> Result<()> {
    provekit_backend_bn254::register();
    let hash_id = scheme.hash_config.engine_id();
    let mode = scheme.whir_witness.security().mode;
    let nv = scheme.m.max(MIN_WHIR_NUM_VARIABLES);
    let security = SecuritySpec {
        mode,
        decoding_regime: DecodingRegime::Johnson,
        target_security_bits: bits,
        pow_budget: PowBudget::per_slot(POW_BITS),
        hash_id,
    };
    let tuning = TuningSpec {
        vector_size: 1 << nv,
        starting_log_inv_rate: STARTING_LOG_INV_RATE,
        folding_factor: FoldingFactor::ConstantFromSecondRound {
            initial: FOLDING_FACTOR,
            rest: FOLDING_FACTOR,
        },
        rate_schedule: RateSchedule::Adaptive {
            knee_weight: KneeWeight::DEFAULT,
        },
    };
    let witness = ZookConfig::<Identity<FieldElement>>::derive(security, tuning)
        .map_err(|e| anyhow!("zook config at {bits} bits: {e}"))?;
    witness
        .validate()
        .map_err(|e| anyhow!("zook config at {bits} bits fails validation: {e}"))?;
    let nv_blind = next_power_of_two(4 * scheme.m_0).max(MIN_BLINDING_NUM_VARIABLES);
    let mut params = whir_protocol_params(hash_id, 1);
    params.security_level = bits as usize;
    let blinding = BlindingConfig::<Identity<FieldElement>>::new(1 << nv_blind, &params);
    scheme.whir_witness = witness;
    scheme.whir_blinding = blinding;
    scheme.validate_joint_opening()?;
    Ok(())
}

/// `ZookConfig::derive` from a configuration's own security and tuning specs
/// (what WHIR's joint-opening check recomputes before proving or verifying).
pub fn derive_like(
    c: &ZookConfig<Identity<FieldElement>>,
) -> Result<ZookConfig<Identity<FieldElement>>> {
    provekit_backend_bn254::register();
    ZookConfig::derive(c.security().clone(), c.tuning().clone()).map_err(|e| anyhow!("derive: {e}"))
}

/// Header of a stored key: magic, then the 16-hex-digit source tag.
pub const MAGIC: &[u8; 4] = b"pkxn";

/// Split a stored key file into (source tag, payload).
pub fn split_key(bytes: &[u8]) -> Result<(&str, &[u8])> {
    ensure!(bytes.len() > 20 && &bytes[..4] == MAGIC, "not a keccak-xN key");
    Ok((std::str::from_utf8(&bytes[4..20])?, &bytes[20..]))
}

/// Key payload as stored in `keys/`: postcard of the [`NoirProver`],
/// zstd-compressed.
pub fn decode_key(bytes: &[u8]) -> Result<NoirProver> {
    use std::io::Read;
    let mut raw = Vec::new();
    ruzstd::decoding::StreamingDecoder::new(bytes)
        .map_err(|e| anyhow!("zstd header: {e}"))?
        .read_to_end(&mut raw)
        .context("zstd decode")?;
    postcard::from_bytes(&raw).context("postcard decode of prover key")
}

/// Verifier for a prover key (the R1CS, WHIR scheme and ABI are shared).
pub fn verifier_from(p: NoirProver) -> Verifier {
    Verifier {
        hash_config: p.hash_config,
        abi: p.witness_generator.abi().clone(),
        r1cs: p.r1cs,
        whir_for_witness: Some(p.whir_for_witness),
        spark_setup: None,
        mavros_digest: None,
    }
}

/// Decode a stored key and apply the security profile (100 or 128 bits).
pub fn load_key(bytes: &[u8], profile: u32) -> Result<NoirProver> {
    Ok(load_key_ex(bytes, profile)?.0)
}

/// [`load_key`], also saying whether the WHIR configurations were derived in
/// this runtime rather than taken from the key.
///
/// The key's configurations were derived natively at `prepare`. Before each
/// joint opening WHIR derives them again from their own specs and requires an
/// exact match (provekit/common/src/whir_r1cs.rs:213-240, whir
/// src/protocols/params/joint.rs:32-36). The derivation depends on the
/// registered NTT engine (see `provekit_ntt` in Cargo.toml), so a runtime that
/// derives something else derives its own here instead of failing; the report
/// records it. Profile 100 is always derived here.
pub fn load_key_ex(bytes: &[u8], profile: u32) -> Result<(NoirProver, bool)> {
    ensure!(profile == 100 || profile == 128, "profile must be 100 or 128");
    provekit_backend_bn254::register();
    let mut p = decode_key(bytes)?;
    if profile != 128 || p.whir_for_witness.validate_joint_opening().is_err() {
        set_security_bits(&mut p.whir_for_witness, profile)?;
        return Ok((p, true));
    }
    Ok((p, false))
}

/// Solve the ACIR witness (Noir's ACVM, including its Brillig hints).
pub fn solve_acir(p: &NoirProver, inputs: &InputMap) -> Result<WitnessMap<NoirElement>> {
    let initial = p
        .witness_generator
        .abi()
        .encode(inputs, None)
        .map_err(|e| anyhow!("ABI encode: {e}"))?;
    ensure!(p.program.functions.len() == 1, "expected a single ACIR function");
    let circuit = &p.program.functions[0];
    let solver = Bn254BlackBoxSolver;
    let mut acvm = ACVM::new(
        &solver,
        &circuit.opcodes,
        initial,
        &p.program.unconstrained_functions,
        &circuit.assert_messages,
    );
    match acvm.solve() {
        ACVMStatus::Solved => Ok(acvm.finalize()),
        ACVMStatus::Failure(e) => bail!("ACVM: {e}"),
        ACVMStatus::RequiresForeignCall(c) => bail!("unexpected foreign call {}", c.function),
        ACVMStatus::RequiresAcirCall(_) => bail!("unexpected ACIR call"),
        ACVMStatus::InProgress => bail!("ACVM stopped in progress"),
    }
}

/// Facts about a prover key that do not depend on the run.
#[derive(Clone, Debug)]
pub struct KeyFacts {
    pub constraints: usize,
    pub witnesses: usize,
    pub w1_size: usize,
    pub num_challenges: usize,
    pub m: usize,
    pub m_0: usize,
    pub committed: Vec<(String, usize)>,
    pub soundness: Value,
}

impl KeyFacts {
    pub fn of(p: &NoirProver) -> Self {
        let s = &p.whir_for_witness;
        let constraints = p.r1cs.num_constraints();
        let witnesses = p.r1cs.num_witnesses();
        let stages = if s.num_challenges > 0 { 2 } else { 1 };
        // Committed message per witness stage: 2^m coefficients, as `num_messages`
        // interleaved polynomials, each with `mask_length` random coefficients in
        // hiding mode (whir src/protocols/irs_commit.rs:320-333).
        let (msgs, masked_len, mask_len) = match s.whir_witness.first_round() {
            Some(r) => {
                let src = r.code_switch().source();
                (src.num_messages(), src.masked_message_length(), src.mask_length())
            }
            None => (1, 1 << s.m, 0),
        };
        let mut committed = Vec::new();
        let w2 = witnesses - s.w1_size;
        committed.push((
            format!("w1: {} witnesses padded to 2^{}", s.w1_size, s.m),
            1usize << s.m,
        ));
        if stages == 2 {
            committed.push((
                format!("w2 (after lookup challenges): {w2} witnesses padded to 2^{}", s.m),
                1usize << s.m,
            ));
        }
        committed.push((
            format!("hiding masks: {msgs} interleaved polys x {mask_len} per stage"),
            stages * msgs * mask_len,
        ));
        debug_assert_eq!(msgs * masked_len, (1 << s.m) + msgs * mask_len);
        committed.push((
            format!(
                "Spartan blinding g: 4*m_0 = {} coefficients padded to 2^{}",
                4 * s.m_0,
                s.whir_blinding.initial_num_variables()
            ),
            1usize << s.whir_blinding.initial_num_variables(),
        ));
        let z = &s.whir_witness;
        let soundness = json!({
            "target_bits_per_round": z.security().target_security_bits,
            "witness_pcs_analytic_bits_min": f64::from(z.analytic_bits()),
            "witness_pcs_privacy_error_bits": f64::from(z.privacy_error_bits()),
            "witness_pcs_rounds": z.num_rounds(),
            "pow_bits_per_slot_max": POW_BITS,
            "blinding_pcs_security_level": s.whir_blinding.security_level(s.whir_blinding.initial_committer.num_vectors(), 1),
            "witness_domain_log2": s.m,
            "constraint_domain_log2": s.m_0,
            "rate": format!("1/{}", 1 << STARTING_LOG_INV_RATE),
        });
        Self {
            constraints,
            witnesses,
            w1_size: s.w1_size,
            num_challenges: s.num_challenges,
            m: s.m,
            m_0: s.m_0,
            committed,
            soundness,
        }
    }
}

/// Result of one prove + verify.
pub struct Run {
    pub facts: KeyFacts,
    /// WHIR configurations derived in this runtime instead of read from the key.
    pub config_derived_in_runtime: bool,
    pub proof: ProvekitProof<Bn254Field>,
    pub verified: Result<()>,
    pub load_key_ms: f64,
    pub witness_ms: f64,
    pub prove_ms: f64,
    pub verify_ms: f64,
}

/// Load the key, solve the witness, prove, then verify. The verifier is
/// decoded from the key again after proving so that the prover's copy of the
/// R1CS is freed first (`prove_with_witness` consumes it). `now()` is a
/// millisecond clock.
pub fn run_with_key(key: &[u8], n: usize, profile: u32, now: &dyn Fn() -> f64) -> Result<Run> {
    let inst = keccak_xn::generate(n, keccak_xn::DEFAULT_SEED);
    let t0 = now();
    let (prover, config_derived_in_runtime) = load_key_ex(key, profile)?;
    ensure!(
        prover.witness_generator.abi().parameters.len() == 3,
        "unexpected circuit ABI"
    );
    let facts = KeyFacts::of(&prover);
    let t1 = now();
    let inputs = input_map(&inst);
    let witness = solve_acir(&prover, &inputs)?;
    let t2 = now();
    let proof = prover.prove_with_witness(witness).context("prove")?;
    let t3 = now();
    let verifier_key = load_key(key, profile)?;
    let t4 = now();
    let mut verifier = verifier_from(verifier_key);
    let verified = verifier.verify(&proof);
    let t5 = now();
    Ok(Run {
        facts,
        config_derived_in_runtime,
        proof,
        verified,
        load_key_ms: (t1 - t0) + (t4 - t3),
        witness_ms: t2 - t1,
        prove_ms: t3 - t2,
        verify_ms: t5 - t4,
    })
}

/// Prove only (for cross-verification between targets): postcard bytes of
/// the [`ProvekitProof`].
pub fn prove_to_bytes(key: &[u8], n: usize, profile: u32) -> Result<Vec<u8>> {
    let inst = keccak_xn::generate(n, keccak_xn::DEFAULT_SEED);
    let prover = load_key(key, profile)?;
    let witness = solve_acir(&prover, &input_map(&inst))?;
    let proof = prover.prove_with_witness(witness).context("prove")?;
    postcard::to_allocvec(&proof).context("postcard encode of proof")
}

/// Verify postcard proof bytes against a key (for cross-verification).
pub fn verify_bytes(key: &[u8], profile: u32, proof: &[u8]) -> Result<()> {
    let proof: ProvekitProof<Bn254Field> =
        postcard::from_bytes(proof).context("postcard decode of proof")?;
    verifier_from(load_key(key, profile)?).verify(&proof)
}

/// Size of the proof alone: the WHIR transcript (`narg_string`) and prover
/// hints, without public inputs or file framing.
pub fn proof_bytes(proof: &ProvekitProof<Bn254Field>) -> usize {
    proof.whir_r1cs_proof.narg_string.len() + proof.whir_r1cs_proof.hints.len()
}

/// Assemble the contract JSON report.
#[allow(clippy::too_many_arguments)]
pub fn report(
    n: usize,
    profile: u32,
    run: &Run,
    threads: usize,
    extra_timings: &[(&str, f64)],
    extra: Value,
) -> String {
    let facts = &run.facts;
    let committed: u64 = facts.committed.iter().map(|(_, v)| *v as u64).sum();
    let breakdown: serde_json::Map<String, Value> = facts
        .committed
        .iter()
        .map(|(k, v)| (k.clone(), json!(v)))
        .collect();
    let mut timings = serde_json::Map::new();
    timings.insert("witness".into(), json!(run.witness_ms));
    timings.insert("prove".into(), json!(run.prove_ms));
    timings.insert("verify".into(), json!(run.verify_ms));
    timings.insert("load_key".into(), json!(run.load_key_ms));
    for (k, v) in extra_timings {
        timings.insert((*k).into(), json!(v));
    }
    let verified = run.verified.is_ok();
    let mut r = json!({
        "approach": "provekit-noir-r1cs-spartan-whir",
        "variant": "bn254-noir-u32lanes-logup-zook-keccak",
        "n": n,
        "profile": profile,
        "field": "BN254 scalar field (prime field only)",
        "field_bits": 254,
        "extension_degree": 1,
        "pcs": "WHIR (zook, hiding), Keccak-256 Merkle, rate 1/4, folding 3, Johnson regime",
        "constraints": facts.constraints,
        "witness_variables": facts.witnesses,
        "columns": null,
        "rows": null,
        "committed_elements": committed,
        "committed_breakdown": breakdown,
        "proof_bytes": proof_bytes(&run.proof),
        "zk": false,
        "zk_mechanism": "partial: hiding witness commitment (whir zook ZeroKnowledge mode, \
            masked IRS codewords) and Spartan sumcheck masked by a committed blinding \
            polynomial g; but the claimed evaluations Az(r), Bz(r), Cz(r) (and the public-input \
            and lookup-challenge evaluations) are sent in the clear, which upstream itself says \
            is not full-proof ZK (provekit/common/src/whir_r1cs.rs:141-149)",
        "soundness": {
            "regime": "Johnson",
            "proven_bits": profile,
            "conjectures": [],
            "notes": format!(
                "Per-round target {profile} bits = analytic error + PoW (<= {POW_BITS} bits per \
                 slot), Johnson regime with BCSS25 proximity gaps (whir params/regime.rs:102-135). \
                 ProveKit hard-codes 128 (common/src/whir_r1cs.rs:76); profile 100 rebuilds the same \
                 configs at 100 bits. Keccak-256 Merkle (256-bit digests) and Keccak duplex \
                 Fiat-Shamir; per-round numbers, no union over rounds or hash-query budget applied."
            ),
            "details": facts.soundness,
            "whir_config_derived_in_runtime": run.config_derived_in_runtime,
        },
        "workload": {"C1": true, "C2": true, "C3": true, "C4": true, "C5": true},
        "verified": verified,
        "timings_ms": timings,
        "threads": threads,
        "r1cs": {
            "w1_size": facts.w1_size,
            "w2_size": facts.witnesses - facts.w1_size,
            "num_lookup_challenges": facts.num_challenges,
            "witness_domain_log2": facts.m,
            "constraint_domain_log2": facts.m_0,
        },
        "upstream": {"provekit": PROVEKIT_REV, "noir": NOIR_REV, "whir": WHIR_REV, "hash": HASH.name()},
    });
    if let Err(e) = &run.verified {
        r["verify_error"] = json!(format!("{e:#}"));
    }
    if let (Value::Object(r), Value::Object(e)) = (&mut r, extra) {
        r.extend(e);
    }
    r.to_string()
}
