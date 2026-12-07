//! keccak-xN proved with ethereum/spartan-whir (Spartan over KoalaBear, WHIR
//! witness commitment), on our own bit-level Keccak R1CS (`circuit`).
//!
//! spartan-whir is used only through its public API. At the pinned revision its
//! `KeccakEngine` has no polynomial-commitment implementation (the WHIR PCS is
//! implemented for the Poseidon2 and Poseidon1 engines only, and the
//! `NoZkPcs` capability trait is sealed), so proofs here use the Poseidon2
//! engine for Merkle commitments and Fiat-Shamir.

pub mod circuit;
#[cfg(feature = "wasm")]
pub mod wasm;

use keccak_xn::DEFAULT_SEED;
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing};
use p3_whir::parameters::{
    FoldingFactor, ProtocolParameters, SecurityAssumption, WhirConfig as P3WhirConfig,
};
use serde_json::{json, Value};
use spartan_whir::{
    engine::{PoseidonChallenger, F},
    recommended_octic_whir_params, recommended_octic_zk_whir_params,
    recommended_quintic_whir_params, recommended_quintic_zk_whir_params, InvalidConfigReason,
    MatrixClosingMode, OcticBinExtension, PoseidonProvingKey, PoseidonSetupConfig,
    PoseidonZkProvingKey, PoseidonZkSetupConfig, QuarticBinExtension, QuinticExtension,
    R1csShape, R1csWitness, SecurityConfig, SoundnessAssumption, SparseMatEntry, SparseMatrix,
    SpartanWhirError, WhirFoldingSchedule, WhirParams, DEFAULT_ZK_ELL,
    DEFAULT_ZK_MASK_LOG_INV_RATE, MAX_SECURITY_BITS,
};
use web_time::Instant;

pub const SPARTAN_WHIR_REV: &str = "14d6da4211eda59e65cfd0af5e2dcd89d523edc3";
pub const PLONKY3_FORK_REV: &str = "458ef546a251ab4d9d73c453d24a414334786ca0";

/// Default WHIR grinding budget per phase (bits). It also sets how many
/// query bits grinding replaces: queries cover `lambda - pow_bits`.
pub const DEFAULT_POW_BITS: u32 = 16;

/// Default WHIR schedule (starting log inverse rate 2, fold 6 then 4, first
/// domain reduction 4). Chosen for proof size: about 5x smaller proofs than
/// upstream's recommended rate-1/2, fold-8 schedule for ~1.5x the
/// single-threaded proving time (setup time is unchanged).
pub const COMPACT_WHIR: (usize, usize, usize, usize) = (2, 6, 4, 4);

#[derive(Clone, Debug)]
pub struct Options {
    /// Extension degree: 4 (quartic), 5 (quintic) or 8 (octic).
    pub ext: u32,
    /// Full zero knowledge (upstream's hiding WHIR + masked sumchecks).
    pub zk: bool,
    /// WHIR grinding budget; `None` picks `DEFAULT_POW_BITS`, raised to what
    /// the folding steps need.
    pub pow_bits: Option<u32>,
    /// Override the requested security bits (default: the profile).
    pub security_bits: Option<u32>,
    /// WHIR schedule: `None` for upstream's recommended parameters, or
    /// (starting log inverse rate, first folding factor, later folding factor,
    /// first-round domain reduction). For full ZK the schedule is applied on
    /// top of upstream's ZK parameters.
    pub whir_schedule: Option<(usize, usize, usize, usize)>,
}

impl Options {
    pub fn for_profile(_profile: u32) -> Self {
        Self {
            ext: 5,
            zk: false,
            pow_bits: None,
            security_bits: None,
            whir_schedule: Some(COMPACT_WHIR),
        }
    }
}

pub fn prove_report(n: usize, profile: u32) -> String {
    prove_report_with(n, profile, &Options::for_profile(profile))
}

fn ms(t: Instant) -> f64 {
    (t.elapsed().as_secs_f64() * 1e6).round() / 1e3
}

pub fn prove_report_with(n: usize, profile: u32, opts: &Options) -> String {
    match run(n, profile, opts) {
        Ok(v) => v.to_string(),
        Err(e) => json!({
            "approach": "spartan-whir-r1cs",
            "n": n,
            "profile": profile,
            "error": e,
            "verified": false,
        })
        .to_string(),
    }
}

struct Built {
    shape: R1csShape<F>,
    w: Vec<F>,
    io: Vec<F>,
    stats: [circuit::CatStats; circuit::CATS.len()],
    witness_ms: f64,
    r1cs_ms: f64,
}

fn build(n: usize) -> Built {
    // Witness alone (what a prover with a cached key would run).
    let t = Instant::now();
    let inst = keccak_xn::generate(n, DEFAULT_SEED);
    let wit = circuit::build_keccak_xn(&inst, false, false);
    let witness_ms = ms(t);
    drop(wit);
    // Relation and witness together (the key needs the relation).
    let t = Instant::now();
    let bld = circuit::build_keccak_xn(&inst, true, false);
    let (shape, w, io, stats) = bld.into_shape();
    let r1cs_ms = ms(t);
    Built { shape, w, io, stats, witness_ms, r1cs_ms }
}

fn r1cs_json(b: &Built, n: usize) -> Value {
    let mut per_perm = serde_json::Map::new();
    let mut wiring = serde_json::Map::new();
    let (mut pc, mut pv, mut pn) = (0, 0, 0);
    for (i, (cat, label)) in circuit::CATS.iter().enumerate() {
        let s = b.stats[i];
        let wiring_cat = matches!(
            cat,
            circuit::Cat::Selector | circuit::Cat::Chaining | circuit::Cat::Root
        );
        if wiring_cat {
            wiring.insert(
                label.to_string(),
                json!({"constraints": s.constraints, "variables": s.vars, "nnz": s.nnz}),
            );
        } else {
            assert_eq!(s.constraints % n, 0);
            pc += s.constraints / n;
            pv += s.vars / n;
            pn += s.nnz / n;
            per_perm.insert(
                label.to_string(),
                json!({"constraints": s.constraints / n, "variables": s.vars / n, "nnz": s.nnz / n}),
            );
        }
    }
    json!({
        "per_permutation_total": {"constraints": pc, "variables": pv, "nnz": pn},
        "per_permutation": per_perm,
        "wiring_total_for_n": wiring,
        "nnz_total": b.shape.a.nnz() + b.shape.b.nnz() + b.shape.c.nnz(),
        "public_inputs": b.shape.num_io,
        "notes": "rho, pi, iota and the padding/capacity constants (C2) cost no constraints or variables: rewiring and constants inside linear combinations",
    })
}

fn security(bits: u32) -> SecurityConfig {
    SecurityConfig {
        security_level_bits: bits,
        merkle_security_bits: bits,
        soundness_assumption: SoundnessAssumption::JohnsonBound,
    }
}

/// Concrete WHIR folding factors before the final direct send.
fn folding_factor(p: &WhirParams) -> FoldingFactor {
    match p.effective_folding_schedule() {
        WhirFoldingSchedule::Constant(k) => FoldingFactor::Constant(k),
        WhirFoldingSchedule::ConstantFromSecondRound { first, rest } => {
            FoldingFactor::ConstantFromSecondRound(first, rest)
        }
        WhirFoldingSchedule::PerRound(v) => FoldingFactor::PerRound(v),
    }
}

/// Log inverse rate of each codeword committed after a WHIR round: folding by
/// `k` variables while the domain shrinks by `2^r` multiplies the inverse rate
/// by `2^(k - r)`; the first round shrinks by `rs_domain_initial_reduction_factor`.
fn round_rates(nv: usize, p: &WhirParams) -> Result<Vec<usize>, String> {
    let folds = folding_factor(p).compute_folding_schedule(nv).map_err(|e| e.to_string())?;
    let mut rate = p.starting_log_inv_rate;
    let mut out = Vec::new();
    for (round, &k) in folds.iter().take(folds.len() - 1).enumerate() {
        let shrink = if round == 0 { p.rs_domain_initial_reduction_factor } else { 1 };
        rate = rate + k - shrink;
        out.push(rate);
    }
    Ok(out)
}

fn base_whir_params(ext: u32, nv: usize, zk: bool) -> WhirParams {
    match (ext, zk) {
        (5, false) => recommended_quintic_whir_params(nv),
        (5, true) => recommended_quintic_zk_whir_params(nv),
        (_, false) => recommended_octic_whir_params(nv),
        (_, true) => recommended_octic_zk_whir_params(nv),
    }
}

fn plain_whir_params(
    ext: u32,
    nv: usize,
    pow_bits: u32,
    schedule: Option<(usize, usize, usize, usize)>,
) -> Result<WhirParams, String> {
    scheduled_whir_params(ext, nv, false, pow_bits, schedule)
}

fn scheduled_whir_params(
    ext: u32,
    nv: usize,
    zk: bool,
    pow_bits: u32,
    schedule: Option<(usize, usize, usize, usize)>,
) -> Result<WhirParams, String> {
    let mut p = base_whir_params(ext, nv, zk);
    if let Some((rate, first, rest, reduction)) = schedule {
        p.starting_log_inv_rate = rate;
        p.folding_factor = first;
        p.folding_schedule = Some(WhirFoldingSchedule::ConstantFromSecondRound { first, rest });
        p.rs_domain_initial_reduction_factor = reduction;
        p.round_log_inv_rates.clear();
    }
    p.pow_bits = pow_bits;
    if p.round_log_inv_rates.is_empty() {
        p.round_log_inv_rates = round_rates(nv, &p)?;
    }
    Ok(p)
}

/// p3-whir's derived configuration (queries, OOD samples, grinding) for the
/// parameters spartan-whir hands it.
fn whir_derived<Ext>(nv: usize, p: &WhirParams, lambda: usize) -> Result<Value, String>
where
    Ext: p3_field::ExtensionField<F> + p3_field::TwoAdicField,
{
    let params = ProtocolParameters {
        starting_log_inv_rate: p.starting_log_inv_rate,
        round_log_inv_rates: p.round_log_inv_rates.clone(),
        folding_factor: folding_factor(p),
        soundness_type: SecurityAssumption::JohnsonBound,
        security_level: lambda,
        pow_bits: p.pow_bits as usize,
    };
    let c = P3WhirConfig::<Ext, F, PoseidonChallenger>::new(nv, params).map_err(|e| e.to_string())?;
    let rounds: Vec<Value> = c
        .round_parameters
        .iter()
        .map(|r| {
            json!({
                "num_variables": r.num_variables, "folding_factor": r.folding_factor,
                "domain_log2": r.domain_size.ilog2(), "queries": r.num_queries,
                "ood_samples": r.ood_samples, "query_pow_bits": r.pow_bits,
                "folding_pow_bits": r.folding_pow_bits, "next_log_inv_rate": r.log_inv_rate,
            })
        })
        .collect();
    let total_queries: usize =
        c.round_parameters.iter().map(|r| r.num_queries).sum::<usize>() + c.final_queries;
    Ok(json!({
        "whir_security_level": lambda,
        "field_bits_extension": Ext::bits(),
        "folding_schedule": c.folding_schedule,
        "starting_log_inv_rate": p.starting_log_inv_rate,
        "rs_domain_initial_reduction_factor": p.rs_domain_initial_reduction_factor,
        "commitment_ood_samples": c.commitment_ood_samples,
        "starting_folding_pow_bits": c.starting_folding_pow_bits,
        "rounds": rounds,
        "final_queries": c.final_queries,
        "final_pow_bits": c.final_pow_bits,
        "final_folding_pow_bits": c.final_folding_pow_bits,
        "final_sumcheck_rounds": c.final_sumcheck_rounds,
        "max_pow_bits": c.max_pow_bits(),
        "pow_budget": p.pow_bits,
        "total_queries": total_queries,
    }))
}

/// Largest folding grinding the derived configuration needs (independent of
/// the budget).
fn required_folding_pow<Ext>(nv: usize, p: &WhirParams, lambda: usize) -> Result<u32, String>
where
    Ext: p3_field::ExtensionField<F> + p3_field::TwoAdicField,
{
    let mut q = p.clone();
    q.pow_bits = 64;
    let d = whir_derived::<Ext>(nv, &q, lambda)?;
    let mut m = d["starting_folding_pow_bits"].as_u64().unwrap();
    m = m.max(d["final_folding_pow_bits"].as_u64().unwrap());
    for r in d["rounds"].as_array().unwrap() {
        m = m.max(r["folding_pow_bits"].as_u64().unwrap());
    }
    Ok(m as u32)
}

/// A relation with the same dimensions as `shape` and a single entry, so
/// setup-time parameter and budget checks run without the cost of the real one.
fn probe_shape(shape: &R1csShape<F>) -> R1csShape<F> {
    let one = |num_rows, num_cols| SparseMatrix {
        num_rows,
        num_cols,
        entries: vec![SparseMatEntry { row: 0, col: 0, val: F::ONE }],
    };
    let cols = shape.num_vars + 1 + shape.num_io;
    R1csShape {
        num_cons: shape.num_cons,
        num_vars: shape.num_vars,
        num_io: shape.num_io,
        a: one(shape.num_cons, cols),
        b: one(shape.num_cons, cols),
        c: one(shape.num_cons, cols),
    }
}

/// Security selection, with evidence of what the library allows.
struct SecurityChoice {
    requested: u32,
    used: u32,
    notes: Vec<String>,
    whir_component_bits: u32,
    merkle_component_bits: u32,
}

macro_rules! plain_run {
    ($ext:ty, $b:expr, $n:expr, $profile:expr, $opts:expr) => {{
        let b: Built = $b;
        let opts: &Options = $opts;
        let nv = b.shape.num_vars.next_power_of_two().ilog2() as usize;
        let profile_bits: u32 = opts.security_bits.unwrap_or(if $profile >= 128 { 128 } else { 100 });
        let mut notes = Vec::new();
        let mut req = profile_bits;
        if let Err(e) = security(req).validate() {
            notes.push(format!(
                "requested {req} bits rejected by SecurityConfig::validate: {e} (MAX_SECURITY_BITS = {MAX_SECURITY_BITS})"
            ));
            req = MAX_SECURITY_BITS;
        }
        // Probe setup: find the attainable target and the component targets.
        let probe = probe_shape(&b.shape);
        let mut probe_params = plain_whir_params(opts.ext, nv, 64, opts.whir_schedule)?;
        let (whir_bits, merkle_bits) = loop {
            let cfg = PoseidonSetupConfig {
                matrix_closing: MatrixClosingMode::DirectSparse,
                security: security(req),
                whir_params: probe_params.clone(),
                spark_whir_params: None,
            };
            match PoseidonProvingKey::<$ext>::setup(probe.clone(), cfg) {
                Ok((pk, _)) => break (pk.pcs_config.security.security_level_bits, pk.pcs_config.security.merkle_security_bits),
                Err(SpartanWhirError::InvalidConfig(InvalidConfigReason::ComposedSecurityUnavailable {
                    requested_bits, attainable_bits, dominant_component,
                })) => {
                    notes.push(format!(
                        "requested {requested_bits} bits: ComposedSecurityUnavailable, attainable {attainable_bits} (limited by {dominant_component:?})"
                    ));
                    if attainable_bits >= req { return Err("no progress in security search".to_string()); }
                    req = attainable_bits;
                }
                Err(e) => return Err(format!("probe setup failed: {e}")),
            }
            probe_params.pow_bits = 64;
        };
        let sec = SecurityChoice { requested: profile_bits, used: req, notes, whir_component_bits: whir_bits, merkle_component_bits: merkle_bits };
        let need = required_folding_pow::<$ext>(nv, &probe_params, whir_bits as usize)?;
        let pow = opts.pow_bits.unwrap_or(DEFAULT_POW_BITS).max(need);
        // Plonky3's grinding challenger needs 2^bits < p (KoalaBear: at most 30).
        if pow > 30 {
            return Err(format!(
                "WHIR at {whir_bits} bits needs {need}-bit folding grinding with this extension; KoalaBear grinding is limited to 30 bits"
            ));
        }
        let whir = plain_whir_params(opts.ext, nv, pow, opts.whir_schedule)?;
        let derived = whir_derived::<$ext>(nv, &whir, whir_bits as usize)?;

        let cfg = PoseidonSetupConfig {
            matrix_closing: MatrixClosingMode::DirectSparse,
            security: security(sec.used),
            whir_params: whir.clone(),
            spark_whir_params: None,
        };
        let num_cons = b.shape.num_cons;
        let num_vars = b.shape.num_vars;
        let r1cs = r1cs_json(&b, $n);
        let Built { shape, w, io, witness_ms, r1cs_ms, .. } = b;
        let t = Instant::now();
        let (pk, vk) = PoseidonProvingKey::<$ext>::setup(shape, cfg).map_err(|e| format!("setup: {e}"))?;
        let setup_ms = ms(t);
        let t = Instant::now();
        let proof = pk.prove(R1csWitness { w }, io.clone()).map_err(|e| format!("prove: {e}"))?;
        let prove_ms = ms(t);
        let t = Instant::now();
        let verified = vk.verify(&io, &proof).is_ok();
        let verify_ms = ms(t);
        let proof_bytes = bincode::serialize(&proof.proof).map_err(|e| e.to_string())?.len()
            + bincode::serialize(&proof.instance.witness_commitment).map_err(|e| e.to_string())?.len();
        let with_public = bincode::serialize(&proof).map_err(|e| e.to_string())?.len();
        let breakdown = match &proof.proof {
            spartan_whir::SpartanProofKind::Direct(p) => {
                let wp = &p.pcs_proof;
                let rounds: Vec<Value> = wp
                    .rounds
                    .iter()
                    .map(|r| json!({
                        "commitment": bs(&r.commitment), "ood_answers": bs(&r.ood_answers),
                        "query_openings": bs(&r.openings), "sumcheck": bs(&r.sumcheck),
                    }))
                    .collect();
                json!({
                    "witness_commitment": bs(&proof.instance.witness_commitment),
                    "spartan_outer_sumcheck": bs(&p.outer_sumcheck),
                    "spartan_outer_claims": bs(&p.outer_claims),
                    "spartan_inner_sumcheck": bs(&p.inner_sumcheck),
                    "spartan_witness_eval": bs(&p.witness_eval),
                    "whir_initial_ood_answers": bs(&wp.initial_ood_answers),
                    "whir_initial_sumcheck": bs(&wp.initial_sumcheck),
                    "whir_rounds": rounds,
                    "whir_final_poly": bs(&wp.final_poly),
                    "whir_final_query_openings": bs(&wp.final_openings),
                    "whir_final_sumcheck": bs(&wp.final_sumcheck),
                })
            }
            _ => Value::Null,
        };
        drop(pk);
        Ok::<_, String>(Report {
            ext_degree: <$ext as BasedVectorSpace<F>>::DIMENSION as u32,
            ext_bits: <$ext as Field>::bits() as u32,
            zk: false,
            nv,
            num_cons,
            num_vars,
            r1cs,
            committed: 1usize << nv,
            proof_bytes,
            proof_bytes_with_public_inputs: with_public,
            verified,
            witness_ms,
            r1cs_ms,
            setup_ms,
            prove_ms,
            verify_ms,
            sec,
            whir: derived,
            breakdown,
        })
    }};
}

macro_rules! zk_run {
    ($ext:ty, $b:expr, $n:expr, $profile:expr, $opts:expr) => {{
        let b: Built = $b;
        let opts: &Options = $opts;
        let nv = b.shape.num_vars.next_power_of_two().ilog2() as usize;
        let profile_bits: u32 = opts.security_bits.unwrap_or(if $profile >= 128 { 128 } else { 100 });
        let mut notes = Vec::new();
        let mut req = profile_bits;
        if let Err(e) = security(req).validate() {
            notes.push(format!("requested {req} bits rejected: {e}"));
            req = MAX_SECURITY_BITS;
        }
        let mut whir = match opts.whir_schedule {
            Some(_) => scheduled_whir_params(
                opts.ext,
                nv,
                true,
                opts.pow_bits.unwrap_or(DEFAULT_POW_BITS),
                opts.whir_schedule,
            )?,
            None => {
                let mut w = base_whir_params(opts.ext, nv, true);
                if let Some(p) = opts.pow_bits {
                    w.pow_bits = p;
                }
                w
            }
        };
        let num_cons = b.shape.num_cons;
        let num_vars = b.shape.num_vars;
        let r1cs = r1cs_json(&b, $n);
        let Built { shape, w, io, witness_ms, r1cs_ms, .. } = b;
        let t = Instant::now();
        let (pk, vk) = loop {
            let cfg = PoseidonZkSetupConfig {
                matrix_closing: MatrixClosingMode::DirectSparse,
                security: security(req),
                whir_params: whir.clone(),
                spark_whir_params: None,
                ell_zk: DEFAULT_ZK_ELL,
                mask_log_inv_rate: DEFAULT_ZK_MASK_LOG_INV_RATE,
            };
            match PoseidonZkProvingKey::<$ext>::setup(shape.clone(), cfg) {
                Ok(keys) => break keys,
                Err(SpartanWhirError::InvalidConfig(InvalidConfigReason::ComposedSecurityUnavailable {
                    requested_bits, attainable_bits, dominant_component,
                })) if attainable_bits < req => {
                    notes.push(format!(
                        "requested {requested_bits} bits: ComposedSecurityUnavailable, attainable {attainable_bits} (limited by {dominant_component:?})"
                    ));
                    req = attainable_bits;
                }
                // The folding steps need more grinding than the budget allows.
                Err(e) if e.to_string().contains("budget") && whir.pow_bits < 30 => {
                    whir.pow_bits += 1;
                }
                Err(e) => return Err(format!("zk setup: {e}")),
            }
        };
        drop(shape);
        let setup_ms = ms(t);
        let mut rng: rand::rngs::StdRng = rand::make_rng();
        let t = Instant::now();
        let proof = pk
            .prove_with_rng(R1csWitness { w }, io.clone(), &mut rng)
            .map_err(|e| format!("zk prove: {e}"))?;
        let prove_ms = ms(t);
        let t = Instant::now();
        let verified = vk.verify(&io, &proof).is_ok();
        let verify_ms = ms(t);
        let proof_bytes = bincode::serialize(&proof.proof).map_err(|e| e.to_string())?.len()
            + bincode::serialize(&proof.instance.witness_commitment).map_err(|e| e.to_string())?.len();
        let with_public = bincode::serialize(&proof).map_err(|e| e.to_string())?.len();
        Ok::<_, String>(Report {
            ext_degree: <$ext as BasedVectorSpace<F>>::DIMENSION as u32,
            ext_bits: <$ext as Field>::bits() as u32,
            zk: true,
            nv,
            num_cons,
            num_vars,
            r1cs,
            committed: 1usize << nv,
            proof_bytes,
            proof_bytes_with_public_inputs: with_public,
            verified,
            witness_ms,
            r1cs_ms,
            setup_ms,
            prove_ms,
            verify_ms,
            sec: SecurityChoice { requested: profile_bits, used: req, notes, whir_component_bits: 0, merkle_component_bits: 0 },
            whir: json!({
                "pow_budget": whir.pow_bits,
                "whir_params": format!("{whir:?}"),
                "note": if opts.whir_schedule.is_some() {
                    "upstream full-ZK WHIR parameters with the schedule override; per-round query/grinding counts not reported for the hiding WHIR"
                } else {
                    "upstream recommended full-ZK WHIR parameters; per-round query/grinding counts not reported for the hiding WHIR"
                },
            }),
            breakdown: {
                let z = &proof.proof;
                json!({
                    "witness_commitment": bs(&proof.instance.witness_commitment),
                    "application_mask_commitment": bs(&z.application_mask_commitment),
                    "outer_sumcheck": bs(&z.outer_sumcheck),
                    "outer_claims_and_mask_evals": bs(&z.outer_claims) + bs(&z.outer_mask_evals),
                    "inner_sumcheck": bs(&z.inner_sumcheck),
                    "inner_sumcheck_mask_commitment": bs(&z.inner_sumcheck_mask_commitment),
                    "matrix_closing": bs(&z.matrix_closing),
                    "pcs_proof": bs(&z.pcs_proof),
                })
            },
        })
    }};
}

struct Report {
    ext_degree: u32,
    ext_bits: u32,
    zk: bool,
    nv: usize,
    num_cons: usize,
    num_vars: usize,
    r1cs: Value,
    committed: usize,
    proof_bytes: usize,
    proof_bytes_with_public_inputs: usize,
    verified: bool,
    witness_ms: f64,
    r1cs_ms: f64,
    setup_ms: f64,
    prove_ms: f64,
    verify_ms: f64,
    sec: SecurityChoice,
    whir: Value,
    breakdown: Value,
}

fn bs<T: serde::Serialize>(t: &T) -> usize {
    bincode::serialize(t).map(|v| v.len()).unwrap_or(0)
}

fn run(n: usize, profile: u32, opts: &Options) -> Result<Value, String> {
    let b = build(n);
    let r = match (opts.ext, opts.zk) {
        (4, false) => plain_run!(QuarticBinExtension, b, n, profile, opts)?,
        (5, false) => plain_run!(QuinticExtension, b, n, profile, opts)?,
        (8, false) => plain_run!(OcticBinExtension, b, n, profile, opts)?,
        (4, true) => zk_run!(QuarticBinExtension, b, n, profile, opts)?,
        (5, true) => zk_run!(QuinticExtension, b, n, profile, opts)?,
        (8, true) => zk_run!(OcticBinExtension, b, n, profile, opts)?,
        _ => return Err(format!("unsupported extension degree {}", opts.ext)),
    };
    Ok(report_json(n, profile, opts, r))
}

fn report_json(n: usize, profile: u32, opts: &Options, r: Report) -> Value {
    let met = r.sec.used >= if profile >= 128 { 128 } else { 100 };
    let mut sound_notes = vec![
        "Regime: SoundnessAssumption::JohnsonBound (spartan-whir's default SecurityConfig is CapacityBound, src/security.rs:36-43, a conjectured regime not used here).".to_string(),
        "Johnson-regime proximity gaps use the BCSS25 Theorem 1.5 bound (p3-security assumption.rs); the composed Spartan budget splits the target three ways (algebraic, WHIR, Merkle) and requires it to be attainable (src/security.rs compose_security_budget).".to_string(),
        format!("Hard cap: spartan-whir MAX_SECURITY_BITS = {MAX_SECURITY_BITS} (src/security.rs:20, tied to the 8-element Poseidon digest), so a 128-bit target cannot be requested."),
        "Merkle digests: Poseidon2 width-16 compression with 8 KoalaBear elements (~248 bits, ~124-bit collision resistance). Passes the 100 profile's 200-bit digest rule, fails the 128 profile's 256-bit rule.".to_string(),
        "Fiat-Shamir: Poseidon2 duplex challenger; relation digest (SHA-256 of the padded matrices) and public inputs absorbed first.".to_string(),
    ];
    sound_notes.extend(r.sec.notes.iter().cloned());
    let schedule = match opts.whir_schedule {
        Some((rate, first, rest, red)) => format!("whir-r{rate}-f{first}x{rest}-d{red}"),
        None => "whir-upstream".to_string(),
    };
    let variant = format!(
        "koalabear-d{}-poseidon2-directsparse-{}-{}",
        r.ext_degree,
        if r.zk { "fullzk" } else { "nozk" },
        schedule
    );
    json!({
        "approach": "spartan-whir-r1cs",
        "variant": variant,
        "n": n,
        "profile": profile,
        "field": "KoalaBear",
        "field_bits": 31,
        "extension_degree": r.ext_degree,
        "extension_bits": r.ext_bits,
        "pcs": "WHIR (Client-Side-Proving/Plonky3 fork), Poseidon2 Merkle (8-element digests); Spartan DirectSparse matrix closing",
        "hash_engine": "Poseidon2 (spartan-whir PoseidonEngine). KeccakEngine requested but not usable at this revision: no MlePcs/ProtocolPcs impl for it, and NoZkPcs is sealed.",
        "constraints": r.num_cons,
        "constraints_padded": r.num_cons.next_power_of_two(),
        "variables": r.num_vars,
        "variables_padded": 1usize << r.nv,
        "columns": null,
        "rows": null,
        "r1cs": r.r1cs,
        "committed_elements": r.committed,
        "committed_breakdown": {
            "witness polynomial (variables padded to 2^k, LDE not counted)": r.committed,
            "of which real variables": r.num_vars,
            "note": if r.zk { "full ZK also commits masking polynomials (upstream ell_zk = 3 per hiding WHIR) not counted here" } else { "WHIR's later-round folded codewords are internal to the opening and not counted" },
        },
        "proof_bytes": r.proof_bytes,
        "proof_bytes_with_public_inputs": r.proof_bytes_with_public_inputs,
        "proof_breakdown_bytes": r.breakdown,
        "proof_encoding": "bincode 1.3 default (fixed-width little-endian), as upstream examples/end_to_end.rs; witness commitment + SpartanProofKind; no compact encoding exists for no-ZK DirectSparse proofs (upstream SPC2 compression is full-ZK Spark only)",
        "zk": r.zk,
        "zk_mechanism": if r.zk {
            "upstream full ZK (PoseidonZkSpartanProtocol, DirectSparse): hiding WHIR witness commitment and masked ZK sumchecks per ePrint 2026/391, randomness from StdRng seeded by the OS RNG"
        } else {
            "none: plain WHIR commitment to the witness and unmasked sumchecks leak witness information"
        },
        "soundness": {
            "regime": "Johnson",
            "requested_bits": r.sec.requested,
            "proven_bits": r.sec.used,
            "profile_met": met,
            "whir_component_bits": r.sec.whir_component_bits,
            "merkle_component_bits": r.sec.merkle_component_bits,
            "domain_log2_initial": r.nv + r.whir["starting_log_inv_rate"].as_u64().unwrap_or(1) as usize,
            "conjectures": [],
            "whir": r.whir,
            "notes": sound_notes,
        },
        "workload": {"C1": true, "C2": true, "C3": true, "C4": true, "C5": true},
        "verified": r.verified,
        "timings_ms": {
            "witness": r.witness_ms,
            "r1cs_build_with_witness": r.r1cs_ms,
            "setup": r.setup_ms,
            "prove": r.prove_ms,
            "verify": r.verify_ms,
        },
        "options": {"ext": opts.ext, "zk": opts.zk, "pow_bits": opts.pow_bits, "security_bits": opts.security_bits, "whir_schedule": opts.whir_schedule},
        "upstream": {"spartan-whir": SPARTAN_WHIR_REV, "plonky3-fork": PLONKY3_FORK_REV},
    })
}
