//! The soundness Flock's bit commitment certifies, and the PIOP terms its own doc comments state.
//!
//! The WHIR schedule is re-derived exactly as `BitCommitment::new` derives it
//! (Plonky3 `binary-pcs/src/whir/commitment.rs:94-162`), so every round's queries and grinding
//! can be read out; the result is cross-checked against the commitment Flock itself builds.

use p3_binary_pcs::whir::preset::keccak64::{
    self, Challenge, Challenger, Compress, Hash, Mmcs, Val,
};
use p3_binary_pcs::whir::{
    BinaryWhirDomain, BinaryWhirProfile, BooleanWhirPcs, BooleanWhirProver, CommitmentError,
    CommitmentParams, ProfileError, recommended_cap_height,
};
use p3_keccak::Keccak256Hash;
use p3_whir::WhirConfig;
use serde_json::{Value, json};

/// Bits one committed element packs, as a logarithm.
const LOG_WORD_BITS: usize = 6;

/// Bits of the challenge field GF(2^192).
const CHALLENGE_BITS: f64 = 192.0;

/// Slack `BitCommitment::new` searches past the target (`MAX_TERM_SLACK`).
const MAX_TERM_SLACK: usize = 16;

type Pcs = BooleanWhirPcs<Val, Challenge, BinaryWhirDomain<Val>, Mmcs, Challenger>;

/// Keccak-256's collision bound with 256-bit digests, one term of the union, as in
/// `p3_multi_stark::security_report`.
const COLLISION_BITS: f64 = 128.0;

/// How far under the profile the union may land and still meet it. The collision term alone is
/// 2^-128, so at profile 128 the union can only approach 128 from below; `multi-stark` uses the
/// same rule.
pub const PROFILE_SLACK: f64 = 0.05;

/// Most bits the commitment's target is raised above the profile, as in `multi-stark`.
const MAX_RAISE: u32 = 12;

/// Upstream's default first-codeword rate, 1/2 (`binary-pcs/src/whir/commitment.rs:56`).
pub const DEFAULT_LOG_INV_RATE: usize = 1;

/// What the PIOP terms depend on: the circuit's shape and Flock's own PoW.
#[derive(Clone, Copy, Debug)]
pub struct Shape {
    /// `log2` of the witness bits.
    pub log_n: usize,
    /// `log2` of the constraint rows per instance.
    pub k_log: usize,
    /// `log2` of the instances.
    pub log_instances: usize,
    /// `p` in the public-port term: the public words lie in the first `2^p`.
    pub public_region_log_words: Option<usize>,
    /// Grinding before the zerocheck challenge.
    pub zerocheck_pow_bits: usize,
}

/// Upstream's default commitment parameters with the commitment's own target set.
fn target_params(target: u32, log_inv_rate: usize) -> CommitmentParams {
    CommitmentParams {
        security_bits: target as usize,
        log_inv_rate,
        ..CommitmentParams::default()
    }
}

/// The commitment parameters of a profile: upstream defaults, with the commitment's target raised
/// from the profile until the whole union (commitment, PIOP and collision terms) is within
/// `PROFILE_SLACK` of it.
pub fn pcs_params(profile: u32, log_inv_rate: usize, shape: &Shape) -> CommitmentParams {
    for target in profile..=profile + MAX_RAISE {
        let params = target_params(target, log_inv_rate);
        if bounds(shape, &params).total >= profile as f64 - PROFILE_SLACK {
            return params;
        }
    }
    panic!(
        "no commitment target up to {} reaches {profile} bits",
        profile + MAX_RAISE
    );
}

/// The WHIR schedule for one term target, as `BitCommitment::with_term_bits` builds it.
fn with_term_bits(
    num_variables: usize,
    params: &CommitmentParams,
    term_bits: usize,
) -> Result<(WhirConfig<Challenge, Val, Challenger>, Pcs), ProfileError> {
    let packed = num_variables - LOG_WORD_BITS;
    let domain = BinaryWhirDomain::<Val>::default();
    let profile = BinaryWhirProfile::proven_list_decoding(
        term_bits,
        params.log_inv_rate,
        params.folding.min(packed),
    )
    .with_first_round(params.first_folding.min(packed), params.first_reduction)
    .with_query_grinding(params.query_grinding);
    let config = profile.config::<Challenge, Val, Challenger, _>(packed, &domain)?;
    let config = if params.commitment_ood {
        config
    } else {
        config.without_commitment_ood()
    };
    let mmcs = Mmcs::new(
        Hash::new(Keccak256Hash),
        Compress::new(Keccak256Hash),
        recommended_cap_height(&config),
    );
    let pcs = Pcs::new(
        BooleanWhirProver::new(config.clone(), domain, mmcs),
        num_variables,
    )
    .expect("the packing matches the schedule");
    Ok((config, pcs))
}

/// `log2(x)`.
fn lg(x: f64) -> f64 {
    x.log2()
}

/// `-log2(sum 2^-b)`.
fn union(bits: &[f64]) -> f64 {
    -lg(bits.iter().map(|b| (-b).exp2()).sum())
}

/// The terms of the union for one set of commitment parameters, and the union itself.
struct Bounds {
    /// Every algebraic term the opening charges, as upstream labels them.
    pcs_terms: Vec<(&'static str, f64)>,
    /// The opening's composed bound.
    pcs: f64,
    /// `log2` of the opening's list size.
    log_list: f64,
    /// Zerocheck, lincheck and public-port terms.
    piop: Vec<(&'static str, f64)>,
    /// The union without the collision term: the interactive proof's own soundness.
    iop: f64,
    /// The union with the collision term.
    total: f64,
}

/// The union for the commitment Flock builds with `params`
/// (flock/src/prover.rs: `keccak64::witness_commitment(log_n, pcs, 1)`).
///
/// PIOP terms from Flock's doc comments, each times the opening's list size L, over |E| = 2^192:
///   zerocheck (flock/src/zerocheck/mod.rs:14): L ((n - 7) + 127 + 2 n) / |E|, n = log_n - 6
///   lincheck  (flock/src/lincheck/mod.rs:9):   L (3 + 2 (k_log - 6) + 63 + log_instances) / |E|
///   ports     (flock/src/lincheck/mod.rs:11):  L (1 + log_instances + 63 + p) / |E|
fn bounds(shape: &Shape, params: &CommitmentParams) -> Bounds {
    let flock = keccak64::witness_commitment(shape.log_n, params, 1).expect("a feasible schedule");
    let sec = flock
        .pcs()
        .readings_security(1, false)
        .expect("the schedule is priced");
    let pcs_terms: Vec<(&'static str, f64)> =
        sec.terms.iter().map(|t| (t.label, t.bits.bits())).collect();
    let pcs = sec.error().bits();
    let log_list = sec.log2_max_candidates;

    let n = (shape.log_n - 6) as f64;
    let instances = shape.log_instances as f64;
    let zc = CHALLENGE_BITS - log_list - lg((n - 7.0) + 127.0 + 2.0 * n)
        + shape.zerocheck_pow_bits as f64;
    let lc =
        CHALLENGE_BITS - log_list - lg(3.0 + 2.0 * (shape.k_log as f64 - 6.0) + 63.0 + instances);
    let mut piop = vec![("zerocheck", zc), ("lincheck", lc)];
    if let Some(p) = shape.public_region_log_words {
        piop.push((
            "public ports",
            CHALLENGE_BITS - log_list - lg(1.0 + instances + 63.0 + p as f64),
        ));
    }

    let mut all: Vec<f64> = piop.iter().map(|t| t.1).collect();
    all.push(pcs);
    let iop = union(&all);
    all.push(COLLISION_BITS);
    let total = union(&all);
    Bounds {
        pcs_terms,
        pcs,
        log_list,
        piop,
        iop,
        total,
    }
}

/// Soundness of a Flock proof of a circuit of `shape`, committed with `params`, for `profile`.
pub fn report(shape: &Shape, params: &CommitmentParams, profile: u32) -> Value {
    let b = bounds(shape, params);
    let log_n = shape.log_n;
    let flock = keccak64::witness_commitment(log_n, params, 1).expect("a feasible schedule");
    let shape_built = flock.pcs().proof_shape(1, false).expect("a shape");

    // Re-derive the schedule to read its rounds, with the same search as `BitCommitment::new`.
    let mut chosen = None;
    for term_bits in params.security_bits..=params.security_bits + MAX_TERM_SLACK {
        let (config, pcs) = match with_term_bits(log_n, params, term_bits) {
            Err(ProfileError::ZeroQueries) => continue,
            Err(e) => panic!("{:?}", CommitmentError::Profile(e)),
            Ok(x) => x,
        };
        let bits = pcs
            .readings_security(1, false)
            .map(|s| s.error().bits())
            .unwrap_or(0.0);
        if bits >= params.security_bits as f64 {
            chosen = Some((term_bits, config, pcs));
            break;
        }
    }
    let (term_bits, config, pcs) = chosen.expect("the search Flock ran succeeds here too");
    let mine = pcs.proof_shape(1, false).expect("a shape");
    let same = mine == shape_built;

    let rounds: Vec<Value> = config
        .round_parameters()
        .iter()
        .map(|r| {
            json!({
                "folding_factor": r.folding_factor, "num_variables": r.num_variables,
                "num_queries": r.num_queries, "query_pow_bits": r.pow_bits,
                "folding_pow_bits": r.folding_pow_bits, "ood_samples": r.ood_samples,
                "log_inv_rate_next": r.log_inv_rate, "domain_size": r.domain_size,
            })
        })
        .collect();
    let terminal = config.terminal();

    json!({
        "regime": "Johnson (proven list decoding up to 1 - sqrt(rho) - eta, eta = sqrt(rho)/20)",
        "proven_bits": (b.total * 100.0).floor() / 100.0,
        "iop_bits": (b.iop * 100.0).floor() / 100.0,
        "profile_slack": PROFILE_SLACK,
        "conjectures": [],
        "pcs": {
            "scheme": "WHIR over the additive (Cantor) binary Reed-Solomon code, 64 bits packed per GF(2^64) element, opened through a bit ring switch",
            "params": {
                "security_bits_target": params.security_bits,
                "raised_above_profile_by": params.security_bits - profile as usize,
                "log_inv_rate": params.log_inv_rate,
                "first_folding": params.first_folding,
                "first_reduction": params.first_reduction,
                "folding": params.folding,
                "query_grinding_min": params.query_grinding,
                "commitment_ood": params.commitment_ood,
            },
            "term_bits_chosen": term_bits,
            "rederived_schedule_matches_flock": same,
            "committed_variables_packed": log_n - LOG_WORD_BITS,
            "starting_domain_log2": (log_n - LOG_WORD_BITS) + params.log_inv_rate,
            "folding_schedule": config.folding_schedule(),
            "starting_folding_pow_bits": config.starting_folding_pow_bits(),
            "rounds": rounds,
            "terminal": {"num_queries": terminal.num_queries, "pow_bits": terminal.pow_bits},
            "final_sumcheck_rounds": config.final_sumcheck_rounds(),
            "stir_queries_total": shape_built.stir_queries,
            "max_grinding_bits": shape_built.grinding_bits,
            "terms": b.pcs_terms.iter().map(|(l, bits)| json!({"label": l, "bits": bits})).collect::<Vec<_>>(),
            "composed_bits": b.pcs,
            "log2_list_size": b.log_list,
        },
        "piop": {
            "challenge_field_bits": CHALLENGE_BITS,
            "zerocheck_pow_bits": shape.zerocheck_pow_bits,
            "terms_bits": b.piop.iter().map(|(l, bits)| json!({"label": l, "bits": bits})).collect::<Vec<_>>(),
            "source": "computed here from the bounds in Flock's doc comments, times the opening's list size (no commitment OOD, ePrint 2026/1329 App. C Rmk 11)",
        },
        "merkle": {"hash": "Keccak-256", "digest_bits": 256, "collision_bits": COLLISION_BITS, "in_union": true},
        "fiat_shamir": "Keccak-256 duplex sponge (BinaryChallenger over HashChallenger); bits are the interactive/round-by-round figures, the attacker's hash-query budget is not subtracted",
        "notes": "proven_bits = union of the PCS opening's composed bound (upstream readings_security), the PIOP terms and Keccak-256's 2^-128 collision bound, as p3_multi_stark::security_report composes them; iop_bits leaves the collision term out. The commitment's target is raised above the profile until proven_bits is within profile_slack of it.",
    })
}
