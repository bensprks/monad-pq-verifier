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

/// Upstream's default first-codeword rate, 1/2 (`binary-pcs/src/whir/commitment.rs:56`).
pub const DEFAULT_LOG_INV_RATE: usize = 1;

/// The commitment parameters of a profile: upstream defaults with the target set to the profile.
pub fn pcs_params(profile: u32, log_inv_rate: usize) -> CommitmentParams {
    CommitmentParams {
        security_bits: profile as usize,
        log_inv_rate,
        ..CommitmentParams::default()
    }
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

/// Soundness of a Flock proof of `2^log_n` witness bits, `log_instances` of them instance bits.
///
/// `public_region_log_words` is `p` in the public-port term: the public words lie in the first `2^p`.
pub fn report(
    log_n: usize,
    k_log: usize,
    log_instances: usize,
    public_region_log_words: Option<usize>,
    params: &CommitmentParams,
    zerocheck_pow_bits: usize,
) -> Value {
    // What Flock itself builds (flock/src/prover.rs: keccak64::witness_commitment(log_n, pcs, 1)).
    let flock = keccak64::witness_commitment(log_n, params, 1).expect("a feasible schedule");
    let sec = flock
        .pcs()
        .readings_security(1, false)
        .expect("the schedule is priced");
    let shape = flock.pcs().proof_shape(1, false).expect("a shape");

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
    let same = mine == shape;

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

    // PCS: every algebraic term the opening charges, union-bounded upstream.
    let pcs_terms: Vec<Value> = sec
        .terms
        .iter()
        .map(|t| json!({"label": t.label, "bits": t.bits.bits()}))
        .collect();
    let pcs_bits = sec.error().bits();
    let log_list = sec.log2_max_candidates;

    // PIOP terms from Flock's doc comments, each times the opening's list size L, over |E| = 2^192:
    //   zerocheck (flock/src/zerocheck/mod.rs:14): L ((n - 7) + 127 + 2 n) / |E|, n = log_n - 6
    //   lincheck  (flock/src/lincheck/mod.rs:9):   L (3 + 2 (k_log - 6) + 63 + log_instances) / |E|
    //   ports     (flock/src/lincheck/mod.rs:11):  L (1 + log_instances + 63 + p) / |E|
    let n = (log_n - 6) as f64;
    let zc =
        CHALLENGE_BITS - log_list - lg((n - 7.0) + 127.0 + 2.0 * n) + zerocheck_pow_bits as f64;
    let lc = CHALLENGE_BITS
        - log_list
        - lg(3.0 + 2.0 * (k_log as f64 - 6.0) + 63.0 + log_instances as f64);
    let mut piop = vec![("zerocheck", zc), ("lincheck", lc)];
    if let Some(p) = public_region_log_words {
        piop.push((
            "public ports",
            CHALLENGE_BITS - log_list - lg(1.0 + log_instances as f64 + 63.0 + p as f64),
        ));
    }
    let mut all: Vec<f64> = piop.iter().map(|t| t.1).collect();
    all.push(pcs_bits);
    let total = union(&all);

    json!({
        "regime": "Johnson (proven list decoding up to 1 - sqrt(rho) - eta, eta = sqrt(rho)/20)",
        "proven_bits": (total * 100.0).floor() / 100.0,
        "conjectures": [],
        "pcs": {
            "scheme": "WHIR over the additive (Cantor) binary Reed-Solomon code, 64 bits packed per GF(2^64) element, opened through a bit ring switch",
            "params": {
                "security_bits_target": params.security_bits,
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
            "stir_queries_total": shape.stir_queries,
            "max_grinding_bits": shape.grinding_bits,
            "terms": pcs_terms,
            "composed_bits": pcs_bits,
            "log2_list_size": log_list,
        },
        "piop": {
            "challenge_field_bits": CHALLENGE_BITS,
            "zerocheck_pow_bits": zerocheck_pow_bits,
            "terms_bits": piop.iter().map(|(l, b)| json!({"label": l, "bits": b})).collect::<Vec<_>>(),
            "source": "computed here from the bounds in Flock's doc comments, times the opening's list size (no commitment OOD, ePrint 2026/1329 App. C Rmk 11)",
        },
        "merkle": {"hash": "Keccak-256", "digest_bits": 256, "collision_bits": 128},
        "fiat_shamir": "Keccak-256 duplex sponge (BinaryChallenger over HashChallenger); bits are the interactive/round-by-round figures, the attacker's hash-query budget is not subtracted",
        "notes": "proven_bits = union of the PCS opening's composed bound (upstream readings_security) and the PIOP terms; hash collisions excluded (Keccak-256, 128-bit collision bound)",
    })
}
