//! Reusable Plonky3 uni-STARK (`HidingFriPcs`, KoalaBear^5, Keccak-256) verifier generator and
//! differential-test exporter.
//!
//! Downstream applications implement their circuit as a Plonky3 `Air` and call [`run`] to prove,
//! replay-check against [`ByteSponge`] and [`Dag`], and emit a pinned Solidity verifier inheriting
//! `UniStarkVerifier` (or a custom abstract base contract implementing `_evalConstraints`).

use std::fs;
use std::path::PathBuf;

pub use crate::aux_stark::{AuxAir, NonCanonicalPublicInput};
use crate::aux_stark::{AuxProof, AuxStarkShape, aux_layout, ext_columns};
pub use crate::codegen::{
    Dag, EmitParams, EvalInputs, Node, emit_contract, eval_periodic, periodic_coefficients,
};
pub use crate::sponge::ByteSponge;
pub use crate::stark_wire::StarkConfig;
use crate::stark_wire::encode_stark_proof;
use crate::stream::{StreamConfig, Streaming, stream_config, to_stock_proof};
use crate::{
    ChallengeMmcs, Challenger, EF, F, FriConfig, MyPcs, PcsCommitment, RANDOM_CODEWORDS,
    SeedRecorder, build_pcs, commitment_root, hex_bytes, push_ef_le,
};
use p3_air::{Air, SymbolicAirBuilder, capture_symbolic_constraints};
use p3_batch_stark::folder::{
    ProverConstraintFolderWithLookups, VerifierConstraintFolderWithLookups,
};
use p3_commit::{Pcs, PeriodicColumns, PolynomialSpace};
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField};
use p3_fri::{FriParameters, FriShape, PcsShape, fold_schedule};
use p3_keccak::Keccak256Hash;
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_security::fri::FriRegime;
use p3_security::grinding::GrindingSites;
use p3_security::proximity::list_size_ldr_m;
use p3_security::stark::proven_security_report;
use p3_security::{InstanceShape, Regime, RegimeReport, SecurityReport, StarkAirParams};
use p3_uni_stark::{
    AirConstraints, OpeningShape, ProvenSecurity, StarkGenericConfig, StarkSecurityParams,
    recompose_quotient_from_chunks,
};
use rand::SeedableRng;
use rand::rngs::StdRng;
use serde_json::{Map, Value, json};

/// Pinned Plonky3 git revision recorded in generated Solidity headers and fixture JSON.
pub const PLONKY3_REV: &str = "0d803737b681774186cd283b1fd2d8e493655c82";

fn natural_domain(pcs: &MyPcs, degree: usize) -> <MyPcs as Pcs<EF, Challenger>>::Domain {
    <MyPcs as Pcs<EF, Challenger>>::natural_domain_for_degree(pcs, degree)
}

/// Collision resistance credited to Keccak-256 and `floor(log2(p^5))` for KoalaBear^5.
pub const HASH_COLLISION_BITS: usize = 128;
pub const CHALLENGE_BITS: usize = 154;

/// Randomness mode for [`run`]. Deterministic seeds are strictly for reproducible public fixtures;
/// private witnesses must use [`Randomness::FreshOs`] (or a caller-supplied `CryptoRng` prover).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Randomness {
    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    FreshOs,
    DeterministicFixture(u64),
}

/// Configuration for [`run`] and [`export_proof`].
pub struct Args {
    pub air: String,
    pub log_height: usize,
    pub fri: FriConfig,
    pub ood_pow_bits: usize,
    pub randomness: Randomness,
    pub num_proofs: usize,
    pub contract_name: String,
    pub import_prefix: String,
    pub sol_out: Option<PathBuf>,
    pub out_dir: Option<PathBuf>,
    pub write_layout: bool,
    /// Emit the constraints as `ConstraintProgram` bytecode (see [`crate::codegen::program`]).
    pub program: bool,
    pub command: String,
    /// `Some(Streaming::default())` (recommended) proves with the streaming PCS
    /// ([`crate::stream`]), which keeps coefficients instead of LDEs: a DKIM-sized proof needs about
    /// 0.3 GiB instead of 4–8 GiB, which is what lets it run in a browser. `None` uses the stock
    /// `HidingFriPcs` prover, which holds every LDE. Both produce the same proof bytes.
    pub streaming: Option<Streaming>,
    /// Bits every public value must fit in, checked by the generated verifier
    /// ([`EmitParams::public_value_bits`]); `None` accepts any value `< P`.
    pub public_value_bits: Option<u32>,
}

/// What [`run`] needs from an AIR: an [`AuxAir`] (an empty `impl` for AIRs without an aux phase)
/// that evaluates under the symbolic builder and the fork's prover and verifier folders. Any AIR
/// written against `p3_air::PermutationAirBuilder`, or generically over `AirBuilder`, qualifies.
pub trait StarkAir:
    AuxAir<F, EF>
    + Air<SymbolicAirBuilder<F, EF>>
    + for<'a> Air<ProverConstraintFolderWithLookups<'a, StarkConfig>>
    + for<'a> Air<ProverConstraintFolderWithLookups<'a, StreamConfig>>
    + for<'a> Air<VerifierConstraintFolderWithLookups<'a, StarkConfig>>
{
}

impl<A> StarkAir for A where
    A: AuxAir<F, EF>
        + Air<SymbolicAirBuilder<F, EF>>
        + for<'a> Air<ProverConstraintFolderWithLookups<'a, StarkConfig>>
        + for<'a> Air<ProverConstraintFolderWithLookups<'a, StreamConfig>>
        + for<'a> Air<VerifierConstraintFolderWithLookups<'a, StarkConfig>>
{
}

/// Computes proven classical soundness (`p3-security`, Johnson list-decoding regime) of the STARK
/// rounds for `air`. The batched-openings term counts the merged quotient matrix (the chunks
/// carry no random columns of their own, only the randomizer's matrix does) and the aux matrix
/// (`EF::DIMENSION * aux_width` columns plus hiding FRI's random columns, opened at two points).
pub fn proven_security<A: AuxAir<F, EF> + Air<SymbolicAirBuilder<F, EF>>>(
    air: &A,
    log_height: usize,
    fri: &FriConfig,
    ood_pow_bits: usize,
) -> ProvenSecurity {
    let stark = security_params(air, log_height, fri, ood_pow_bits);
    ProvenSecurity::compute_from_proof(log_height + 1, &stark)
}

fn security_params<A: AuxAir<F, EF> + Air<SymbolicAirBuilder<F, EF>>>(
    air: &A,
    log_height: usize,
    fri: &FriConfig,
    ood_pow_bits: usize,
) -> StarkSecurityParams {
    let params = FriParameters {
        log_blowup: fri.log_blowup,
        log_final_poly_len: fri.log_final_poly_len,
        max_log_arity: fri.max_log_arity,
        num_queries: fri.num_queries,
        batch_proof_of_work_bits: fri.batch_pow_bits,
        commit_proof_of_work_bits: fri.commit_pow_bits,
        query_proof_of_work_bits: fri.query_pow_bits,
        mmcs: (),
    };
    let grinding = GrindingSites {
        out_of_domain: ood_pow_bits,
        ..params.grinding_sites()
    };
    let domain = TwoAdicMultiplicativeCoset::new(F::ONE, log_height).expect("valid domain");
    let mut stark = StarkSecurityParams::from_air::<F, EF, _>(
        params.security_regime(),
        air,
        aux_layout(air),
        domain,
        CHALLENGE_BITS,
        HASH_COLLISION_BITS,
        2,
        OpeningShape::hiding(RANDOM_CODEWORDS),
        grinding,
    );
    stark.num_batched_functions -= stark.num_quotient_chunks * RANDOM_CODEWORDS;
    if air.aux_width() > 0 {
        let d = <EF as BasedVectorSpace<F>>::DIMENSION;
        stark.num_batched_functions += 2 * (d * air.aux_width() + RANDOM_CODEWORDS);
    }
    stark
}

/// The per-regime breakdown behind [`ProvenSecurity::compute_from_proof`] for `stark` at
/// `2^degree_bits` rows.
fn security_report(stark: &StarkSecurityParams, degree_bits: usize) -> SecurityReport {
    let regime = FriRegime {
        log_blowup: stark.fri_log_blowup,
        num_queries: stark.fri_num_queries,
        log_final_poly_len: stark.fri_log_final_poly_len,
        max_log_arity: stark.fri_max_log_arity,
        commit_pow_bits: stark.fri_commit_proof_of_work_bits,
        query_pow_bits: stark.fri_query_proof_of_work_bits,
    };
    let air = StarkAirParams {
        num_constraints: stark.num_constraints,
        max_constraint_degree: stark.air_max_constraint_degree,
        num_quotient_chunks: stark.num_quotient_chunks,
        max_combo: stark.max_combo,
    };
    let shape = InstanceShape {
        log_trace_length: degree_bits,
        modulus_bits: stark.num_modulus_bits,
        collision_resistance: stark.collision_resistance,
        num_batched_functions: stark.num_batched_functions,
    };
    proven_security_report(&regime, &air, &shape, &[], &stark.grinding)
}

/// Uncapped round-by-round algebraic IOP soundness in bits (`-log2(eps_rbr)`), maximizing over
/// UDR and Johnson-regime LDR without clamping at the 128-bit classical collision cap.
///
/// Input to conditional database-game estimates ([CMS19, Theorem 8.6 & §8.5.1]), where the IOP term
/// `6 * t^2 * eps_rbr` and the 256-bit hash collision term `24 * t^3 / 2^256` enter separately.
pub fn rbr_soundness_bits<A: AuxAir<F, EF> + Air<SymbolicAirBuilder<F, EF>>>(
    air: &A,
    log_height: usize,
    fri: &FriConfig,
    ood_pow_bits: usize,
) -> f64 {
    let mut stark = security_params(air, log_height, fri, ood_pow_bits);
    stark.collision_resistance = 256;
    let report = security_report(&stark, log_height + 1);
    let aux = if air.num_aux_challenges() > 0 {
        Some(
            air.aux_soundness_bits(log_height)
                .expect("an AIR with an aux phase must state the proven soundness of its argument"),
        )
    } else {
        None
    };
    let bits = |r: &RegimeReport| {
        let mut b = r.security_bits();
        if let Some(aux_b) = aux {
            let list_bits = match r.regime {
                Regime::ListDecoding { m } => list_size_ldr_m(stark.fri_log_blowup, m).log2(),
                _ => 0.0,
            };
            b = b.min(aux_b - list_bits);
        }
        b.max(0.0)
    };
    report.ldr.as_ref().map_or(0.0, bits).max(bits(&report.udr))
}

/// Evaluate the two CMS19 database-game terms for a given per-instance query budget
/// (log2), union bounded over targets. Conditional model only. Does not include the
/// oracle-game conversion, extraction, or verifier expansion. See docs/ASSURANCE.md.
pub fn database_game_estimate(rbr: f64, log_queries: f64, targets: u64) -> f64 {
    assert!(
        rbr.is_finite()
            && rbr >= 0.0
            && log_queries.is_finite()
            && log_queries >= 0.0
            && targets > 0
    );
    let algebra = 6.0 * (2.0_f64).powf(2.0 * log_queries - rbr);
    let collision = 24.0 * (2.0_f64).powf(3.0 * log_queries - 256.0);
    ((algebra + collision) * targets as f64).min(1.0)
}

#[test]
fn database_terms_and_union() {
    assert_eq!(database_game_estimate(128.0, 0.0, 1), 6.0 * 2f64.powi(-128));
    assert_eq!(
        database_game_estimate(256.0, 80.0, 2),
        48.0 * 2f64.powi(-16)
    );
    assert_eq!(database_game_estimate(132.0, 64.0, 1), 0.375);
    assert_eq!(database_game_estimate(132.0, 64.0, 3), 1.0);
    assert_eq!(
        database_game_estimate(220.0, 32.0, 1),
        6.0 * 2f64.powi(-156) + 24.0 * 2f64.powi(-160)
    );
}

/// Log2 query threshold where either individual CMS19 database-game term reaches one.
/// Conditional model only—not a standalone failure exponent or knowledge bound.
pub fn qrom_soundness_bits<A: AuxAir<F, EF> + Air<SymbolicAirBuilder<F, EF>>>(
    air: &A,
    log_height: usize,
    fri: &FriConfig,
    ood_pow_bits: usize,
) -> f64 {
    let rbr = rbr_soundness_bits(air, log_height, fri, ood_pow_bits);
    let iop_qrom = (rbr - 6.0_f64.log2()) * 0.5;
    let hash_qrom = (256.0 - 24.0_f64.log2()) / 3.0;
    iop_qrom.min(hash_qrom).max(0.0)
}

/// Salt-only QROM HVZK query bound `log2(q_vac)` where `q * sqrt(N_leaves * P^(-SALT_ELEMS)) = 1`,
/// counting `num_input_trees` LDE trees of height `2^(log_height + 1 + log_blowup)` plus every FRI
/// round tree.
pub fn qrom_salt_hvzk_bits(log_height: usize, fri: &FriConfig, num_input_trees: usize) -> f64 {
    let log_lde = log_height + 1 + fri.log_blowup;
    let final_h = fri.log_blowup + fri.log_final_poly_len;
    let schedule = fold_schedule(&[log_lde], final_h, fri.max_log_arity);
    let mut leaves = (num_input_trees as f64) * (1u64 << log_lde) as f64;
    let mut h = log_lde;
    for la in schedule {
        h -= la;
        leaves += (1u64 << h) as f64;
    }
    let salt_bits = (crate::SALT_ELEMS as f64) * (F::ORDER_U32 as f64).log2();
    0.5 * (salt_bits - leaves.log2())
}

/// Proven round-by-round soundness in bits: the STARK rounds ([`proven_security`]) and, with an
/// aux phase, the AIR's challenge-dependent argument ([`AuxAir::aux_soundness_bits`]).
///
/// The aux challenges are drawn after the main trace is committed. In the list-decoding regime
/// that commitment pins only a list of `L` candidate codewords, so the argument's error is charged
/// over all of them (`L·ε`, as `p3_security::air::composition_error` charges the ALI challenge);
/// in the unique-decoding regime `L = 1`. Round-by-round soundness is the worst round's, so each
/// regime gives `min(stark, aux − log2 L)`, and either regime is a valid bound, so the result is
/// the larger of the two.
pub fn proven_bits<A: AuxAir<F, EF> + Air<SymbolicAirBuilder<F, EF>>>(
    air: &A,
    log_height: usize,
    fri: &FriConfig,
    ood_pow_bits: usize,
) -> usize {
    let stark = security_params(air, log_height, fri, ood_pow_bits);
    if air.num_aux_challenges() == 0 {
        return ProvenSecurity::compute_from_proof(log_height + 1, &stark).security_bits();
    }
    let aux = air
        .aux_soundness_bits(log_height)
        .expect("an AIR with an aux phase must state the proven soundness of its argument");
    let report = security_report(&stark, log_height + 1);
    let bits = |r: &RegimeReport| {
        let list_bits = match r.regime {
            Regime::ListDecoding { m } => list_size_ldr_m(stark.fri_log_blowup, m).log2(),
            _ => 0.0,
        };
        r.security_bits().min(aux - list_bits).max(0.0) as usize
    };
    report.ldr.as_ref().map_or(0, bits).max(bits(&report.udr))
}

fn fresh_rng(randomness: Randomness, proof_idx: usize) -> StdRng {
    match randomness {
        Randomness::DeterministicFixture(s) => {
            StdRng::seed_from_u64(s.wrapping_add(proof_idx as u64))
        }
        #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
        Randomness::FreshOs => {
            use rand::RngExt;
            let mut os_seed = [0u8; 32];
            rand::rng().fill(&mut os_seed);
            StdRng::from_seed(os_seed)
        }
    }
}

/// Everything `UniStarkVerifier` pins at deployment, derived once from the AIR and configuration.
pub struct Pinned {
    pub dag: Dag,
    /// `[num_aux_challenges, aux_width, num_challenge_values]`.
    pub aux: [usize; 3],
    pub periodic: Vec<Vec<F>>,
    pub air_digest: [u8; 32],
    pub width: usize,
    pub num_public: usize,
    pub opens_next: bool,
    pub log_quotient_chunks: usize,
    pub num_chunks: usize,
}

impl Pinned {
    /// The register layout of the AIR's constraint program.
    pub fn program_shape(&self) -> crate::codegen::program::Shape {
        let [num_challenges, aux_width, num_challenge_values] = self.aux;
        crate::codegen::program::Shape {
            width: self.width,
            opens_next: self.opens_next,
            num_public: self.num_public,
            num_periodic: self.periodic.len(),
            aux_width,
            num_challenges,
            num_challenge_values,
        }
    }
}

/// One proof in `UniStarkVerifier`'s flat wire format, plus the PCS-level view of it.
pub struct Exported {
    pub public_inputs: Vec<u32>,
    pub bytes: Vec<u8>,
    pub layout: Vec<Value>,
    pub sections: Map<String, Value>,
    pub pcs_offset: usize,
    pub aux_challenges: Vec<EF>,
    pub challenge_values: Vec<EF>,
    pub alpha: EF,
    pub zeta: EF,
    pub pcs_state: [u8; 32],
    pub pcs_commitments: Vec<String>,
    /// `zeta` and `zeta * g` in the claims blob's encoding (the claimed values are the proof's openings).
    pub pcs_points: Vec<u8>,
    pub stark_seed: Vec<u8>,
    pub pcs_seed: Vec<u8>,
    pub fri_seed: Vec<u8>,
    pub log_arities: Vec<usize>,
}

fn ef_json(e: EF) -> Value {
    let coeffs: &[F] = e.as_basis_coefficients_slice();
    json!(
        coeffs
            .iter()
            .map(|c| c.as_canonical_u32())
            .collect::<Vec<_>>()
    )
}

/// Captures `air`'s symbolic constraints, checks all Solidity verifier invariants, proves and
/// cross-checks `args.num_proofs` proofs, and writes the generated Solidity verifier and/or
/// differential-test fixture. `base_contract` replaces the generated constraints with an abstract
/// base's `_evalConstraints`; for challenge-dependent values use [`run_with_hook`].
pub fn run<A: StarkAir>(
    args: &Args,
    air: &A,
    air_name: &str,
    base_contract: Option<(&str, &str)>,
    gen_trace: impl Fn(usize) -> (RowMajorMatrix<F>, Vec<F>),
) {
    run_with_parents(args, air, air_name, base_contract, None, gen_trace);
}

/// [`run`] for an AIR whose verifier inherits `hook_contract` (name, path from the repository
/// root), an abstract `UniStarkVerifier` that overrides `_challengeValues` to match
/// [`AuxAir::challenge_values`]. Constraints are still generated.
pub fn run_with_hook<A: StarkAir>(
    args: &Args,
    air: &A,
    air_name: &str,
    hook_contract: (&str, &str),
    gen_trace: impl Fn(usize) -> (RowMajorMatrix<F>, Vec<F>),
) {
    run_with_parents(args, air, air_name, None, Some(hook_contract), gen_trace);
}

fn run_with_parents<A: StarkAir>(
    args: &Args,
    air: &A,
    air_name: &str,
    base_contract: Option<(&str, &str)>,
    hook_contract: Option<(&str, &str)>,
    gen_trace: impl Fn(usize) -> (RowMajorMatrix<F>, Vec<F>),
) {
    let log_n = args.log_height;
    let n = 1usize << log_n;

    // Shapes this verifier family supports; anything else is rejected before code generation.
    crate::aux_stark::check_aux_shape(air);
    let aux = [
        air.num_aux_challenges(),
        air.aux_width(),
        air.num_challenge_values(),
    ];
    assert!(
        aux[0] <= 8 && aux[1] <= 64 && aux[2] <= 64,
        "aux phase exceeds Solidity limits"
    );
    let layout = aux_layout(air);
    let symbolic = capture_symbolic_constraints::<F, EF>(layout, |b| air.eval(b));
    let dag = Dag::build_with_ext(
        symbolic.base_constraints(),
        symbolic.extension_constraints(),
        symbolic.constraint_layout(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(
        !dag.roots.is_empty(),
        "AIR must declare at least one constraint"
    );
    let (max_aux, max_challenge, max_value) = dag.aux_reads();
    assert!(
        max_aux.is_none_or(|c| c < aux[1]),
        "constraints read past the aux width"
    );
    assert!(
        max_challenge.is_none_or(|c| c < aux[0]),
        "constraints read past the aux challenges"
    );
    assert!(
        max_value.is_none_or(|c| c < aux[2]),
        "constraints read past the challenge values"
    );
    let constraints = AirConstraints::<F, EF>::evaluate(air, layout);
    assert!(
        constraints.check_next_row_reads().is_ok(),
        "the AIR reads next-row columns it does not declare"
    );
    let opens_next = !air.main_next_row_columns().is_empty();
    assert!(opens_next || !dag.reads_next_row());
    assert!(dag.max_main_col().is_none_or(|c| c < air.width()));
    let periodic: Vec<Vec<F>> = air.periodic_columns().into_owned();
    for col in &periodic {
        assert!(
            col.len().is_power_of_two() && col.len() <= n,
            "periodic period must divide N"
        );
    }

    // Fail fast on every Solidity constructor invariant before proving or emitting code.
    let mut rng0 = fresh_rng(args.randomness, 0);
    let (pcs0, _) = build_pcs(&mut rng0, &args.fri);
    let log_quotient_chunks = constraints.log_num_quotient_chunks(natural_domain(&pcs0, n), 1);
    let log_zk_chunks = log_quotient_chunks + 1;
    let log_lde = log_n + 1 + args.fri.log_blowup;
    let final_h = args.fri.log_blowup + args.fri.log_final_poly_len;
    assert!(
        log_n > 0 && air.width() > 0 && air.width() <= 4096,
        "unsupported trace shape"
    );
    assert!(
        air.num_public_values() <= 4096,
        "num_public_values exceeds 4096"
    );
    assert!(
        log_zk_chunks <= 3,
        "ZK quotient chunks ({}) exceed Solidity limit of 8 (degree > 4)",
        1 << log_zk_chunks
    );
    assert!(
        log_n + log_zk_chunks <= 24,
        "log_height + log_zk_chunks exceeds 24"
    );
    assert!(
        args.fri.log_blowup > 0 && args.fri.num_queries > 0,
        "blowup and queries must be positive"
    );
    assert!(
        log_lde <= 24 && log_lde >= final_h,
        "LDE height out of Solidity bounds"
    );
    assert!(
        args.ood_pow_bits <= 30
            && args.fri.batch_pow_bits <= 30
            && args.fri.commit_pow_bits <= 30
            && args.fri.query_pow_bits <= 30,
        "PoW bits must be <= 30"
    );
    let max_points = if opens_next || aux[1] > 0 { 2 } else { 1 };
    assert!(
        n >= 2 * (5 * max_points + args.fri.num_queries),
        "trace height {n} fails HidingFriPcs hiding budget"
    );
    let schedule = fold_schedule(&[log_lde], final_h, args.fri.max_log_arity);
    assert!(
        schedule.len() <= 64 && schedule.iter().all(|&la| (1..=3).contains(&la)),
        "derived FRI log_arities {schedule:?} exceed Solidity verifier limit (each must be in 1..=3)"
    );
    let proven_bits = proven_bits(air, log_n, &args.fri, args.ood_pow_bits);
    if proven_bits < 100 {
        eprintln!(
            "note: proven classical soundness is {proven_bits} bits (< 100-bit target; \
             log_blowup={}, queries={}); raise parameters before production deployment",
            args.fri.log_blowup, args.fri.num_queries
        );
    }

    let pinned = Pinned {
        air_digest: dag.digest(air.width(), air.num_public_values(), &periodic, aux),
        dag,
        aux,
        periodic,
        width: air.width(),
        num_public: air.num_public_values(),
        opens_next,
        log_quotient_chunks,
        num_chunks: 1 << log_zk_chunks,
    };

    let mut exported = Vec::new();
    for i in 0..args.num_proofs {
        let mut rng = fresh_rng(args.randomness, i);
        // The streaming PCS draws the same seeds from the same generator, so with a fixture seed
        // it proves the same proof; the stock config still verifies and exports it.
        let stream = args.streaming.map(|streaming| {
            let mut rng = fresh_rng(args.randomness, i);
            stream_config(&mut rng, &args.fri, streaming, args.ood_pow_bits)
        });
        let (pcs, fri_params) = build_pcs(&mut rng, &args.fri);
        let config = StarkConfig::new(pcs, Challenger::from_hasher(vec![], Keccak256Hash {}))
            .with_ood_proof_of_work_bits(args.ood_pow_bits);
        let (trace, pis) = gen_trace(i);
        assert_eq!(trace.height(), n);
        let proof = match &stream {
            None => crate::aux_stark::prove(&config, air, trace, &pis).expect("prove"),
            Some(stream) => {
                to_stock_proof(crate::aux_stark::prove(stream, air, trace, &pis).expect("prove"))
            }
        };
        crate::aux_stark::verify(&config, air, &proof, &pis)
            .expect("the verifier must accept an honest proof");
        let e = export_proof(args, air, &pinned, &config, &fri_params, &proof, &pis);
        if let Some(first) = exported.first() {
            let first: &Exported = first;
            assert_eq!(first.stark_seed, e.stark_seed);
            assert_eq!(first.pcs_seed, e.pcs_seed);
            assert_eq!(first.fri_seed, e.fri_seed);
        }
        exported.push(e);
    }

    let first = &exported[0];
    let contract = emit_contract(
        &pinned.dag,
        &EmitParams {
            contract_name: &args.contract_name,
            air_name,
            import_prefix: &args.import_prefix,
            log_trace_height: log_n,
            trace_width: pinned.width,
            num_public_values: pinned.num_public,
            log_num_quotient_chunks: pinned.log_quotient_chunks + 1,
            opens_next_row: pinned.opens_next,
            ood_pow_bits: args.ood_pow_bits,
            air_digest: pinned.air_digest,
            log_blowup: args.fri.log_blowup,
            log_final_poly_len: args.fri.log_final_poly_len,
            num_queries: args.fri.num_queries,
            batch_pow_bits: args.fri.batch_pow_bits,
            commit_pow_bits: args.fri.commit_pow_bits,
            query_pow_bits: args.fri.query_pow_bits,
            log_arities: &first.log_arities,
            stark_seed: &first.stark_seed,
            pcs_seed: &first.pcs_seed,
            fri_seed: &first.fri_seed,
            periodic: &pinned.periodic,
            plonky3_rev: PLONKY3_REV,
            base_contract,
            aux,
            hook_contract,
            program: args.program,
            public_value_bits: args.public_value_bits,
        },
    );

    // Proofs are raw `proof_{i}.bin` files next to a metadata-only `fixture.json`; the PCS claims
    // are the opened values (already in the proof) at `pcs.points`. Printed to stdout, each proof
    // is inlined as hex instead.
    let proofs: Vec<Value> = exported
        .iter()
        .enumerate()
        .map(|(i, e)| match args.out_dir {
            Some(_) => json!({"public_inputs": e.public_inputs, "file": format!("proof_{i}.bin")}),
            None => json!({"public_inputs": e.public_inputs, "proof": hex_bytes(&e.bytes)}),
        })
        .collect();
    let report = json!({
        "air": air_name,
        "contract": args.contract_name,
        "command": args.command,
        "plonky3_rev": PLONKY3_REV,
        "config": {
            "log_trace_height": log_n,
            "trace_width": pinned.width,
            "num_public_values": pinned.num_public,
            "num_constraints": pinned.dag.roots.len(),
            "num_periodic_columns": pinned.periodic.len(),
            "log_num_quotient_chunks": pinned.log_quotient_chunks + 1,
            "num_quotient_chunks": pinned.num_chunks,
            "opens_next_row": pinned.opens_next,
            "ood_pow_bits": args.ood_pow_bits,
            "air_digest": hex_bytes(&pinned.air_digest),
            "log_blowup": args.fri.log_blowup,
            "max_log_arity": args.fri.max_log_arity,
            "log_final_poly_len": args.fri.log_final_poly_len,
            "num_queries": args.fri.num_queries,
            "batch_pow_bits": args.fri.batch_pow_bits,
            "commit_pow_bits": args.fri.commit_pow_bits,
            "query_pow_bits": args.fri.query_pow_bits,
            "log_arities": first.log_arities,
            "stark_seed": hex_bytes(&first.stark_seed),
            "pcs_seed": hex_bytes(&first.pcs_seed),
            "fri_seed": hex_bytes(&first.fri_seed),
        },
        "proof_bytes": first.bytes.len(),
        "sections": first.sections,
        "field_layout_count": first.layout.len(),
        "challenges": {
            "alpha": ef_json(first.alpha),
            "zeta": ef_json(first.zeta),
        },
        "pcs": {
            "proof_offset": first.pcs_offset,
            "transcript_state": hex_bytes(&first.pcs_state),
            "commitments": first.pcs_commitments,
            "points": hex_bytes(&first.pcs_points),
        },
        "proofs": proofs,
    });
    let mut report = report;
    if aux != [0; 3] {
        let config = report["config"].as_object_mut().unwrap();
        config.insert("num_aux_challenges".into(), json!(aux[0]));
        config.insert("aux_width".into(), json!(aux[1]));
        config.insert("num_challenge_values".into(), json!(aux[2]));
        let challenges = report["challenges"].as_object_mut().unwrap();
        challenges.insert(
            "aux".into(),
            json!(
                first
                    .aux_challenges
                    .iter()
                    .map(|&e| ef_json(e))
                    .collect::<Vec<_>>()
            ),
        );
        challenges.insert(
            "challenge_values".into(),
            json!(
                first
                    .challenge_values
                    .iter()
                    .map(|&e| ef_json(e))
                    .collect::<Vec<_>>()
            ),
        );
    }

    if let Some(path) = &args.sol_out {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).expect("mkdir");
        }
        fs::write(path, &contract).expect("write contract");
    }
    match &args.out_dir {
        Some(dir) => {
            fs::create_dir_all(dir).expect("mkdir");
            for (i, e) in exported.iter().enumerate() {
                fs::write(dir.join(format!("proof_{i}.bin")), &e.bytes).expect("write proof");
            }
            fs::write(
                dir.join("fixture.json"),
                serde_json::to_string_pretty(&report).unwrap(),
            )
            .unwrap();
            if args.write_layout {
                fs::write(
                    dir.join("layout.json"),
                    serde_json::to_string(&first.layout).unwrap(),
                )
                .unwrap();
            }
        }
        None if args.sol_out.is_none() => {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
        }
        None => {}
    }
    eprintln!(
        "{air_name}: N=2^{log_n}, W={}, aux {aux:?}, {} constraints, {} quotient chunks, {proven_bits} proven bits, {} proof(s), proof {} bytes, all cross-checks passed",
        pinned.width,
        pinned.dag.roots.len(),
        pinned.num_chunks,
        exported.len(),
        first.bytes.len()
    );
}

/// `zeta^N` must be computed by the caller; returns the quotient at zeta from its chunks' openings
/// exactly as `UniStarkVerifier` computes it (see `_recomposeQuotient` there):
///
/// `Z_j(zeta) = zeta^N * 3^-N * w_k^-j - 1`, every leave-one-out denominator equals `-k`, so
/// `quotient(zeta) = (-k)^-1 * sum_i prod_{j != i} Z_j(zeta) * Q_i`,
/// where `Q_i = sum_d v_{i,d} X^d` reassembles chunk `i` from its five base-coordinate openings.
pub fn closed_form_quotient(zeta_n: EF, log_n: usize, chunks: &[Vec<EF>]) -> EF {
    let k = chunks.len();
    let log_k = k.trailing_zeros() as usize;
    let u = zeta_n * F::GENERATOR.exp_power_of_2(log_n).inverse();
    let w_inv = F::two_adic_generator(log_k).inverse();
    let mut z = Vec::with_capacity(k);
    let mut w = F::ONE;
    for _ in 0..k {
        z.push(u * w - EF::ONE);
        w *= w_inv;
    }
    let mut prefix = vec![EF::ONE; k + 1];
    for j in 0..k {
        prefix[j + 1] = prefix[j] * z[j];
    }
    let x = EF::from_basis_coefficients_slice(&[F::ZERO, F::ONE, F::ZERO, F::ZERO, F::ZERO])
        .expect("degree 5");
    let mut suffix = EF::ONE;
    let mut acc = EF::ZERO;
    for i in (0..k).rev() {
        let q_i = chunks[i].iter().rev().fold(EF::ZERO, |a, &v| a * x + v);
        acc += prefix[i] * suffix * q_i;
        suffix *= z[i];
    }
    acc * (-F::from_u32(k as u32)).inverse()
}

/// Cross-checks one proof against the Solidity sponge mirror, closed-form quotient recomposition,
/// periodic interpolants, and DAG constraint fold, and exports it in `UniStarkVerifier`'s flat
/// calldata wire format.
pub fn export_proof<A: StarkAir>(
    args: &Args,
    air: &A,
    pinned: &Pinned,
    config: &StarkConfig,
    fri_params: &p3_fri::FriParameters<ChallengeMmcs>,
    proof: &AuxProof<StarkConfig>,
    pis: &[F],
) -> Exported {
    let pcs = config.pcs();
    let log_n = args.log_height;
    let n = 1usize << log_n;
    let k = pinned.num_chunks;
    let w = pinned.width;
    let [num_challenges, aux_width, num_values] = pinned.aux;
    assert_eq!(
        proof.degree_bits,
        log_n + 1,
        "ZK doubles the committed trace"
    );

    let trace_domain = natural_domain(pcs, 2 * n);
    let init_domain = natural_domain(pcs, n);
    let quotient_domain =
        trace_domain.create_disjoint_domain((2 * n) << pinned.log_quotient_chunks);
    assert_eq!(quotient_domain.first_point(), F::GENERATOR);
    let chunk_domains = quotient_domain.split_domains(k);

    let ov = &proof.opened_values;
    let random_vals = ov.random.as_ref().expect("ZK proof has a random opening");
    assert_eq!(random_vals.len(), 5);
    assert_eq!(ov.trace_local.len(), w);
    assert_eq!(ov.trace_next.is_some(), pinned.opens_next);
    assert_eq!(ov.quotient_chunks.len(), k);
    assert!(ov.quotient_chunks.iter().all(|c| c.len() == 5));
    assert_eq!(proof.commitments.aux.is_some(), aux_width > 0);
    assert_eq!(
        (ov.aux_local.len(), ov.aux_next.len()),
        (5 * aux_width, 5 * aux_width)
    );

    // Transcript seed, then the replay: aux challenges, alpha, zeta, and the opening argument under
    // the claims in the order UniStarkVerifier hands them to HidingFriVerifier.
    let shape = AuxStarkShape {
        log_ext_degree: log_n + 1,
        log_degree: log_n,
        main_width: w,
        num_public_values: pinned.num_public,
        num_periodic_columns: pinned.periodic.len(),
        num_quotient_chunks: k,
        opens_main_next_row: pinned.opens_next,
        ood_pow_bits: args.ood_pow_bits,
        num_aux_challenges: num_challenges,
        aux_width,
        num_challenge_values: num_values,
    };
    let mut rec = SeedRecorder::default();
    shape.domain_separator::<F, EF>().seed(&mut rec);
    let stark_seed = rec.0;

    let mut ch = config.initialise_challenger();
    let mut t = crate::aux_stark::transcript::AuxVerifierTranscript::<Challenger, F, EF>::new(
        &mut ch, shape,
    );
    let aux_challenges = t.main_phase::<PcsCommitment>(proof.commitments.trace.clone(), pis);
    let alpha: EF = t
        .constraint_phase::<PcsCommitment>(proof.commitments.aux.clone())
        .expect("constraint phase");
    let zeta: EF = t
        .ood_phase::<PcsCommitment>(proof.commitments.quotient.clone(), proof.ood_pow_witness)
        .expect("ood phase");
    let zeta_next = init_domain.next_point(zeta).expect("two-adic next point");
    let claims =
        crate::aux_stark::opening_claims::<StarkConfig>(proof, trace_domain, zeta, zeta_next);
    // UniStarkVerifier hands every matrix to HidingFriVerifier on the trace-height domain.
    assert!(
        claims
            .iter()
            .flat_map(|c| &c.matrices)
            .all(|m| m.domain.size() == 2 * n)
    );
    let opened = t.delegate(|c| {
        <MyPcs as Pcs<EF, Challenger>>::verify(pcs, claims.clone(), &proof.opening_proof, c)
    });
    t.finish();
    opened.expect("the PCS accepts the claims in UniStarkVerifier's order");

    // Byte-level replay with the Solidity sponge mirror; it must reproduce every challenge.
    let mut s = ByteSponge::new();
    s.observe(&stark_seed);
    s.observe(&commitment_root(&proof.commitments.trace));
    for v in pis {
        s.observe(&v.to_unique_u32().to_le_bytes());
    }
    for (i, &c) in aux_challenges.iter().enumerate() {
        assert_eq!(s.sample_ef(), c, "aux challenge {i}");
    }
    if let Some(aux) = &proof.commitments.aux {
        s.observe(&commitment_root(aux));
    }
    assert_eq!(s.sample_ef(), alpha, "alpha");
    s.observe(&commitment_root(&proof.commitments.quotient));
    assert!(
        s.check_pow(args.ood_pow_bits, proof.ood_pow_witness),
        "ood PoW"
    );
    assert_eq!(s.sample_ef(), zeta, "zeta");
    let pcs_state = s.chaining_state();
    // The PCS verifies from a fresh challenger seeded with the chaining state, exactly as
    // `HidingFriVerifier` starts from `transcriptState`.
    let mut fresh = Challenger::from_hasher(pcs_state.to_vec(), Keccak256Hash {});
    <MyPcs as Pcs<EF, Challenger>>::verify(pcs, claims.clone(), &proof.opening_proof, &mut fresh)
        .expect("PCS accepts from the exported chaining state");

    // Selectors on the unextended trace domain (shift 1, size N).
    let zeta_n = zeta.exp_power_of_2(log_n);
    let z_h = zeta_n - EF::ONE;
    assert!(!z_h.is_zero());
    let g_inv = F::two_adic_generator(log_n).inverse();
    let is_first_row = z_h * (zeta - EF::ONE).inverse();
    let is_last_row = z_h * (zeta - EF::from(g_inv)).inverse();
    let is_transition = zeta - EF::from(g_inv);
    let sels = init_domain.selectors_at_point(zeta);
    assert_eq!(is_first_row, sels.is_first_row);
    assert_eq!(is_last_row, sels.is_last_row);
    assert_eq!(is_transition, sels.is_transition);

    // Quotient recomposition: closed form against Plonky3's general formula.
    let quotient =
        recompose_quotient_from_chunks::<StarkConfig>(&chunk_domains, &ov.quotient_chunks, zeta)
            .expect("recompose");
    assert_eq!(
        closed_form_quotient(zeta_n, log_n, &ov.quotient_chunks),
        quotient
    );

    // Periodic columns: interpolant coefficients + Horner against Plonky3's evaluation.
    let periodic_vals: Vec<EF> = pinned
        .periodic
        .iter()
        .map(|col| {
            let log_p = col.len().trailing_zeros() as usize;
            eval_periodic(
                &periodic_coefficients(col),
                zeta.exp_power_of_2(log_n - log_p),
            )
        })
        .collect();
    if !pinned.periodic.is_empty() {
        let cols = PeriodicColumns::new(&pinned.periodic, n).expect("valid periodic columns");
        assert_eq!(
            init_domain.evaluate_periodic_columns_at(cols, zeta),
            periodic_vals
        );
    }

    // The generated constraint fold must satisfy the same identity the Rust verifier checks.
    let challenge_values = if num_challenges == 0 {
        Vec::new()
    } else {
        air.challenge_values(pis, &aux_challenges)
            .expect("public inputs rejected by the AIR's challenge_values")
    };
    assert_eq!(challenge_values.len(), num_values);
    let aux_local = ext_columns::<F, EF>(&ov.aux_local);
    let aux_next = ext_columns::<F, EF>(&ov.aux_next);
    let zeros = vec![EF::ZERO; w];
    let next_vals = ov.trace_next.as_deref().unwrap_or(&zeros);
    let eval_inputs = EvalInputs {
        local: &ov.trace_local,
        next: next_vals,
        public: pis,
        periodic: &periodic_vals,
        is_first_row,
        is_last_row,
        is_transition,
        aux_local: &aux_local,
        aux_next: &aux_next,
        challenges: &aux_challenges,
        challenge_values: &challenge_values,
    };
    let folded = pinned.dag.fold(&eval_inputs, alpha);
    assert_eq!(folded, quotient * z_h, "generated constraint fold");
    // Program mode runs the same DAG as bytecode; checked for every AIR, emitted or not.
    let program = crate::codegen::program::encode(&pinned.dag, &pinned.program_shape());
    assert_eq!(
        crate::codegen::program::run(&program, &eval_inputs, alpha),
        folded,
        "constraint program fold"
    );
    crate::aux_stark::check_constraints::<StarkConfig, A>(
        air,
        ov,
        pis,
        init_domain,
        &chunk_domains,
        zeta,
        alpha,
        &aux_challenges,
    )
    .expect("constraint check");

    // PCS domain separators (claim counts include the appended random-codeword values).
    let (rand_openings, _) = &proof.opening_proof;
    let mut full_claims = claims.clone();
    for (round, rand_round) in full_claims.iter_mut().zip(rand_openings.iter()) {
        for (mat, rand_mat) in round.matrices.iter_mut().zip(rand_round.iter()) {
            for (pt, rand_pt) in mat.points.iter_mut().zip(rand_mat.iter()) {
                pt.values.extend(rand_pt);
            }
        }
    }
    let mut pcs_rec = SeedRecorder::default();
    PcsShape::from_claims(fri_params, &full_claims)
        .domain_separator::<F, EF>()
        .seed(&mut pcs_rec);
    let log_lde = log_n + 1 + args.fri.log_blowup;
    let log_arities = fold_schedule(
        &[log_lde],
        args.fri.log_blowup + args.fri.log_final_poly_len,
        args.fri.max_log_arity,
    );
    let mut fri_rec = SeedRecorder::default();
    FriShape::with_schedule(fri_params, log_arities.clone(), log_lde)
        .domain_separator::<F, EF>()
        .seed(&mut fri_rec);

    let wire = encode_stark_proof(proof, args.fri.num_queries, log_arities.len());

    let mut scratch = Vec::new();
    let mut pcs_points = Vec::new();
    for point in [zeta, zeta_next] {
        push_ef_le(&mut pcs_points, &mut scratch, point);
    }

    Exported {
        public_inputs: pis.iter().map(|v| v.as_canonical_u32()).collect(),
        bytes: wire.bytes,
        layout: wire.layout,
        sections: wire.sections,
        pcs_offset: wire.pcs_offset,
        aux_challenges,
        challenge_values,
        alpha,
        zeta,
        pcs_state,
        pcs_commitments: wire.pcs_commitments,
        pcs_points,
        stark_seed,
        pcs_seed: pcs_rec.0,
        fri_seed: fri_rec.0,
        log_arities,
    }
}

#[cfg(test)]
mod tests {
    use p3_air::{Air, BaseAir, PermutationAirBuilder};

    use super::{proven_bits, proven_security, security_params, security_report};
    use crate::aux_stark::AuxAir;
    use crate::synthetic::SyntheticAir;
    use crate::{EF, F, FriConfig};

    /// A [`SyntheticAir`] with an aux phase whose argument is stated to have `bits` of soundness.
    struct Stated {
        air: SyntheticAir,
        bits: f64,
    }

    impl BaseAir<F> for Stated {
        fn width(&self) -> usize {
            BaseAir::<F>::width(&self.air)
        }
        fn main_next_row_columns(&self) -> Vec<usize> {
            BaseAir::<F>::main_next_row_columns(&self.air)
        }
    }

    impl AuxAir<F, EF> for Stated {
        fn num_aux_challenges(&self) -> usize {
            AuxAir::<F, EF>::num_aux_challenges(&self.air)
        }
        fn aux_width(&self) -> usize {
            AuxAir::<F, EF>::aux_width(&self.air)
        }
        fn aux_soundness_bits(&self, _: usize) -> Option<f64> {
            Some(self.bits)
        }
    }

    impl<AB: PermutationAirBuilder<F = F>> Air<AB> for Stated
    where
        SyntheticAir: Air<AB>,
    {
        fn eval(&self, builder: &mut AB) {
            self.air.eval(builder);
        }
    }

    const LOG_HEIGHT: usize = 10;
    const FRI: FriConfig = FriConfig {
        log_blowup: 6,
        log_final_poly_len: 0,
        max_log_arity: 3,
        num_queries: 24,
        batch_pow_bits: 0,
        commit_pow_bits: 0,
        query_pow_bits: 16,
    };

    fn stated(bits: f64) -> Stated {
        Stated {
            air: SyntheticAir {
                width: 4,
                aux_width: 1,
                degree: 3,
            },
            bits,
        }
    }

    fn bits(air: &Stated) -> usize {
        proven_bits::<Stated>(air, LOG_HEIGHT, &FRI, 0)
    }

    /// In the list-decoding regime the aux challenges are drawn against every codeword in the
    /// main trace's decoding list, so an argument exactly as strong as the STARK rounds pays the
    /// list size and lowers the total.
    #[test]
    fn aux_argument_pays_the_list_size() {
        let stark = proven_security::<Stated>(&stated(0.0), LOG_HEIGHT, &FRI, 0);
        assert!(
            stark.list_decoding_bits > stark.unique_decoding_bits,
            "the configuration must be won by list decoding: {stark:?}"
        );
        let total = stark.security_bits();
        let at_par = bits(&stated(total as f64));
        assert!(at_par < total, "{at_par} >= {total}");
        assert!(at_par >= stark.unique_decoding_bits);
    }

    /// A strong argument leaves the STARK rounds binding, and a weak one binds at its own value.
    #[test]
    fn aux_argument_bounds() {
        let stark = proven_security::<Stated>(&stated(0.0), LOG_HEIGHT, &FRI, 0).security_bits();
        assert_eq!(bits(&stated(1000.0)), stark);
        assert_eq!(bits(&stated(20.0)), 20);
    }

    /// The per-regime report `proven_bits` reads reproduces `p3-uni-stark`'s own numbers.
    #[test]
    fn report_matches_proven_security() {
        for fri in [
            FRI,
            FriConfig {
                log_blowup: 2,
                num_queries: 60,
                ..FRI
            },
        ] {
            for log_height in [4, LOG_HEIGHT, 16] {
                let air = stated(0.0);
                let stark = security_params(&air, log_height, &fri, 0);
                let report = security_report(&stark, log_height + 1);
                let expected = proven_security(&air, log_height, &fri, 0);
                assert_eq!(
                    report.udr.security_bits() as usize,
                    expected.unique_decoding_bits
                );
                assert_eq!(
                    report
                        .ldr
                        .as_ref()
                        .map_or(0, |r| r.security_bits() as usize),
                    expected.list_decoding_bits
                );
            }
        }
    }

    /// CMS19 database query scale (>= 64.0 bits) and 248-bit leaf salt HVZK bound (> 112 bits)
    /// for the pinned `Rescue24Withdraw128Verifier` profile (`b=11, q=21, f=64, ood=0`).
    #[test]
    fn rescue24_128_meets_classical_128_and_database_scale_64() {
        use crate::examples::rescue24_withdraw::{
            LOG_TRACE_HEIGHT, PRODUCTION_128_FRI, Rescue24WithdrawAir,
        };
        let air = Rescue24WithdrawAir::new(1, LOG_TRACE_HEIGHT);
        let classical = proven_bits(&air, LOG_TRACE_HEIGHT, &PRODUCTION_128_FRI, 0);
        let rbr = super::rbr_soundness_bits(&air, LOG_TRACE_HEIGHT, &PRODUCTION_128_FRI, 0);
        let qrom = super::qrom_soundness_bits(&air, LOG_TRACE_HEIGHT, &PRODUCTION_128_FRI, 0);
        let salt_qrom = super::qrom_salt_hvzk_bits(LOG_TRACE_HEIGHT, &PRODUCTION_128_FRI, 2);
        assert_eq!(classical, 128, "classical={classical}");
        assert!(rbr >= 131.0, "uncapped RBR={rbr:.2} must exceed 131.0 bits");
        assert!(
            qrom >= 64.0,
            "database scale={qrom:.2} must be >= 64.0 bits"
        );
        assert!(
            salt_qrom >= 112.0,
            "248-bit salt QROM HVZK={salt_qrom:.2} must be >= 112.0 bits"
        );
    }
}
