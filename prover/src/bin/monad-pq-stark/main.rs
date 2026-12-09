//! Plonky3 uni-STARK (`HidingFriPcs`, KoalaBear^5, Keccak-256) exporter and constraint compiler.
//!
//! For a test AIR this binary proves with `p3-uni-stark` and checks every proof with Plonky3's own
//! verifier. It then replays the transcript with a byte-level mirror of the Solidity sponge and
//! cross-checks every value `UniStarkVerifier` derives (challenges, the PCS chaining state, the
//! opening-claim order, selectors, periodic values, the closed-form quotient recomposition and the
//! generated constraint fold) against Plonky3 before writing:
//! - a differential-test fixture in `UniStarkVerifier`'s flat proof format, and
//! - the Solidity verifier generated for the AIR and configuration.

mod airs;
mod codegen;
mod rescue24;
mod sponge;

use std::env;
use std::fs;
use std::path::PathBuf;

use airs::{BoolAir, CubicMixAir, FibonacciAir, bool_trace, cubic_mix_trace, fibonacci_trace};
use codegen::{Dag, EmitParams, EvalInputs, emit_contract, eval_periodic, periodic_coefficients};
use rescue24::{Rescue24WithdrawAir, rescue24_withdraw_trace};
use monad_pq_prover::{
    ChallengeMmcs, Challenger, EF, F, FriConfig, MyPcs, PcsCommitment, SeedRecorder, build_pcs, commitment_root,
    encode_pcs_proof, hex_bytes, push_ef_le, push_field_le,
};
use p3_air::{Air, AirLayout, BaseAir, SymbolicAirBuilder, capture_symbolic_constraints};
use p3_commit::{
    CommitmentOpening, MatrixOpening, PeriodicColumns, Pcs, PointOpening, PolynomialSpace,
};
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField};
use p3_fri::{FriShape, PcsShape, fold_schedule};
use p3_keccak::Keccak256Hash;
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::{
    AirConstraints, QuotientAir, StarkConfig, StarkGenericConfig, StarkShape,
    StarkVerifierTranscript, VerifierConstraintFolder, prove, recompose_quotient_from_chunks,
    verify, verify_constraints,
};
use rand::{RngExt, SeedableRng};
use rand::rngs::StdRng;
use serde_json::{Map, Value, json};
use sponge::ByteSponge;

type SC = StarkConfig<MyPcs, EF, Challenger>;

fn natural_domain(pcs: &MyPcs, degree: usize) -> <MyPcs as Pcs<EF, Challenger>>::Domain {
    <MyPcs as Pcs<EF, Challenger>>::natural_domain_for_degree(pcs, degree)
}

const PLONKY3_REV: &str = "0d803737b681774186cd283b1fd2d8e493655c82";

struct Args {
    air: String,
    log_height: usize,
    fri: FriConfig,
    ood_pow_bits: usize,
    /// Optional deterministic seed for reproducible public test fixtures. When omitted, fresh OS
    /// entropy is used for PCS salts and masks (required for private witnesses).
    seed: Option<u64>,
    num_proofs: usize,
    contract_name: String,
    import_prefix: String,
    sol_out: Option<PathBuf>,
    out_dir: Option<PathBuf>,
    write_layout: bool,
    command: String,
}

fn parse_args() -> Args {
    let argv: Vec<String> = env::args().skip(1).collect();
    let get = |flag: &str, default: &str| -> String {
        argv.windows(2)
            .find(|w| w[0] == flag)
            .map(|w| w[1].clone())
            .unwrap_or_else(|| default.to_string())
    };
    let num = |flag: &str, default: &str| -> usize {
        get(flag, default)
            .parse()
            .unwrap_or_else(|_| panic!("{flag} expects an integer"))
    };
    let opt_path = |flag: &str| argv.windows(2).find(|w| w[0] == flag).map(|w| PathBuf::from(&w[1]));
    let seed = argv
        .windows(2)
        .find(|w| w[0] == "--seed")
        .map(|w| w[1].parse::<u64>().expect("--seed expects an integer"));
    let air = get("--air", "fib");
    let default_name = match air.as_str() {
        "fib" => "FibonacciStarkVerifier",
        "mix" => "CubicMixStarkVerifier",
        "bool" => "BoolStarkVerifier",
        "rescue24" => "Rescue24TestStarkVerifier",
        other => panic!("unknown --air {other} (expected fib, mix, bool or rescue24)"),
    };
    // Regeneration command recorded in the fixture; output paths are left to the caller.
    let mut command = vec!["monad-pq-stark".to_string()];
    let mut it = argv.iter();
    while let Some(a) = it.next() {
        if a == "--out-dir" || a == "--sol-out" {
            it.next();
        } else if a != "--write-layout" {
            command.push(a.clone());
        }
    }
    Args {
        log_height: num("--log-height", "6"),
        fri: FriConfig {
            log_blowup: num("--log-blowup", "2"),
            log_final_poly_len: num("--log-final-poly", "2"),
            max_log_arity: num("--max-log-arity", "3"),
            num_queries: num("--queries", "8"),
            batch_pow_bits: num("--batch-pow", "8"),
            commit_pow_bits: num("--commit-pow", "8"),
            query_pow_bits: num("--query-pow", "8"),
        },
        ood_pow_bits: num("--ood-pow", "8"),
        seed,
        num_proofs: num("--proofs", "1"),
        contract_name: get("--contract-name", default_name),
        import_prefix: get("--import-prefix", "../../../src/"),
        sol_out: opt_path("--sol-out"),
        out_dir: opt_path("--out-dir"),
        write_layout: argv.iter().any(|a| a == "--write-layout"),
        air,
        command: command.join(" "),
    }
}

fn fresh_rng(seed: Option<u64>, proof_idx: usize) -> StdRng {
    match seed {
        Some(s) => StdRng::seed_from_u64(s.wrapping_add(proof_idx as u64)),
        None => {
            let mut os_seed = [0u8; 32];
            rand::rng().fill(&mut os_seed);
            StdRng::from_seed(os_seed)
        }
    }
}

fn main() {
    let args = parse_args();
    let n = 1usize << args.log_height;
    match args.air.as_str() {
        "fib" => run(&args, &FibonacciAir, "FibonacciAir", None, |i| {
            fibonacci_trace(i as u32, i as u32 + 1, n)
        }),
        "mix" => run(&args, &CubicMixAir::new(), "CubicMixAir", None, |i| {
            let b = 1 + 4 * i as u32;
            cubic_mix_trace([b, b + 1, b + 2, b + 3], n)
        }),
        "bool" => run(&args, &BoolAir, "BoolAir", None, |i| bool_trace(1 + i as u32, n)),
        "rescue24" => {
            assert_eq!(args.log_height, 9, "--air rescue24 requires --log-height 9 (2^9 = 512 rows)");
            let air = Rescue24WithdrawAir::new(1, args.log_height);
            run(&args, &air, "Rescue24WithdrawAir", Some("Rescue24WithdrawVerifier"), |i| {
                rescue24_withdraw_trace(&air, i)
            });
        }
        _ => unreachable!(),
    }
}

/// Everything `UniStarkVerifier` pins at deployment, derived once from the AIR and configuration.
struct Pinned {
    dag: Dag,
    periodic: Vec<Vec<F>>,
    air_digest: [u8; 32],
    width: usize,
    num_public: usize,
    opens_next: bool,
    log_quotient_chunks: usize,
    num_chunks: usize,
}

/// One proof in `UniStarkVerifier`'s flat wire format, plus the PCS-level view of it.
struct Exported {
    public_inputs: Vec<u32>,
    bytes: Vec<u8>,
    layout: Vec<Value>,
    sections: Map<String, Value>,
    pcs_offset: usize,
    alpha: EF,
    zeta: EF,
    pcs_state: [u8; 32],
    pcs_commitments: Vec<String>,
    pcs_claims: Vec<u8>,
    stark_seed: Vec<u8>,
    pcs_seed: Vec<u8>,
    fri_seed: Vec<u8>,
    log_arities: Vec<usize>,
}

fn ef_json(e: EF) -> Value {
    let coeffs: &[F] = e.as_basis_coefficients_slice();
    json!(coeffs.iter().map(|c| c.as_canonical_u32()).collect::<Vec<_>>())
}

fn run<A>(
    args: &Args,
    air: &A,
    air_name: &str,
    base_contract: Option<&str>,
    gen_trace: impl Fn(usize) -> (RowMajorMatrix<F>, Vec<F>),
)
where
    A: BaseAir<F>
        + QuotientAir<SC>
        + Air<SymbolicAirBuilder<F>>
        + for<'a> Air<VerifierConstraintFolder<'a, SC>>
        + for<'a> Air<p3_air::DebugConstraintBuilder<'a, F>>,
{
    let log_n = args.log_height;
    let n = 1usize << log_n;

    // Shapes this verifier family supports; anything else is rejected before code generation.
    assert_eq!(air.preprocessed_width(), 0, "preprocessed columns are not supported");
    assert!(
        air.public_boundary_io().is_empty(),
        "uni-stark binds public values only through AIR constraints"
    );
    let layout = AirLayout::from_air(air);
    let symbolic = capture_symbolic_constraints::<F, F>(layout, |b| air.eval(b));
    assert!(
        symbolic.extension_constraints().is_empty(),
        "extension-field constraints are not supported"
    );
    let dag = Dag::build(symbolic.base_constraints()).unwrap_or_else(|e| panic!("{e}"));
    assert!(!dag.roots.is_empty(), "AIR must declare at least one constraint");
    let constraints = AirConstraints::<F>::evaluate(air, layout);
    assert!(
        constraints.check_next_row_reads().is_ok(),
        "the AIR reads next-row columns it does not declare"
    );
    let opens_next = !air.main_next_row_columns().is_empty();
    assert!(opens_next || !dag.reads_next_row());
    assert!(dag.max_main_col().is_none_or(|c| c < air.width()));
    let periodic: Vec<Vec<F>> = air.periodic_columns().into_owned();
    for col in &periodic {
        assert!(col.len().is_power_of_two() && col.len() <= n, "periodic period must divide N");
    }

    // Fail fast on every Solidity constructor invariant before proving or emitting code.
    let mut rng0 = fresh_rng(args.seed, 0);
    let (pcs0, _) = build_pcs(&mut rng0, &args.fri);
    let log_quotient_chunks = constraints.log_num_quotient_chunks(natural_domain(&pcs0, n), 1);
    let log_zk_chunks = log_quotient_chunks + 1;
    let log_lde = log_n + 1 + args.fri.log_blowup;
    let final_h = args.fri.log_blowup + args.fri.log_final_poly_len;
    assert!(log_n > 0 && air.width() > 0 && air.width() <= 4096, "unsupported trace shape");
    assert!(air.num_public_values() <= 4096, "num_public_values exceeds 4096");
    assert!(log_zk_chunks <= 3, "ZK quotient chunks ({}) exceed Solidity limit of 8 (degree > 4)", 1 << log_zk_chunks);
    assert!(log_n + log_zk_chunks <= 24, "log_height + log_zk_chunks exceeds 24");
    assert!(args.fri.log_blowup > 0 && args.fri.num_queries > 0, "blowup and queries must be positive");
    assert!(log_lde <= 24 && log_lde >= final_h, "LDE height out of Solidity bounds");
    assert!(
        args.ood_pow_bits <= 30
            && args.fri.batch_pow_bits <= 30
            && args.fri.commit_pow_bits <= 30
            && args.fri.query_pow_bits <= 30,
        "PoW bits must be <= 30"
    );
    let max_points = if opens_next { 2 } else { 1 };
    assert!(
        n >= 2 * (5 * max_points + args.fri.num_queries),
        "trace height {n} fails HidingFriPcs hiding budget"
    );
    let schedule = fold_schedule(&[log_lde], final_h, args.fri.max_log_arity);
    assert!(
        schedule.len() <= 64 && schedule.iter().all(|&la| (1..=3).contains(&la)),
        "derived FRI log_arities {schedule:?} exceed Solidity verifier limit (each must be in 1..=3)"
    );
    if args.fri.log_blowup < 5 || args.fri.num_queries < 20 {
        eprintln!(
            "note: fast test-fixture FRI parameters (log_blowup={}, queries={}); \
             compute proven security bits with p3-security before production deployment",
            args.fri.log_blowup, args.fri.num_queries
        );
    }

    let pinned = Pinned {
        air_digest: dag.digest(air.width(), air.num_public_values(), &periodic),
        dag,
        periodic,
        width: air.width(),
        num_public: air.num_public_values(),
        opens_next,
        log_quotient_chunks,
        num_chunks: 1 << log_zk_chunks,
    };

    let mut exported = Vec::new();
    for i in 0..args.num_proofs {
        let mut rng = fresh_rng(args.seed, i);
        let (pcs, fri_params) = build_pcs(&mut rng, &args.fri);
        let config = SC::new(pcs, Challenger::from_hasher(vec![], Keccak256Hash {}))
            .with_ood_proof_of_work_bits(args.ood_pow_bits);
        let (trace, pis) = gen_trace(i);
        assert_eq!(trace.height(), n);
        let proof = prove(&config, air, trace, &pis).expect("prove");
        verify(&config, air, &proof, &pis).expect("Plonky3 must accept its own proof");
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
        },
    );

    let proof_json = |e: &Exported| {
        json!({
            "public_inputs": e.public_inputs,
            "proof": hex_bytes(&e.bytes),
        })
    };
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
        "public_inputs": first.public_inputs,
        "proof": hex_bytes(&first.bytes),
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
            "claims": hex_bytes(&first.pcs_claims),
        },
        "more_proofs": exported[1..].iter().map(proof_json).collect::<Vec<_>>(),
    });

    if let Some(path) = &args.sol_out {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).expect("mkdir");
        }
        fs::write(path, &contract).expect("write contract");
    }
    match &args.out_dir {
        Some(dir) => {
            fs::create_dir_all(dir).expect("mkdir");
            fs::write(dir.join("fixture.json"), serde_json::to_string_pretty(&report).unwrap())
                .unwrap();
            if args.write_layout {
                fs::write(dir.join("layout.json"), serde_json::to_string(&first.layout).unwrap())
                    .unwrap();
            }
        }
        None if args.sol_out.is_none() => {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
        }
        None => {}
    }
    eprintln!(
        "{air_name}: N=2^{log_n}, W={}, {} constraints, {} quotient chunks, {} proof(s), proof {} bytes, all cross-checks passed",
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
fn closed_form_quotient(zeta_n: EF, log_n: usize, chunks: &[Vec<EF>]) -> EF {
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

fn export_proof<A>(
    args: &Args,
    air: &A,
    pinned: &Pinned,
    config: &SC,
    fri_params: &p3_fri::FriParameters<ChallengeMmcs>,
    proof: &p3_uni_stark::Proof<SC>,
    pis: &[F],
) -> Exported
where
    A: BaseAir<F> + for<'a> Air<VerifierConstraintFolder<'a, SC>>,
{
    let pcs = config.pcs();
    let log_n = args.log_height;
    let n = 1usize << log_n;
    let k = pinned.num_chunks;
    let w = pinned.width;
    assert_eq!(proof.degree_bits, log_n + 1, "ZK doubles the committed trace");

    let trace_domain = natural_domain(pcs, 2 * n);
    let init_domain = natural_domain(pcs, n);
    let quotient_domain = trace_domain.create_disjoint_domain((2 * n) << pinned.log_quotient_chunks);
    assert_eq!(quotient_domain.first_point(), F::GENERATOR);
    let chunk_domains = quotient_domain.split_domains(k);

    let ov = &proof.opened_values;
    let random_vals = ov.random.as_ref().expect("ZK proof has a random opening");
    assert_eq!(random_vals.len(), 5);
    assert_eq!(ov.trace_local.len(), w);
    assert_eq!(ov.trace_next.is_some(), pinned.opens_next);
    assert_eq!(ov.quotient_chunks.len(), k);
    assert!(ov.quotient_chunks.iter().all(|c| c.len() == 5));
    assert!(ov.preprocessed.is_none());
    let rand_com: PcsCommitment = proof.commitments.random.clone().expect("ZK proof has a random commitment");

    // Transcript seed, then the Plonky3 replay: alpha, zeta, and the opening argument under the
    // claims in the order UniStarkVerifier hands them to HidingFriVerifier.
    let shape = StarkShape::new::<F, A>(air, 0, log_n + 1, log_n, k, true, args.ood_pow_bits);
    let mut rec = SeedRecorder::default();
    shape.domain_separator::<F, EF>().seed(&mut rec);
    let stark_seed = rec.0;

    let mut ch = config.initialise_challenger();
    let mut t = StarkVerifierTranscript::<Challenger, F, EF>::new(&mut ch, shape);
    let alpha: EF = t
        .constraint_phase(proof.commitments.trace.clone(), None, pis)
        .expect("constraint phase");
    let zeta: EF = t
        .ood_phase(
            proof.commitments.quotient_chunks.clone(),
            Some(rand_com.clone()),
            proof.ood_pow_witness,
        )
        .expect("ood phase");
    let zeta_next = init_domain.next_point(zeta).expect("two-adic next point");
    let mut trace_points = vec![PointOpening { point: zeta, values: ov.trace_local.clone() }];
    if let Some(next) = &ov.trace_next {
        trace_points.push(PointOpening { point: zeta_next, values: next.clone() });
    }
    let claims = vec![
        CommitmentOpening {
            commitment: rand_com.clone(),
            matrices: vec![MatrixOpening {
                domain: trace_domain,
                points: vec![PointOpening { point: zeta, values: random_vals.clone() }],
            }],
        },
        CommitmentOpening {
            commitment: proof.commitments.trace.clone(),
            matrices: vec![MatrixOpening { domain: trace_domain, points: trace_points }],
        },
        CommitmentOpening {
            commitment: proof.commitments.quotient_chunks.clone(),
            matrices: ov
                .quotient_chunks
                .iter()
                .map(|v| MatrixOpening {
                    domain: trace_domain,
                    points: vec![PointOpening { point: zeta, values: v.clone() }],
                })
                .collect(),
        },
    ];
    let opened = t.delegate(|c| <MyPcs as Pcs<EF, Challenger>>::verify(pcs, claims.clone(), &proof.opening_proof, c));
    t.finish();
    opened.expect("Plonky3's PCS accepts the claims in UniStarkVerifier's order");

    // Byte-level replay with the Solidity sponge mirror; it must reproduce every challenge.
    let mut s = ByteSponge::new();
    s.observe(&stark_seed);
    s.observe(&commitment_root(&proof.commitments.trace));
    for v in pis {
        s.observe(&v.to_unique_u32().to_le_bytes());
    }
    assert_eq!(s.sample_ef(), alpha, "alpha");
    s.observe(&commitment_root(&proof.commitments.quotient_chunks));
    s.observe(&commitment_root(&rand_com));
    assert!(s.check_pow(args.ood_pow_bits, proof.ood_pow_witness), "ood PoW");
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
    let quotient = recompose_quotient_from_chunks::<SC>(&chunk_domains, &ov.quotient_chunks, zeta)
        .expect("recompose");
    assert_eq!(closed_form_quotient(zeta_n, log_n, &ov.quotient_chunks), quotient);

    // Periodic columns: interpolant coefficients + Horner against Plonky3's evaluation.
    let periodic_vals: Vec<EF> = pinned
        .periodic
        .iter()
        .map(|col| {
            let log_p = col.len().trailing_zeros() as usize;
            eval_periodic(&periodic_coefficients(col), zeta.exp_power_of_2(log_n - log_p))
        })
        .collect();
    if !pinned.periodic.is_empty() {
        let cols = PeriodicColumns::new(&pinned.periodic, n).expect("valid periodic columns");
        assert_eq!(init_domain.evaluate_periodic_columns_at(cols, zeta), periodic_vals);
    }

    // The generated constraint fold must satisfy the same identity Plonky3 checks.
    let zeros = vec![EF::ZERO; w];
    let next_vals = ov.trace_next.as_deref().unwrap_or(&zeros);
    let folded = pinned.dag.fold(
        &EvalInputs {
            local: &ov.trace_local,
            next: next_vals,
            public: pis,
            periodic: &periodic_vals,
            is_first_row,
            is_last_row,
            is_transition,
        },
        alpha,
    );
    assert_eq!(folded, quotient * z_h, "generated constraint fold");
    verify_constraints::<SC, A, String>(
        air,
        0,
        &ov.trace_local,
        next_vals,
        None,
        None,
        &periodic_vals,
        pis,
        init_domain,
        zeta,
        alpha,
        quotient,
    )
    .expect("Plonky3 constraint check");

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

    // Flat proof: commitments, OOD PoW witness, opened values, then the PCS opening proof.
    let mut bytes = Vec::new();
    let mut layout = Vec::new();
    let mut sections = Map::new();
    let mut section = |name: &str, start: usize, end: usize| {
        sections.insert(name.to_string(), json!([start, end]));
    };
    let pcs_commitments: Vec<String> = [&rand_com, &proof.commitments.trace, &proof.commitments.quotient_chunks]
        .iter()
        .map(|c| {
            bytes.extend_from_slice(&commitment_root(c));
            hex_bytes(&commitment_root(c))
        })
        .collect();
    section("random_commitment", 0, 32);
    section("trace_commitment", 32, 64);
    section("quotient_commitment", 64, 96);
    push_field_le(&mut bytes, &mut layout, proof.ood_pow_witness);
    section("ood_pow", 96, 100);
    let put = |name: &str, vals: &[EF], bytes: &mut Vec<u8>, layout: &mut Vec<Value>| {
        let start = bytes.len();
        for &v in vals {
            push_ef_le(bytes, layout, v);
        }
        (name.to_string(), start, bytes.len())
    };
    let mut opened_sections = vec![
        put("opened_random", random_vals, &mut bytes, &mut layout),
        put("opened_trace_local", &ov.trace_local, &mut bytes, &mut layout),
    ];
    if let Some(next) = &ov.trace_next {
        opened_sections.push(put("opened_trace_next", next, &mut bytes, &mut layout));
    }
    let flat_chunks: Vec<EF> = ov.quotient_chunks.iter().flatten().copied().collect();
    opened_sections.push(put("opened_quotient", &flat_chunks, &mut bytes, &mut layout));
    for (name, s, e) in opened_sections {
        section(&name, s, e);
    }
    let pcs_offset = bytes.len();
    let wire = encode_pcs_proof(&proof.opening_proof, args.fri.num_queries, log_arities.len());
    for mut entry in wire.layout {
        let off = entry["offset"].as_u64().unwrap() as usize + pcs_offset;
        entry["offset"] = json!(off);
        layout.push(entry);
    }
    for (name, range) in &wire.sections {
        let r = range.as_array().unwrap();
        let (s, e) = (r[0].as_u64().unwrap() as usize, r[1].as_u64().unwrap() as usize);
        section(&format!("pcs_{name}"), s + pcs_offset, e + pcs_offset);
    }
    bytes.extend_from_slice(&wire.bytes);

    // HidingFriVerifier claims blob for the same opening: per commitment, matrix and point,
    // the point followed by its claimed values.
    let mut pcs_claims = Vec::new();
    let mut scratch = Vec::new();
    for round in &claims {
        for mat in &round.matrices {
            for pt in &mat.points {
                push_ef_le(&mut pcs_claims, &mut scratch, pt.point);
                for &v in &pt.values {
                    push_ef_le(&mut pcs_claims, &mut scratch, v);
                }
            }
        }
    }

    Exported {
        public_inputs: pis.iter().map(|v| v.as_canonical_u32()).collect(),
        bytes,
        layout,
        sections,
        pcs_offset,
        alpha,
        zeta,
        pcs_state,
        pcs_commitments,
        pcs_claims,
        stark_seed,
        pcs_seed: pcs_rec.0,
        fri_seed: fri_rec.0,
        log_arities,
    }
}
