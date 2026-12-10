//! Plonky3 uni-STARK (`HidingFriPcs`, KoalaBear^5, Keccak-256) exporter and constraint compiler.
//!
//! Thin CLI wrapper around [`monad_pq_prover::stark_gen`] for the built-in differential-test AIRs
//! (`fib`, `mix`, `bool`, `sha256`), the challenge-phase test AIRs (`logup`, `bignum`, `rsa2048`) and the
//! reference statements (`rescue24` withdrawal, `dkim` email).
//!
//! Proving uses the streaming PCS (`monad_pq_prover::stream`) by default. `--no-stream` selects the
//! stock `HidingFriPcs` prover, which holds every LDE in memory. Both produce the same proofs and
//! fixtures.

mod airs;
mod aux_airs;

use std::env;
use std::path::PathBuf;

use airs::{BoolAir, CubicMixAir, FibonacciAir, bool_trace, cubic_mix_trace, fibonacci_trace};
use aux_airs::{BignumAir, LogupAir, bignum_trace, logup_trace};
use monad_pq_prover::FriConfig;
use monad_pq_prover::examples::dkim_email::{self, DkimAir, fixtures};
use monad_pq_prover::examples::rescue24_withdraw::{
    Rescue24WithdrawAir, fixtures::rescue24_withdraw_trace,
};
use monad_pq_prover::rsa2048::{self, air::Rsa2048Air};
use monad_pq_prover::sha256::blocks_air::{Sha256BlocksAir, demo_blocks, sha256_blocks_trace};
use monad_pq_prover::stark_gen::{Args, Randomness, run, run_with_hook};
use monad_pq_prover::stream::Streaming;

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
    let opt_path = |flag: &str| {
        argv.windows(2)
            .find(|w| w[0] == flag)
            .map(|w| PathBuf::from(&w[1]))
    };
    let seed = argv
        .windows(2)
        .find(|w| w[0] == "--seed")
        .map(|w| w[1].parse::<u64>().expect("--seed expects an integer"));
    let air = get("--air", "fib");
    let default_name = match air.as_str() {
        "fib" => "FibonacciStarkVerifier",
        "mix" => "CubicMixStarkVerifier",
        "bool" => "BoolStarkVerifier",
        "logup" => "LogupStarkVerifier",
        "bignum" => "BignumStarkVerifier",
        "rsa2048" => "Rsa2048StarkVerifier",
        "rescue24" => "Rescue24TestStarkVerifier",
        "sha256" => "Sha256BlocksStarkVerifier",
        "dkim" => "DkimEmailVerifier",
        other => panic!(
            "unknown --air {other} (expected fib, mix, bool, sha256, logup, bignum, rsa2048, rescue24 or dkim)"
        ),
    };
    // Regeneration command recorded in the fixture; output paths are left to the caller.
    let mut command = vec!["monad-pq-stark".to_string()];
    let mut it = argv.iter();
    while let Some(a) = it.next() {
        if a == "--out-dir" || a == "--sol-out" {
            it.next();
        } else if a != "--write-layout" && a != "--no-stream" {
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
        randomness: seed.map_or(Randomness::FreshOs, Randomness::DeterministicFixture),
        num_proofs: num("--proofs", "1"),
        contract_name: get("--contract-name", default_name),
        import_prefix: get("--import-prefix", "../../../src/"),
        sol_out: opt_path("--sol-out"),
        out_dir: opt_path("--out-dir"),
        write_layout: argv.iter().any(|a| a == "--write-layout"),
        program: argv.iter().any(|a| a == "--program"),
        air,
        command: command.join(" "),
        streaming: (!argv.iter().any(|a| a == "--no-stream")).then(Streaming::default),
    }
}

fn main() {
    let args = parse_args();
    let argv: Vec<String> = env::args().collect();
    let blocks: usize = argv
        .windows(2)
        .find(|w| w[0] == "--blocks")
        .map_or(1, |w| w[1].parse().expect("--blocks expects an integer"));
    let n = 1usize << args.log_height;
    match args.air.as_str() {
        "fib" => run(&args, &FibonacciAir, "FibonacciAir", None, |i| {
            fibonacci_trace(i as u32, i as u32 + 1, n)
        }),
        "mix" => run(&args, &CubicMixAir::new(), "CubicMixAir", None, |i| {
            let b = 1 + 4 * i as u32;
            cubic_mix_trace([b, b + 1, b + 2, b + 3], n)
        }),
        "bool" => run(&args, &BoolAir, "BoolAir", None, |i| {
            bool_trace(1 + i as u32, n)
        }),
        "sha256" => run(
            &args,
            &Sha256BlocksAir::new(),
            "Sha256BlocksAir",
            None,
            |i| sha256_blocks_trace(args.log_height, &demo_blocks(blocks, i as u64)),
        ),
        "logup" => run(&args, &LogupAir::new(), "LogupAir", None, |i| {
            logup_trace(1 + i as u32, n)
        }),
        "bignum" => run_with_hook(
            &args,
            &BignumAir,
            "BignumAir",
            (
                "BignumChallengeValues",
                "test/stark/BignumChallengeValues.sol",
            ),
            |i| bignum_trace(1 + i as u32, n),
        ),
        "rsa2048" => {
            assert_eq!(
                args.log_height,
                rsa2048::air::LOG_HEIGHT,
                "--air rsa2048 requires --log-height 13"
            );
            run_with_hook(
                &args,
                &Rsa2048Air::new(),
                "Rsa2048Air",
                (
                    "Rsa2048ChallengeValues",
                    "test/stark/Rsa2048ChallengeValues.sol",
                ),
                |i| {
                    let (n, s, digest) = rsa2048::test_vector(i % rsa2048::num_test_vectors());
                    (
                        rsa2048::air::main_trace(n, s),
                        rsa2048::air::public_inputs(n, &digest),
                    )
                },
            );
        }
        "rescue24" => {
            assert_eq!(
                args.log_height, 9,
                "--air rescue24 requires --log-height 9 (2^9 = 512 rows)"
            );
            let air = Rescue24WithdrawAir::new(1, args.log_height);
            run(
                &args,
                &air,
                "Rescue24WithdrawAir",
                Some((
                    "Rescue24WithdrawVerifier",
                    "examples/rescue24-withdraw/src/Rescue24WithdrawVerifier.sol",
                )),
                |i| rescue24_withdraw_trace(&air, i),
            );
        }
        "dkim" => {
            assert_eq!(
                args.log_height,
                dkim_email::layout::LOG_HEIGHT,
                "--air dkim requires --log-height 14"
            );
            run_with_hook(
                &args,
                &DkimAir::new(),
                "DkimAir",
                (
                    "DkimChallengeValues",
                    "examples/dkim-email/src/DkimChallengeValues.sol",
                ),
                |i| {
                    let (_, bytes) = fixtures::FIXTURES[i % fixtures::FIXTURES.len()];
                    dkim_email::main_trace(&fixtures::fixture(bytes).input).expect("fixture")
                },
            );
        }
        _ => unreachable!(),
    }
}
