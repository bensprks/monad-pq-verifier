//! Experiment 03: the `whir-open-2^k` workload with Plonky3's WHIR.
//!
//! Subcommands:
//!   config  derive a proven (Johnson-regime) configuration and print every error term
//!   prove   make N proofs from independent randomness, check each with Plonky3's verifier,
//!           and write the EVM calldata, the field layout and the verifier's sponge trace
//!   bench   time commit + open (and, separately, grinding) for one configuration
//!   zk      plain against hiding (HVZK) WHIR at the same parameters: prover time, proof size
//!
//! Options common to all: --k --lir --ff --arity {2,4} --digest {32,20} --pow BITS
//!   --profile {100,128} [--security-level L] [--ext 5]

use std::time::Instant;

use whir_open::params::{self, Params};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("help");
    let params = Params::parse(&args[2.min(args.len())..]);
    match cmd {
        "config" => {
            let report = params::dispatch_config(&params);
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
        }
        "prove" => {
            let t = Instant::now();
            params::dispatch_prove(&params);
            eprintln!("done in {:.1} s", t.elapsed().as_secs_f64());
        }
        "bench" => {
            let report = params::dispatch_bench(&params);
            println!("{}", serde_json::to_string(&report).unwrap());
        }
        "zk" => {
            let get = |flag: &str, default: usize| {
                args.iter().position(|a| a == flag).map(|i| args[i + 1].parse().unwrap()).unwrap_or(default)
            };
            let report = if args.iter().any(|a| a == "--octic") {
                whir_open::zk::octic(&params, get("--ell-zk", 16), get("--mask-lir", 5))
            } else {
                whir_open::zk::compare(&params, get("--ell-zk", 16), get("--mask-lir", 5))
            };
            println!("{}", serde_json::to_string(&report).unwrap());
        }
        "grind" => {
            let report = params::grind_bench(&params);
            println!("{}", serde_json::to_string(&report).unwrap());
        }
        _ => {
            eprintln!("usage: whir-open <config|prove|bench|grind> [options]");
            std::process::exit(2);
        }
    }
}
