//! `exp15 run '<job JSON>'`: one benchmark job ([`exp15::run::Job`]); prints the outcome as JSON.
//! `exp15 grind '<JSON>'`: grinding trials ([`exp15::grind::GrindJob`]).
//! `exp15 diff '<job JSON>'`: the stock and streaming provers on one job, in one process;
//! exits non-zero unless the proofs are byte-identical and verify.

use exp15::run::{Job, Prover, run};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (cmd, json) = match args.as_slice() {
        [_, cmd, json] => (cmd.as_str(), json.as_str()),
        _ => {
            eprintln!("usage: exp15 run|grind|diff '<JSON>'");
            std::process::exit(2);
        }
    };
    match cmd {
        "run" => {
            let job: Job = serde_json::from_str(json).expect("job JSON");
            let (outcome, _) = run(&job).unwrap_or_else(|e| panic!("{e}"));
            println!("{}", serde_json::to_string(&outcome).unwrap());
            if outcome.verified == Some(false) {
                std::process::exit(1);
            }
        }
        "grind" => {
            let job: exp15::grind::GrindJob = serde_json::from_str(json).expect("grind JSON");
            println!(
                "{}",
                serde_json::to_string(&exp15::grind::run(&job)).unwrap()
            );
        }
        "diff" => {
            let mut job: Job = serde_json::from_str(json).expect("job JSON");
            job.verify = true;
            job.prover = Prover::Stock;
            let (a, pa) = run(&job).unwrap_or_else(|e| panic!("{e}"));
            job.prover = Prover::Stream;
            let (b, pb) = run(&job).unwrap_or_else(|e| panic!("{e}"));
            let same = pa == pb;
            println!(
                "{}",
                serde_json::json!({"identical": same, "stock": a, "stream": b})
            );
            if !same || a.verified != Some(true) || b.verified != Some(true) {
                std::process::exit(1);
            }
        }
        _ => {
            eprintln!("unknown command {cmd}");
            std::process::exit(2);
        }
    }
}
