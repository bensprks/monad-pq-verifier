//! `prove --n N [--profile 128|100] [--variant chain|batch] [--log-inv-rate R]`: prove keccak-xN
//! with Flock, verify, and print the JSON report as the last stdout line.
//!
//! Defaults: the full statement (`chain`), rate 1/2 (`R = 1`, upstream's default).

use keccak_xn_flock::{Variant, prove_report_with};

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let usage = "usage: prove --n N [--profile 128|100] [--variant chain|batch] [--log-inv-rate R]";
    let n: u32 = arg(&args, "--n").and_then(|s| s.parse().ok()).expect(usage);
    let profile: u32 = arg(&args, "--profile").map_or(128, |s| s.parse().expect(usage));
    let variant =
        arg(&args, "--variant").map_or(Variant::Chain, |s| Variant::parse(&s).expect(usage));
    let rate: usize = arg(&args, "--log-inv-rate").map_or(1, |s| s.parse().expect(usage));
    println!("{}", prove_report_with(n, profile, variant, rate));
}
