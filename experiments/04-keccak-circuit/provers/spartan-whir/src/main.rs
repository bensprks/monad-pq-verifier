//! Native CLI: `prove --n N [--profile 100|128] [--ext 4|5|8] [--zk] [--pow BITS] [--bits BITS]
//! [--whir upstream|rate,first_fold,rest_fold,first_reduction]`.
//! Prints the JSON report as the last stdout line.

use exp04_spartan_whir::{prove_report_with, Options};

fn main() {
    #[cfg(feature = "profile")]
    tracing_subscriber::fmt().with_writer(std::io::stderr).init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut n = 20usize;
    let mut profile = 128u32;
    let mut opts = Options::for_profile(profile);
    let mut i = 0;
    let value = |i: usize| -> &str { args.get(i + 1).map(String::as_str).expect("missing value") };
    while i < args.len() {
        match args[i].as_str() {
            "prove" => {}
            "--n" => {
                n = value(i).parse().expect("--n");
                i += 1;
            }
            "--profile" => {
                profile = value(i).parse().expect("--profile");
                i += 1;
            }
            "--ext" => {
                opts.ext = value(i).parse().expect("--ext");
                i += 1;
            }
            "--pow" => {
                opts.pow_bits = Some(value(i).parse().expect("--pow"));
                i += 1;
            }
            "--bits" => {
                opts.security_bits = Some(value(i).parse().expect("--bits"));
                i += 1;
            }
            "--zk" => opts.zk = true,
            "--whir" if value(i) == "upstream" => {
                opts.whir_schedule = None;
                i += 1;
            }
            "--whir" => {
                // rate,first,rest,reduction
                let v: Vec<usize> = value(i).split(',').map(|x| x.parse().expect("--whir")).collect();
                assert_eq!(v.len(), 4, "--whir rate,first,rest,reduction");
                opts.whir_schedule = Some((v[0], v[1], v[2], v[3]));
                i += 1;
            }
            other => {
                eprintln!("unknown argument {other}");
                eprintln!("usage: prove --n N [--profile 100|128] [--ext 4|5|8] [--zk] [--pow BITS] [--bits BITS] [--whir upstream|rate,first,rest,reduction]");
                std::process::exit(2);
            }
        }
        i += 1;
    }
    let threads = std::env::var("RAYON_NUM_THREADS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1));
    eprintln!(
        "spartan-whir keccak-xN: n={n} profile={profile} ext={} zk={} threads={threads} parallel={}",
        opts.ext,
        opts.zk,
        cfg!(feature = "parallel")
    );
    let report = prove_report_with(n, profile, &opts);
    let mut v: serde_json::Value = serde_json::from_str(&report).expect("report is JSON");
    v["threads"] = serde_json::json!(if cfg!(feature = "parallel") { threads } else { 1 });
    println!("{v}");
}
