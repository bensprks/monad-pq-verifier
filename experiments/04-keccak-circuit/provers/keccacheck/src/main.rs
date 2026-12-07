//! prove --n N [--profile 100|128] [--soundness provable|unique|conjecture]
//!
//! Prints the JSON report as the last stdout line. `--soundness` defaults to
//! upstream's ProvableList (Johnson); the others are for reference only.

use keccacheck_prover::{Settings, Soundness, prove_report_with};

fn usage() -> ! {
    eprintln!("usage: keccacheck-prover prove --n N [--profile 100|128] [--soundness provable|unique|conjecture]");
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) != Some("prove") {
        usage();
    }
    let mut n = None;
    let mut profile = 128u32;
    let mut soundness = Soundness::ProvableList;
    let mut it = args[1..].iter();
    while let Some(flag) = it.next() {
        let value = it.next().unwrap_or_else(|| usage());
        match flag.as_str() {
            "--n" => n = value.parse().ok(),
            "--profile" => profile = value.parse().unwrap_or_else(|_| usage()),
            "--soundness" => soundness = Soundness::parse(value).unwrap_or_else(|| usage()),
            _ => usage(),
        }
    }
    let Some(n) = n.filter(|&n: &usize| n >= 1) else { usage() };
    if profile != 100 && profile != 128 {
        usage();
    }
    if std::env::var_os("KECCACHECK_TRACE").is_some() {
        use tracing_subscriber::layer::SubscriberExt;
        let layer = tracing_forest::ForestLayer::from(
            tracing_forest::printer::PrettyPrinter::new().writer(std::io::stderr),
        );
        tracing::subscriber::set_global_default(tracing_subscriber::Registry::default().with(layer))
            .expect("tracing subscriber");
    }
    let mut settings = Settings::for_profile(profile);
    settings.soundness = soundness;
    println!("{}", prove_report_with(n, settings));
}
