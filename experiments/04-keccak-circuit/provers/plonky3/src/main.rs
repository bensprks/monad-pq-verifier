use exp04_plonky3::{prove_report, Options};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let get = |name: &str| args.iter().position(|a| a == name).map(|i| args[i + 1].clone());
    let opts = Options {
        n: get("--n").expect("--n N").parse().unwrap(),
        profile: get("--profile").map_or(128, |v| v.parse().unwrap()),
        log_blowup: get("--log-blowup").map_or(1, |v| v.parse().unwrap()),
        verify: !args.iter().any(|a| a == "--no-verify"),
        ext: get("--ext").map_or(0, |v| v.parse().unwrap()),
    };
    let backend = get("--backend").unwrap_or_else(|| "uni".into());
    println!("{}", prove_report(&backend, &opts));
}
