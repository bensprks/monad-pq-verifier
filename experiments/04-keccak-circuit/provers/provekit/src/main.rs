//! provekit-keccak-xn: keccak-xN with ProveKit.
//!
//!   prove   --n N [--profile 128|100]   prepare (cached) + witness + prove + verify; JSON report
//!   prepare --n N                       compile the Noir circuit, write keys/keccak_x{N}.bin
//!   toml    --n N [--out PATH]          Prover.toml for provekit-cli / nargo execute
//!   prove-bytes --n N --out PATH [--profile P]   proof only, postcard (cross-verification)
//!   verify      --n N --proof PATH [--profile P] verify a postcard proof (e.g. from WASM)
//!   to-np       --proof PATH --out PATH.np       wrap a postcard proof as provekit-cli's .np
//!   config-check --n N                  is the key's WHIR config what this runtime derives?

#[cfg(not(target_arch = "wasm32"))]
fn main() -> anyhow::Result<()> {
    use anyhow::{bail, Context};
    use provekit_keccak_xn::{native, prover_toml};

    let args: Vec<String> = std::env::args().skip(1).collect();
    let opt = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    if args.first().map(String::as_str) == Some("to-np") {
        let proof: provekit_backend_bn254::ProvekitProof<provekit_backend_bn254::Bn254Field> =
            postcard::from_bytes(&std::fs::read(opt("--proof").context("--proof")?)?)?;
        let out = opt("--out").context("--out")?;
        provekit_common::file::write(&proof, std::path::Path::new(&out))?;
        return Ok(());
    }
    let n: usize = opt("--n").context("--n N is required")?.parse()?;
    let profile: u32 = opt("--profile").map_or(Ok(128), |p| p.parse())?;
    match args.first().map(String::as_str) {
        Some("prove") => println!("{}", native::prove_report(n, profile)),
        Some("prepare") => println!("{}", native::prepare_to_disk(n)?),
        Some("toml") => {
            let inst = keccak_xn::generate(n, keccak_xn::DEFAULT_SEED);
            if !keccak_xn::check(&inst) {
                bail!("reference witness fails its own check");
            }
            let toml = prover_toml(&inst);
            match opt("--out") {
                Some(path) => std::fs::write(&path, toml)?,
                None => print!("{toml}"),
            }
            eprintln!(
                "root = {}",
                inst.root.iter().map(|l| format!("{l:016x}")).collect::<Vec<_>>().join(" ")
            );
        }
        Some("prove-bytes") => {
            let (key, _) = native::load_or_prepare(n)?;
            let bytes = provekit_keccak_xn::prove_to_bytes(&key, n, profile)?;
            std::fs::write(opt("--out").context("--out")?, bytes)?;
        }
        Some("verify") => {
            let (key, _) = native::load_or_prepare(n)?;
            let proof = std::fs::read(opt("--proof").context("--proof")?)?;
            let r = provekit_keccak_xn::verify_bytes(&key, profile, &proof);
            println!("{}", serde_json::json!({"verified": r.is_ok(), "error": r.err().map(|e| format!("{e:#}"))}));
        }
        Some("config-check") => {
            // Is the stored WHIR configuration what this runtime derives?
            let (key, _) = native::load_or_prepare(n)?;
            let p = provekit_keccak_xn::decode_key(&key)?;
            let stored = &p.whir_for_witness;
            let derived = provekit_keccak_xn::derive_like(&stored.whir_witness)?;
            let mut rebuilt = stored.clone();
            provekit_keccak_xn::set_security_bits(&mut rebuilt, 128)?;
            println!(
                "{}",
                serde_json::json!({
                    "derive_equals_stored": derived == stored.whir_witness,
                    "rebuild_at_128_equals_stored": rebuilt == *stored,
                    "joint_opening_valid": stored.validate_joint_opening().is_ok(),
                    "stored": serde_json::to_value(&stored.whir_witness)?,
                })
            );
        }
        _ => bail!("usage: provekit-keccak-xn prove|prepare|toml --n N [--profile 128|100] [--out PATH]"),
    }
    Ok(())
}

#[cfg(target_arch = "wasm32")]
fn main() {}
