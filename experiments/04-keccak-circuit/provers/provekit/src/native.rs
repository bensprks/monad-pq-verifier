//! Native-only: compile the Noir circuit, build and cache the prover key, and
//! run the contract's `prove_report`.

use std::{
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

use anyhow::{anyhow, Context, Result};
use nargo::{
    insert_all_files_for_workspace_into_file_manager,
    ops::{check_program, collect_errors, compile_program, report_errors},
    parse_all,
};
use nargo_toml::{find_root, get_package_manifest, resolve_workspace_from_toml, PackageSelection};
use noirc_artifacts::program::ProgramArtifact;
use noirc_driver::{CompilationResult, CompileOptions, CrateName, NOIR_ARTIFACT_VERSION_STRING};
use provekit_backend_bn254::{NoirProofScheme, NoirProver, Prover};
use provekit_r1cs_compiler::NoirCompiler;
use serde_json::json;

use crate::{package_name, report, run_with_key, split_key, HASH, MAGIC, PROVEKIT_REV, WITNESS_MODE};

/// `circuit/` (the Noir workspace).
pub fn circuit_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("circuit")
}

/// `keys/`, where prepared keys are cached (git-ignored).
pub fn key_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("keys")
}

/// `keys/keccak_x{n}.bin`.
pub fn key_path(n: usize) -> PathBuf {
    key_dir().join(format!("{}.bin", package_name(n)))
}

/// FNV-1a over the circuit sources and upstream revision: a stale key (source
/// edited since `prepare`) is rebuilt rather than used.
pub fn source_tag(n: usize) -> Result<String> {
    let dir = circuit_dir();
    let files = [
        dir.join("Nargo.toml"),
        dir.join("keccak_xn/Nargo.toml"),
        dir.join("keccak_xn/src/lib.nr"),
        dir.join(format!("{}/Nargo.toml", package_name(n))),
        dir.join(format!("{}/src/main.nr", package_name(n))),
    ];
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |bytes: &[u8]| {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    eat(PROVEKIT_REV.as_bytes());
    eat(HASH.name().as_bytes());
    for f in files {
        eat(&fs::read(&f).with_context(|| format!("reading {}", f.display()))?);
    }
    Ok(format!("{h:016x}"))
}

/// Compile `circuit/keccak_x{n}` with the Noir compiler ProveKit pins (as
/// `provekit-cli prepare` does, tooling/cli/src/cmd/prepare.rs:165-219).
pub fn compile(n: usize) -> Result<ProgramArtifact> {
    let program_dir = fs::canonicalize(circuit_dir().join(package_name(n)))?;
    let workspace_dir = find_root(&program_dir, true)?;
    let name: CrateName = package_name(n)
        .parse()
        .map_err(|e| anyhow!("package name: {e}"))?;
    let workspace = resolve_workspace_from_toml(
        &get_package_manifest(&workspace_dir)?,
        PackageSelection::Selected(name),
        Some(NOIR_ARTIFACT_VERSION_STRING.to_owned()),
    )?;
    let options = CompileOptions {
        silence_warnings: true,
        ..CompileOptions::default()
    };
    let mut file_manager = workspace.new_file_manager();
    insert_all_files_for_workspace_into_file_manager(&workspace, &mut file_manager);
    let parsed_files = parse_all(&file_manager);
    let package = workspace
        .into_iter()
        .find(|p| p.is_binary())
        .cloned()
        .context("no binary package")?;
    let result: CompilationResult<ProgramArtifact> =
        compile_program(&file_manager, &parsed_files, &workspace, &package, &options, None)
            .and_then(|(program, warnings)| {
                check_program(&program)?;
                Ok((program.into(), warnings))
            });
    let mut artifacts = report_errors(
        collect_errors(vec![result]),
        &file_manager,
        &parsed_files,
        options.deny_warnings,
        options.silence_warnings,
    )?;
    artifacts.pop().context("no artifact")
}

/// Compile and build the prover key (R1CS, witness builders, WHIR scheme at
/// 128 bits). Returns the key and the ACIR opcode count.
pub fn prepare(n: usize) -> Result<(NoirProver, usize)> {
    let artifact = compile(n)?;
    let opcodes = artifact.bytecode.functions[0].opcodes.len();
    let scheme = NoirCompiler::from_program(artifact, HASH, WITNESS_MODE)?;
    let NoirProofScheme::Noir(_) = &scheme else {
        return Err(anyhow!("expected a Noir scheme"));
    };
    match Prover::from_noir_proof_scheme(scheme) {
        Prover::Noir(p) => Ok((p, opcodes)),
        Prover::Mavros(_) => Err(anyhow!("expected a Noir prover")),
    }
}

/// postcard + zstd, behind a header carrying the source tag.
pub fn encode_key(p: &NoirProver, tag: &str) -> Result<Vec<u8>> {
    let raw = postcard::to_allocvec(p).context("postcard encode")?;
    let mut out = Vec::from(&MAGIC[..]);
    out.extend_from_slice(tag.as_bytes());
    out.extend(zstd::encode_all(&raw[..], 3).context("zstd encode")?);
    Ok(out)
}

/// Prepare `n` and write `keys/keccak_x{n}.bin`. Returns a JSON summary.
pub fn prepare_to_disk(n: usize) -> Result<serde_json::Value> {
    let tag = source_tag(n)?;
    let t = Instant::now();
    let (p, opcodes) = prepare(n)?;
    let prepare_ms = t.elapsed().as_secs_f64() * 1e3;
    let facts = crate::KeyFacts::of(&p);
    // The 100-bit profile is our rebuild of upstream's configs; check that the
    // rebuild at 128 bits reproduces upstream's own configs exactly.
    let mut rebuilt = p.whir_for_witness.clone();
    crate::set_security_bits(&mut rebuilt, 128)?;
    let rebuild_matches_upstream = rebuilt == p.whir_for_witness;
    let bytes = encode_key(&p, &tag)?;
    fs::create_dir_all(key_dir())?;
    fs::write(key_path(n), &bytes)?;
    Ok(json!({
        "n": n,
        "key": key_path(n),
        "key_bytes": bytes.len(),
        "acir_opcodes": opcodes,
        "constraints": facts.constraints,
        "witness_variables": facts.witnesses,
        "w1_size": facts.w1_size,
        "prepare_ms": prepare_ms,
        "profile_rebuild_at_128_matches_upstream": rebuild_matches_upstream,
        "peak_rss_bytes": peak_rss_bytes(),
    }))
}

/// The cached key for `n`, prepared now if missing or stale. Returns the key
/// payload and the preparation time if it had to be built.
pub fn load_or_prepare(n: usize) -> Result<(Vec<u8>, Option<f64>)> {
    let tag = source_tag(n)?;
    if let Ok(bytes) = fs::read(key_path(n)) {
        if let Ok((t, payload)) = split_key(&bytes) {
            if t == tag {
                return Ok((payload.to_vec(), None));
            }
        }
    }
    let t = Instant::now();
    let (p, _) = prepare(n)?;
    let ms = t.elapsed().as_secs_f64() * 1e3;
    let bytes = encode_key(&p, &tag)?;
    drop(p);
    fs::create_dir_all(key_dir())?;
    fs::write(key_path(n), &bytes)?;
    Ok((bytes[20..].to_vec(), Some(ms)))
}

/// Peak resident set size of this process.
pub fn peak_rss_bytes() -> u64 {
    // SAFETY: getrusage writes into the zeroed struct we pass.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    let v = ru.ru_maxrss as u64;
    if cfg!(target_os = "macos") {
        v
    } else {
        v * 1024
    }
}

/// The contract entry point: prepare (cached, not timed as proving), witness,
/// prove, verify; returns the JSON report.
pub fn prove_report(n: usize, profile: u32) -> String {
    let result = (|| -> Result<String> {
        let (key, prepared_ms) = load_or_prepare(n)?;
        let start = Instant::now();
        let now = move || start.elapsed().as_secs_f64() * 1e3;
        let run = run_with_key(&key, n, profile, &now)?;
        let mut extra_t = Vec::new();
        if let Some(ms) = prepared_ms {
            extra_t.push(("prepare", ms));
        }
        Ok(report(
            n,
            profile,
            &run,
            rayon::current_num_threads(),
            &extra_t,
            json!({
                "env": "native",
                "key_cached": prepared_ms.is_none(),
                "key_bytes_zstd": key.len(),
                "peak_rss_bytes": peak_rss_bytes(),
                "peak_rss_note": if prepared_ms.is_some() {
                    "includes in-process prepare (Noir compile + R1CS build)"
                } else {
                    "key loaded from keys/; prepare not in this process"
                },
            }),
        ))
    })();
    result.unwrap_or_else(|e| json!({"n": n, "profile": profile, "error": format!("{e:#}")}).to_string())
}
