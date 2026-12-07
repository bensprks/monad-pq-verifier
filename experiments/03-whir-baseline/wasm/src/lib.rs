//! Experiment 03: the `whir-open` prover (arity 2, 32-byte Keccak digests) compiled to
//! WebAssembly, so Node and a browser can time the same commit + open the native binary times.
//!
//! Timing uses `performance.now()` and every seed comes from JS: the library's `Instant`-based
//! helpers and `/dev/urandom` seeding are not used here.

use p3_challenger::{CanObserve, GrindingChallenger};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_keccak::Keccak256Hash;
use p3_symmetric::CryptographicHasher;
use serde_json::json;
use wasm_bindgen::prelude::*;
use whir_open::params::{F, Params, a2d32, fresh_challenger};

#[cfg(feature = "threads")]
pub use wasm_bindgen_rayon::init_thread_pool;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = performance, js_name = now)]
    fn now() -> f64;
}

/// Bytes of linear memory the instance holds. Wasm memory never shrinks, so after a run this is
/// the run's high-water mark.
#[wasm_bindgen]
pub fn memory_bytes() -> f64 {
    (core::arch::wasm32::memory_size(0) as f64) * 65536.0
}

/// Threads rayon works on: 1 in the serial build, the pool size in the threaded one.
#[wasm_bindgen]
pub fn rayon_threads() -> usize {
    #[cfg(feature = "threads")]
    {
        rayon::current_num_threads()
    }
    #[cfg(not(feature = "threads"))]
    {
        1
    }
}

#[wasm_bindgen]
pub fn build_info() -> String {
    json!({
        "threads_feature": cfg!(feature = "threads"),
        "simd128": cfg!(target_feature = "simd128"),
        "atomics": cfg!(target_feature = "atomics"),
    })
    .to_string()
}

/// One configuration, set up once (configuration search and DFT twiddles are not timed).
#[wasm_bindgen]
pub struct Prover {
    p: Params,
    level: usize,
    pcs: a2d32::Pcs,
}

#[wasm_bindgen]
impl Prover {
    /// `args` as the native binary takes them, e.g.
    /// `--k 16 --lir 2 --ff 4 --arity 2 --digest 32 --pow 16 --profile 100`.
    #[wasm_bindgen(constructor)]
    pub fn new(args: &str) -> Result<Prover, JsError> {
        let argv: Vec<String> = args.split_whitespace().map(String::from).collect();
        let p = Params::parse(&argv);
        if p.arity != 2 || p.digest != 32 {
            return Err(JsError::new("this build has only --arity 2 --digest 32"));
        }
        let (level, config) = a2d32::choose(&p).map_err(|e| JsError::new(&format!("infeasible configuration: {e}")))?;
        Ok(Prover { pcs: a2d32::pcs(config), p, level })
    }

    pub fn label(&self) -> String {
        self.p.label()
    }

    pub fn security_level(&self) -> usize {
        self.level
    }

    /// One proof from the witness seeded by `seed`. Only commit + open (grinding included) is in
    /// `prove_ms`; witness generation is timed separately. With `check`, Plonky3's verifier runs
    /// on the proof afterwards (untimed) and a rejection is an error.
    pub fn prove(&self, seed: u32, check: bool) -> Result<String, JsError> {
        let t0 = now();
        let witness = a2d32::witness(&self.p, seed as u64);
        let t1 = now();
        let (commitment, proof) = a2d32::prove_witness(&self.pcs, &self.p, witness);
        let t2 = now();
        let mut out = json!({
            "seed": seed,
            "witness_ms": t1 - t0,
            "prove_ms": t2 - t1,
        });
        if check {
            let ok = a2d32::verify(&self.pcs, &self.p, &commitment, &proof);
            out["verify_ms"] = json!(now() - t2);
            out["verified"] = json!(ok);
            if !ok {
                return Err(JsError::new(&format!("{}: proof for seed {seed} does not verify", self.p.label())));
            }
            // A fingerprint of the proof, to check that every build and runtime makes the same one.
            let bytes = postcard::to_allocvec(&proof).map_err(|e| JsError::new(&e.to_string()))?;
            let digest = Keccak256Hash.hash_iter(bytes.iter().copied());
            out["postcard_bytes"] = json!(bytes.len());
            out["postcard_keccak"] = json!(digest.iter().map(|b| format!("{b:02x}")).collect::<String>());
        }
        Ok(out.to_string())
    }
}

/// One grinding search at `bits` bits, as the native `grind` subcommand runs it: a fresh sponge
/// absorbs `seed`, then `rep`, then the search starts. The witness found is the smallest that
/// passes, so a serial search hashed `witness + 1` candidates (a parallel one at most one chunk
/// per worker more).
#[wasm_bindgen]
pub fn grind(bits: usize, seed: u32, rep: u32) -> String {
    let mut ch = fresh_challenger(None);
    ch.observe(F::from_u32(seed & 0x3fff_ffff));
    ch.observe(F::from_u32(rep));
    let t = now();
    let w = ch.grind(bits);
    let ms = now() - t;
    json!({"bits": bits, "seed": seed, "rep": rep, "grind_ms": ms, "witness": w.as_canonical_u32()}).to_string()
}
