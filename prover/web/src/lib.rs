//! Browser exports of the prover (wasm-bindgen). The benchmark page (`www/`) runs each job in a
//! fresh module instance inside a Web Worker, so linear memory, which only grows, ends at the
//! job's peak.

use monad_pq_prover::synthetic::{Bench, BenchProver, keccak_hex};
use wasm_bindgen::prelude::*;
#[cfg(feature = "threads")]
pub use wasm_bindgen_rayon::init_thread_pool;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = performance, js_name = now)]
    fn now() -> f64;
    #[wasm_bindgen(js_namespace = console, js_name = error)]
    fn console_error(s: &str);
}

/// Route panics to the console (the default is a bare `unreachable`).
#[wasm_bindgen]
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| console_error(&info.to_string())));
}

/// Prove one job (`monad_pq_prover::synthetic::Bench::from_json`) and verify it; returns the
/// trace and proving times, the proof's size and Keccak-256 digest, and whether it verified.
#[wasm_bindgen]
pub fn prove(job: &str) -> Result<String, JsError> {
    let bench = Bench::from_json(job).map_err(|e| JsError::new(&e))?;
    let t0 = now();
    let trace = bench.trace();
    let t1 = now();
    let proof = bench.prove(trace);
    let t2 = now();
    let bytes = bench.encode(&proof);
    let verified = bench.verify(&proof);
    Ok(serde_json::json!({
        "prover": if bench.prover == BenchProver::Stock { "stock" } else { "stream" },
        "trace_ms": t1 - t0,
        "prove_ms": t2 - t1,
        "quotient_chunks": proof.opened_values.quotient_chunks.len(),
        "proof_bytes": bytes.len(),
        "digest": keccak_hex(&bytes),
        "verified": verified,
    })
    .to_string())
}

/// Current size of linear memory in bytes.
#[wasm_bindgen]
pub fn memory_bytes() -> f64 {
    (core::arch::wasm32::memory_size(0) * 65536) as f64
}

/// Threads in the rayon pool.
#[wasm_bindgen]
pub fn pool_threads() -> usize {
    p3_maybe_rayon::prelude::current_num_threads()
}
