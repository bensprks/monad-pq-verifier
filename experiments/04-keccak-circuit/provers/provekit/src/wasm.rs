//! Single-threaded WASM entry point. The N = 20 prover key is embedded: run
//! the native `prepare --n 20` first to write `keys/keccak_x20.bin`.

use serde_json::json;
use wasm_bindgen::prelude::*;

static KEY_X20: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/keys/keccak_x20.bin"));

/// Millisecond clock: `performance.now()` if present, else `Date.now()`.
fn now_ms() -> f64 {
    let perf = js_sys::Reflect::get(&js_sys::global(), &"performance".into()).ok();
    if let Some(perf) = perf.filter(|p| !p.is_undefined()) {
        if let Ok(f) = js_sys::Reflect::get(&perf, &"now".into()) {
            if let Ok(f) = f.dyn_into::<js_sys::Function>() {
                if let Some(v) = f.call0(&perf).ok().and_then(|v| v.as_f64()) {
                    return v;
                }
            }
        }
    }
    js_sys::Date::now()
}

/// Witness generation, proving and verification for keccak-xN; returns the
/// JSON report. Only N = 20 is embedded.
#[wasm_bindgen]
pub fn run(n: u32, profile: u32) -> String {
    console_error_panic_hook::set_once();
    let n = n as usize;
    let result = (|| -> anyhow::Result<String> {
        anyhow::ensure!(n == 20, "this WASM build embeds only the N = 20 key");
        let (_, payload) = crate::split_key(KEY_X20)?;
        let run = crate::run_with_key(payload, n, profile, &now_ms)?;
        Ok(crate::report(
            n,
            profile,
            &run,
            1,
            &[],
            json!({"env": "wasm32", "key_bytes_zstd": payload.len()}),
        ))
    })();
    result.unwrap_or_else(|e| json!({"n": n, "profile": profile, "error": format!("{e:#}")}).to_string())
}

/// Cross-verification helper: prove N = 20 and return the postcard-encoded
/// `ProvekitProof` (verify it natively with `provekit-keccak-xn verify`).
#[wasm_bindgen]
pub fn prove_bytes(n: u32, profile: u32) -> Result<Vec<u8>, JsError> {
    console_error_panic_hook::set_once();
    if n != 20 {
        return Err(JsError::new("this WASM build embeds only the N = 20 key"));
    }
    let (_, payload) = crate::split_key(KEY_X20).map_err(|e| JsError::new(&format!("{e:#}")))?;
    crate::prove_to_bytes(payload, 20, profile).map_err(|e| JsError::new(&format!("{e:#}")))
}

/// Cross-verification helper: verify a postcard-encoded proof (for example
/// one made natively) against the embedded N = 20 key. Returns JSON.
#[wasm_bindgen]
pub fn verify_bytes(n: u32, profile: u32, proof: &[u8]) -> String {
    console_error_panic_hook::set_once();
    let r = (|| -> anyhow::Result<()> {
        anyhow::ensure!(n == 20, "this WASM build embeds only the N = 20 key");
        let (_, payload) = crate::split_key(KEY_X20)?;
        crate::verify_bytes(payload, profile, proof)
    })();
    match r {
        Ok(()) => json!({"verified": true}).to_string(),
        Err(e) => json!({"verified": false, "error": format!("{e:#}")}).to_string(),
    }
}

/// Diagnostic: re-derive the stored WHIR witness configuration in this
/// runtime and compare it with the one derived natively at `prepare` time
/// (ProveKit's joint-opening check requires them to be equal).
#[wasm_bindgen]
pub fn config_check() -> String {
    console_error_panic_hook::set_once();
    let r = (|| -> anyhow::Result<serde_json::Value> {
        let (_, payload) = crate::split_key(KEY_X20)?;
        let p = crate::decode_key(payload)?;
        let stored = &p.whir_for_witness.whir_witness;
        let derived = crate::derive_like(stored)?;
        Ok(json!({
            "equal": &derived == stored,
            "stored": serde_json::to_value(stored)?,
            "derived": serde_json::to_value(&derived)?,
        }))
    })();
    match r {
        Ok(v) => v.to_string(),
        Err(e) => json!({"error": format!("{e:#}")}).to_string(),
    }
}
