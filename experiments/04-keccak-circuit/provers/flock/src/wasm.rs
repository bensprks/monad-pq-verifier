//! WASM entry points (single-threaded).

use wasm_bindgen::prelude::*;

use crate::{Variant, prove_report, prove_report_with};

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = performance, js_name = now)]
    fn performance_now() -> f64;
    #[wasm_bindgen(js_namespace = console, js_name = error)]
    fn console_error(s: &str);
}

/// Send panic messages to `console.error` (a WASM panic otherwise only says "unreachable").
fn hook() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| std::panic::set_hook(Box::new(|info| console_error(&info.to_string()))));
}

/// Milliseconds from `performance.now()` (Node and browsers).
pub(crate) fn now() -> f64 {
    performance_now()
}

/// The contract's entry point: the full statement (`chain`), or `batch` with feature `variant-batch`.
#[wasm_bindgen]
pub fn run(n: u32, profile: u32) -> String {
    hook();
    prove_report(n, profile)
}

/// Either variant (0 = chain, the full statement; 1 = batch, permutations only) at a chosen
/// first-codeword rate `1 / 2^log_inv_rate` (upstream default 1).
#[wasm_bindgen]
pub fn run_with(n: u32, profile: u32, variant: u32, log_inv_rate: u32) -> String {
    hook();
    let v = if variant == 1 {
        Variant::Batch
    } else {
        Variant::Chain
    };
    prove_report_with(n, profile, v, log_inv_rate as usize)
}
