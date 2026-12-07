//! WASM entry point (feature `wasm`), single-threaded: rayon runs every job on
//! the calling thread when it cannot spawn workers.

use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = performance, js_name = now)]
    pub(crate) fn performance_now() -> f64;

    #[wasm_bindgen(js_namespace = console, js_name = error)]
    fn console_error(msg: &str);
}

/// Prove keccak-xN once and return the JSON report.
#[wasm_bindgen]
pub fn run(n: u32, profile: u32) -> String {
    // Report panics (keccacheck's verifier signals failure by panicking) on the
    // console before the module traps.
    std::panic::set_hook(Box::new(|info| console_error(&info.to_string())));
    crate::prove_report(n as usize, profile)
}
