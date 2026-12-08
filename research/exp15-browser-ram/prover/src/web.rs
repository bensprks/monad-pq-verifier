//! Browser exports (wasm-bindgen). The page runs each job in a fresh module instance inside a
//! Web Worker, so linear memory starts small and its final size is the job's peak.

use wasm_bindgen::prelude::*;
#[cfg(feature = "web-threads")]
pub use wasm_bindgen_rayon::init_thread_pool;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = performance, js_name = now)]
    fn perf_now() -> f64;
    #[wasm_bindgen(js_namespace = console, js_name = error)]
    fn console_error(s: &str);
}

pub fn performance_now() -> f64 {
    perf_now()
}

/// Route panics to the console (the default is a bare `unreachable`).
#[wasm_bindgen]
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| console_error(&info.to_string())));
}

/// Run a benchmark job ([`crate::run::Job`] as JSON); returns the outcome as JSON.
#[wasm_bindgen]
pub fn run_job(job: &str) -> Result<String, JsError> {
    let job: crate::run::Job = serde_json::from_str(job)?;
    let (outcome, _) = crate::run::run(&job).map_err(|e| JsError::new(&e))?;
    Ok(serde_json::to_string(&outcome)?)
}

/// Run grinding trials ([`crate::grind::GrindJob`] as JSON); returns the outcome as JSON.
#[wasm_bindgen]
pub fn run_grind(job: &str) -> Result<String, JsError> {
    let job: crate::grind::GrindJob = serde_json::from_str(job)?;
    Ok(serde_json::to_string(&crate::grind::run(&job))?)
}

/// Current size of linear memory in bytes.
#[wasm_bindgen]
pub fn memory_bytes() -> f64 {
    (core::arch::wasm32::memory_size(0) * 65536) as f64
}

/// Threads in the rayon pool.
#[wasm_bindgen]
pub fn pool_threads() -> usize {
    crate::threads()
}
