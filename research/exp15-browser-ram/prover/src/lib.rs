//! Experiment 15: a browser prover in less memory.
//!
//! - [`stream`]: Plonky3's FRI PCS (plain and hiding) with streaming LDE commitments. Proofs
//!   are the stock prover's byte for byte.
//! - [`stark`]: uni-stark under `HidingFriPcs`, stock or streaming, from fixed seeds.
//! - [`lean`]: Experiment 12's LeanZK prover, stock or streaming.
//! - [`run`]: one benchmark job (JSON in, JSON out), natively or in the browser.
//! - [`grind`]: live Keccak-256 proof-of-work rates.
//! - [`mem`]: a heap counter for peak live bytes.

pub mod config;
pub mod grind;
pub mod lean;
pub mod mem;
pub mod proxy;
pub mod run;
pub mod stark;
pub mod stream;
#[cfg(all(target_arch = "wasm32", feature = "web"))]
pub mod web;

#[cfg(feature = "peak-heap")]
#[global_allocator]
static ALLOC: mem::Counting = mem::Counting;

/// Milliseconds since an arbitrary origin.
#[cfg(not(target_arch = "wasm32"))]
pub fn now_ms() -> f64 {
    use std::sync::OnceLock;
    use std::time::Instant;
    static T0: OnceLock<Instant> = OnceLock::new();
    T0.get_or_init(Instant::now).elapsed().as_secs_f64() * 1e3
}

/// Milliseconds since an arbitrary origin (`performance.now()`).
#[cfg(all(target_arch = "wasm32", feature = "web"))]
pub fn now_ms() -> f64 {
    web::performance_now()
}

/// Peak resident memory: Linux `VmHWM`, or on wasm32 the size of linear memory (which only
/// grows, so it is the peak and what the browser charges the tab for).
#[cfg(target_arch = "wasm32")]
pub fn peak_rss_bytes() -> Option<u64> {
    Some(core::arch::wasm32::memory_size(0) as u64 * 65536)
}

/// Peak resident memory: Linux `VmHWM`, or on wasm32 the size of linear memory (which only
/// grows, so it is the peak and what the browser charges the tab for).
#[cfg(not(target_arch = "wasm32"))]
pub fn peak_rss_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib * 1024)
}

/// Print a phase timing to stderr when `EXP15_TRACE` is set (native only).
pub fn trace_phase(msg: &str) {
    #[cfg(not(target_arch = "wasm32"))]
    if std::env::var_os("EXP15_TRACE").is_some() {
        eprintln!("{msg}");
    }
    #[cfg(target_arch = "wasm32")]
    let _ = msg;
}

/// Worker threads proving in parallel.
pub fn threads() -> usize {
    p3_maybe_rayon::prelude::current_num_threads()
}
