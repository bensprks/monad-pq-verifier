//! Experiment 12 (LeanZK): proof size, prover time and memory of Plonky3's uni-stark
//! under hiding FRI and under the LeanZK layout, as a function of an AIR's shape.
//!
//! - [`proxy`]: an AIR with a given shape and nothing else.
//! - [`stark`]: hiding-FRI proofs of it, counted part by part, and the proven
//!   query count for any shape.
//! - [`count`]: what a serialised proof component is made of.
//! - [`lean`]: the same FRI PCS under a leaner zero-knowledge layout (LeanZK).

pub mod count;
pub mod lean;
pub mod proxy;
pub mod stark;

/// 32 bytes from the operating system's CSPRNG.
pub fn os_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("OS randomness");
    seed
}

/// Peak memory of this process: Linux `VmHWM`, or on wasm32 the size of linear memory
/// (which only grows, so it is the peak).
#[cfg(target_arch = "wasm32")]
pub fn peak_rss_bytes() -> Option<u64> {
    Some(core::arch::wasm32::memory_size(0) as u64 * 65536)
}

/// Peak memory of this process: Linux `VmHWM`, or on wasm32 the size of linear memory
/// (which only grows, so it is the peak).
#[cfg(not(target_arch = "wasm32"))]
pub fn peak_rss_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib * 1024)
}
