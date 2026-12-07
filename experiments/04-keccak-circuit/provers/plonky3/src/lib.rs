//! keccak-xN with Plonky3's `keccak-air`, wrapped with the workload's wiring.
//!
//! - `uni`: uni-stark with hiding FRI (zero-knowledge).
//! - `multi`: multi-stark (SuperSpartan-style multilinear STARK) with WHIR (not zero-knowledge).

pub mod air;
pub mod multi;
pub mod uni;

#[cfg(feature = "wasm")]
mod wasm;

/// What to prove and how.
#[derive(Clone, Debug)]
pub struct Options {
    pub n: usize,
    /// Target proven bits: 100 or 128.
    pub profile: usize,
    /// log2 of the inverse Reed–Solomon rate.
    pub log_blowup: usize,
    /// Verify the proof after proving (not timed as proving).
    pub verify: bool,
    /// Challenge-field degree over KoalaBear: 4 or 8; 0 picks 4 for profile 100 and 8 for 128.
    pub ext: usize,
}

impl Options {
    pub fn ext_degree(&self) -> usize {
        match self.ext {
            0 if self.profile <= 100 => 4,
            0 => 8,
            e => e,
        }
    }
}

/// Milliseconds on a monotonic clock that also works in the browser.
pub fn now_ms() -> f64 {
    use std::sync::OnceLock;
    static START: OnceLock<web_time::Instant> = OnceLock::new();
    START.get_or_init(web_time::Instant::now).elapsed().as_secs_f64() * 1000.0
}

/// 32 bytes from the operating system's CSPRNG (the browser's `crypto` in WASM).
pub fn os_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("OS randomness");
    seed
}

/// Prove with a backend and return the JSON report as a string.
pub fn prove_report(backend: &str, opts: &Options) -> String {
    let report = match backend {
        "uni" => uni::run(opts),
        "multi" => multi::run(opts),
        other => serde_json::json!({ "error": format!("unknown backend {other}") }),
    };
    report.to_string()
}
