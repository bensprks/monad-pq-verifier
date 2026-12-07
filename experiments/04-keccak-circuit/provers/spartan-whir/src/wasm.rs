//! WASM entry point (feature `wasm`), single-threaded.

use wasm_bindgen::prelude::*;

/// Proves keccak-xN once and returns the JSON report.
#[wasm_bindgen]
pub fn run(n: u32, profile: u32) -> String {
    crate::prove_report(n as usize, profile)
}

/// Same, with an explicit extension degree (4, 5 or 8) and full-ZK switch.
#[wasm_bindgen]
pub fn run_with(n: u32, profile: u32, ext: u32, zk: bool) -> String {
    let mut opts = crate::Options::for_profile(profile);
    opts.ext = ext;
    opts.zk = zk;
    crate::prove_report_with(n as usize, profile, &opts)
}
