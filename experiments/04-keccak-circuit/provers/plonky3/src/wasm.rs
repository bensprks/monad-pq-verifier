use wasm_bindgen::prelude::*;

use crate::{prove_report, Options};

fn opts(n: u32, profile: u32, log_blowup: u32) -> Options {
    Options { n: n as usize, profile: profile as usize, log_blowup: log_blowup as usize, verify: true, ext: 0 }
}

/// uni-stark with hiding FRI at rate 1/2.
#[wasm_bindgen]
pub fn run(n: u32, profile: u32) -> String {
    prove_report("uni", &opts(n, profile, 1))
}

/// uni-stark with hiding FRI at a chosen rate.
#[wasm_bindgen]
pub fn run_uni(n: u32, profile: u32, log_blowup: u32) -> String {
    prove_report("uni", &opts(n, profile, log_blowup))
}

/// multi-stark with WHIR at a chosen starting rate.
#[wasm_bindgen]
pub fn run_multi(n: u32, profile: u32, log_blowup: u32) -> String {
    prove_report("multi", &opts(n, profile, log_blowup))
}
