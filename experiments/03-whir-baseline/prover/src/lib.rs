//! Experiment 03: the `whir-open-2^k` workload with Plonky3's WHIR, as a library so the native
//! binary (`src/main.rs`) and the WASM benchmark (`../wasm`) build the same configurations.

pub mod export;
pub mod params;
pub mod security;
pub mod trace;
pub mod zk;
