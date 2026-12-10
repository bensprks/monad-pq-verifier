//! Prove one synthetic-AIR job natively and print its time, size and Keccak-256 digest (JSON).
//!
//! `cargo run --release --example prove_bench -- '<job JSON>'` (`synthetic::Bench::from_json`).
//! Build with `--features parallel` for a thread pool. Peak memory is the process's: run it
//! under `/usr/bin/time -l` (macOS) or `/usr/bin/time -v` (Linux).

use std::time::Instant;

use monad_pq_prover::synthetic::{Bench, BenchProver, keccak_hex};
use serde_json::json;

fn main() {
    let job = std::env::args()
        .nth(1)
        .expect("usage: prove_bench '<job JSON>'");
    let bench = Bench::from_json(&job).unwrap_or_else(|e| panic!("{e}"));
    let t0 = Instant::now();
    let trace = bench.trace();
    let t1 = Instant::now();
    let proof = bench.prove(trace);
    let prove_ms = t1.elapsed().as_secs_f64() * 1e3;
    let bytes = bench.encode(&proof);
    let verified = bench.verify(&proof);
    println!(
        "{}",
        json!({
            "prover": if bench.prover == BenchProver::Stock { "stock" } else { "stream" },
            "threads": p3_maybe_rayon::prelude::current_num_threads(),
            "trace_ms": (t1 - t0).as_secs_f64() * 1e3,
            "prove_ms": prove_ms,
            "quotient_chunks": proof.opened_values.quotient_chunks.len(),
            "proof_bytes": bytes.len(),
            "digest": keccak_hex(&bytes),
            "verified": verified,
        })
    );
    assert!(verified, "the proof does not verify");
}
