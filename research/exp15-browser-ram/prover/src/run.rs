//! One benchmark job: prove a proxy AIR with a given layout and prover, and report time,
//! memory and the proof's digest. The same code runs natively and in the browser.

use p3_keccak::Keccak256Hash;
use p3_symmetric::CryptographicHasher;
use serde::{Deserialize, Serialize};

use crate::config::{Fri, Seeds};
use crate::proxy::{ProxyAir, Shape};
use crate::stream::Streaming;
use crate::{lean, stark};

/// Zero-knowledge layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Layout {
    /// uni-stark under Plonky3's `HidingFriPcs` (Experiment 12's baseline).
    Hiding,
    /// Experiment 12's LeanZK layout over `TwoAdicFriPcs`.
    Lean,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Prover {
    /// Plonky3's PCS as it is.
    Stock,
    /// The same PCS with streaming LDE commitments ([`crate::stream`]).
    Stream,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Job {
    #[serde(default)]
    pub name: String,
    pub layout: Layout,
    pub prover: Prover,
    pub shape: Shape,
    pub fri: Fri,
    /// LeanZK lookup stand-in columns (extension elements).
    #[serde(default)]
    pub aux: usize,
    #[serde(default)]
    pub streaming: Streaming,
    /// Seeds every random choice; the same seed gives the same proof from either prover.
    #[serde(default)]
    pub seed: u64,
    /// Check the proof with Plonky3's verifier after timing it.
    #[serde(default)]
    pub verify: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Outcome {
    pub job: Job,
    pub threads: usize,
    pub prove_ms: f64,
    /// LeanZK phase timings (ms).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phases: Option<lean::Timings>,
    pub proof_bytes: usize,
    /// Keccak-256 of the serialised proof: equal digests mean byte-identical proofs.
    pub proof_digest: String,
    /// Most heap bytes live at once while proving (counted at the allocator).
    pub peak_heap_bytes: Option<usize>,
    /// Heap bytes live before proving.
    pub base_heap_bytes: Option<usize>,
    /// Peak resident set (native) or wasm32 linear memory size (browser), for the whole run.
    pub peak_rss_bytes: Option<u64>,
    pub verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify_error: Option<String>,
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn digest(bytes: &[u8]) -> String {
    hex(&Keccak256Hash {}.hash_iter(bytes.iter().copied()))
}

/// Run one job; returns the outcome and the serialised proof.
pub fn run(job: &Job) -> Result<(Outcome, Vec<u8>), String> {
    let air = ProxyAir::new(job.shape.clone());
    let seeds = Seeds::fixed(job.seed);
    let trace_seed = job.seed;
    let base = cfg!(feature = "peak-heap").then(crate::mem::live);
    crate::mem::reset_peak();
    let (bytes, prove_ms, phases) = match job.layout {
        Layout::Hiding => {
            let (bytes, ms) = match job.prover {
                Prover::Stock => stark::prove_stock(&air, &job.fri, &seeds, trace_seed)?,
                Prover::Stream => {
                    stark::prove_stream(&air, &job.fri, &seeds, job.streaming, trace_seed)?
                }
            };
            (bytes, ms, None)
        }
        Layout::Lean => {
            let layout = lean::Layout::new(&job.shape, job.fri.num_queries, job.aux);
            let trace = air.trace(trace_seed);
            let start = crate::now_ms();
            let (bytes, t) = match job.prover {
                Prover::Stock => {
                    let (p, t) = lean::prove(
                        &lean::stock_pcs(&job.fri, &seeds),
                        &job.fri,
                        &air,
                        &layout,
                        trace,
                        &seeds,
                    )?;
                    (postcard::to_allocvec(&p).map_err(|e| e.to_string())?, t)
                }
                Prover::Stream => {
                    let (p, t) = lean::prove(
                        &lean::stream_pcs(&job.fri, &seeds, job.streaming),
                        &job.fri,
                        &air,
                        &layout,
                        trace,
                        &seeds,
                    )?;
                    (postcard::to_allocvec(&p).map_err(|e| e.to_string())?, t)
                }
            };
            (bytes, crate::now_ms() - start, Some(t))
        }
    };
    let peak = cfg!(feature = "peak-heap").then(crate::mem::peak);
    let (verified, verify_error) = if job.verify {
        let r = match job.layout {
            Layout::Hiding => stark::verify(&air, &job.fri, &seeds, &bytes),
            Layout::Lean => lean::verify_bytes(
                &job.fri,
                &air,
                &lean::Layout::new(&job.shape, job.fri.num_queries, job.aux),
                &bytes,
            ),
        };
        (Some(r.is_ok()), r.err())
    } else {
        (None, None)
    };
    let outcome = Outcome {
        job: job.clone(),
        threads: crate::threads(),
        prove_ms,
        phases,
        proof_bytes: bytes.len(),
        proof_digest: digest(&bytes),
        peak_heap_bytes: peak,
        base_heap_bytes: base,
        peak_rss_bytes: crate::peak_rss_bytes(),
        verified,
        verify_error,
    };
    Ok((outcome, bytes))
}
