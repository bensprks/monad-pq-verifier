//! Live proof-of-work grinding: Plonky3's `SerializingChallenger32::grind` over a Keccak-256
//! transcript, timed on fresh transcript states.
//!
//! The witness is the first passing candidate, so `witness + 1` candidates were hashed at
//! least; the rate below counts only those, so work a parallel search spends past the winner
//! lowers it. It is the rate a prover sees.

use p3_challenger::{CanObserve, GrindingChallenger};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use serde::{Deserialize, Serialize};

use crate::config::{F, challenger};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GrindJob {
    pub bits: usize,
    pub trials: usize,
    #[serde(default)]
    pub seed: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Trial {
    pub witness: u32,
    pub ms: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct GrindOutcome {
    pub job: GrindJob,
    pub threads: usize,
    pub trials: Vec<Trial>,
    /// Candidates hashed at least: Σ (witness + 1).
    pub hashes: u64,
    pub total_ms: f64,
    /// Candidates per second over all trials (measured).
    pub hashes_per_s: f64,
    /// Expected milliseconds per grind at `bits` = 2^bits / rate (from the measured rate).
    pub expected_ms_at: Vec<(usize, f64)>,
}

pub fn run(job: &GrindJob) -> GrindOutcome {
    let mut trials = Vec::with_capacity(job.trials);
    for i in 0..job.trials {
        let mut ch = challenger();
        ch.observe(F::from_u64(
            job.seed.wrapping_mul(1 << 20).wrapping_add(i as u64) % u64::from(F::ORDER_U32),
        ));
        let start = crate::now_ms();
        let w = ch.grind(job.bits);
        let ms = crate::now_ms() - start;
        trials.push(Trial {
            witness: w.as_canonical_u32(),
            ms,
        });
    }
    let hashes: u64 = trials.iter().map(|t| u64::from(t.witness) + 1).sum();
    let total_ms: f64 = trials.iter().map(|t| t.ms).sum();
    let rate = hashes as f64 / (total_ms / 1e3);
    let expected_ms_at = [16, 20, 22, 24, 26, 28]
        .into_iter()
        .map(|b| (b, (1u64 << b) as f64 / rate * 1e3))
        .collect();
    GrindOutcome {
        job: job.clone(),
        threads: crate::threads(),
        trials,
        hashes,
        total_ms,
        hashes_per_s: rate,
        expected_ms_at,
    }
}
