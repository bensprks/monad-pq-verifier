//! Experiment 13: real narrow Keccak-f[1600] AIRs for Plonky3 over KoalaBear.
//!
//! - [`keccak`]: reference permutation, round decomposition, known answers.
//! - [`narrow`]: 16-row-per-round AIRs, lanes routed by a LogUp bus or a register file.
//! - [`design`]: the three designs compared (with upstream `p3-keccak-air` as the wide one).
//! - [`checks`]: each AIR against test vectors and single-cell mutations.
//! - [`prove`]: real `HidingFriPcs` proofs, verified, timed and counted.
//! - [`security`]: Plonky3's proven soundness report and query solver, with LogUp's term.
//! - [`ops`]: constraint-evaluation operation counts for an on-chain verifier.

pub mod checks;
pub mod config;
pub mod count;
pub mod design;
pub mod keccak;
pub mod narrow;
pub mod ops;
pub mod prove;
pub mod security;
