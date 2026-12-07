//! Experiment 10: proof size of Plonky3's uni-stark with hiding FRI as a function
//! of an AIR's shape.
//!
//! - [`proxy`]: an AIR with a given shape and nothing else.
//! - [`stark`]: hiding-FRI proofs of it, counted part by part, and the proven
//!   query count for any shape.
//! - [`multi`]: multi-stark proofs of it, for the column evaluations they carry.
//! - [`count`]: what a serialised proof component is made of.

pub mod count;
pub mod multi;
pub mod proxy;
pub mod stark;

/// 32 bytes from the operating system's CSPRNG.
pub fn os_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("OS randomness");
    seed
}
