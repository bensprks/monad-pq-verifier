//! DKIM email statement: a strict DKIM header parser, SHA-256 of the header and of the Subject
//! value, an RSA-2048 PKCS#1 v1.5 signature check against a public modulus, and a Rescue-24 email
//! commitment and nullifier, in one AIR. Public inputs follow `monad-zk-email` layout v1
//! ([`public`]).

pub mod air;
mod aux;
pub mod fixtures;
pub mod layout;
pub mod parser;
pub mod public;
pub mod rsa;
#[cfg(test)]
mod tests;
pub mod trace;

pub use air::DkimAir;
pub use trace::{DkimInput, derive, main_trace};

/// Rescue-24 domain tags of the commitment and nullifier sponges.
pub const TAG_COMMIT_LEN: u32 = 0x454d_4301;
pub const TAG_COMMIT_ABSORB: u32 = 0x454d_4302;
pub const TAG_NULLIFIER_INIT: u32 = 0x454d_4e01;
pub const TAG_NULLIFIER_ABSORB: u32 = 0x454d_4e02;
