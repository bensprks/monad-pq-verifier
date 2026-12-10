//! RSA-2048 signature verification (`e = 65537`) in an AIR.
//!
//! - [`arith`]: the witness arithmetic over 187 limbs of 11 bits and the no-wraparound argument.
//! - [`chip`]: one modular multiplication per block of rows, as sign-bit columns and Horner
//!   accumulators at a challenge `gamma`; an application AIR composes it with its own row layout,
//!   flags and challenge values.
//! - [`air`]: a standalone test AIR, `s^65537 mod N = EM(digest)` (PKCS#1 v1.5, SHA-256), with
//!   the modulus and digest public, differentially tested against its generated Solidity verifier.

pub mod air;
pub mod arith;
pub mod chip;
#[cfg(test)]
mod tests;

/// Two RSA-2048 test vectors under one **test-only** key: the modulus (256 bytes, big-endian),
/// then per vector the signature (256 bytes, big-endian) and the signed SHA-256 digest (32 bytes).
pub const TEST_VECTORS: &[u8] = include_bytes!("test_vectors.bin");

/// `(modulus, signature, digest)` of test vector `i`.
pub fn test_vector(i: usize) -> (&'static [u8], &'static [u8], [u8; 32]) {
    let n = &TEST_VECTORS[..arith::MODULUS_BYTES];
    let v = &TEST_VECTORS[arith::MODULUS_BYTES + i * (arith::MODULUS_BYTES + 32)..];
    let digest = v[arith::MODULUS_BYTES..arith::MODULUS_BYTES + 32]
        .try_into()
        .unwrap();
    (n, &v[..arith::MODULUS_BYTES], digest)
}

/// Number of test vectors in [`TEST_VECTORS`].
pub fn num_test_vectors() -> usize {
    (TEST_VECTORS.len() - arith::MODULUS_BYTES) / (arith::MODULUS_BYTES + 32)
}
