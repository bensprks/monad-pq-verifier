//! Byte-level mirror of `src/crypto/KeccakSponge.sol` (itself a mirror of Plonky3's
//! `SerializingChallenger32<KoalaBear, HashChallenger<u8, Keccak256Hash, 32>>`).
//!
//! The exporter replays the uni-STARK transcript with this sponge and checks every challenge
//! against a replay through Plonky3's own challenger, so the Solidity transcript logic is
//! pinned twice: here against Plonky3, and on-chain by the differential tests.

use crate::{EF, F};
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32};
use p3_keccak::Keccak256Hash;
use p3_symmetric::CryptographicHasher;

#[derive(Default)]
pub struct ByteSponge {
    input: Vec<u8>,
    output: Vec<u8>,
}

impl ByteSponge {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(&mut self, bytes: &[u8]) {
        self.output.clear();
        self.input.extend_from_slice(bytes);
    }

    fn flush(&mut self) {
        let digest: [u8; 32] = Keccak256Hash {}.hash_iter(self.input.drain(..));
        self.output = digest.to_vec();
        self.input.extend_from_slice(&digest);
    }

    pub fn sample_byte(&mut self) -> u8 {
        if self.output.is_empty() {
            self.flush();
        }
        self.output.pop().expect("non-empty after flush")
    }

    fn sample_u32(&mut self) -> u32 {
        let b = [
            self.sample_byte(),
            self.sample_byte(),
            self.sample_byte(),
            self.sample_byte(),
        ];
        u32::from_le_bytes(b)
    }

    pub fn sample_base(&mut self) -> F {
        loop {
            let v = self.sample_u32() & 0x7fff_ffff;
            if v < F::ORDER_U32 {
                return F::from_u32(v);
            }
        }
    }

    pub fn sample_ef(&mut self) -> EF {
        EF::from_basis_coefficients_fn(|_| self.sample_base())
    }

    /// Plonky3 `check_witness`: squeeze one byte, absorb the witness, sample `bits` low bits.
    pub fn check_pow(&mut self, bits: usize, witness: F) -> bool {
        if bits == 0 {
            return witness == F::ZERO;
        }
        self.sample_byte();
        self.observe(&witness.to_unique_u32().to_le_bytes());
        (self.sample_u32() & ((1u32 << bits) - 1)) == 0
    }

    /// The 32-byte chaining value a fresh `KeccakSponge` must start from to continue this
    /// transcript, valid right after a sample (the input buffer then holds only the digest).
    pub fn chaining_state(&self) -> [u8; 32] {
        assert_eq!(
            self.input.len(),
            32,
            "chaining state is only defined right after a sample"
        );
        self.input.as_slice().try_into().unwrap()
    }
}
