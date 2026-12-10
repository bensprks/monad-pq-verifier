//! Canonical public-input encodings shared by statements and their Solidity encoders.

use crate::F;
use p3_field::{PrimeCharacteristicRing, PrimeField32};

/// Number of 27-bit limbs in an encoded EVM address.
pub const ADDRESS_LIMBS: usize = 6;

/// Encodes a 20-byte EVM address into 6 x 27-bit little-endian canonical KoalaBear limbs (`< P`).
pub fn encode_address(addr: [u8; 20]) -> [F; ADDRESS_LIMBS] {
    let mut val = [0u8; 32];
    val[12..32].copy_from_slice(&addr);
    let hi = u128::from_be_bytes(val[0..16].try_into().unwrap());
    let lo = u128::from_be_bytes(val[16..32].try_into().unwrap());
    let mask = (1u128 << 27) - 1;
    let l0 = (lo & mask) as u32;
    let l1 = ((lo >> 27) & mask) as u32;
    let l2 = ((lo >> 54) & mask) as u32;
    let l3 = ((lo >> 81) & mask) as u32;
    // Bits 108..135 span lo[108..128] (20 bits) and hi[0..7] (7 bits).
    let l4 = (((lo >> 108) | ((hi & 0x7f) << 20)) & mask) as u32;
    // Bits 135..160 are hi[7..32] (25 bits).
    let l5 = ((hi >> 7) & ((1u128 << 25) - 1)) as u32;
    [l0, l1, l2, l3, l4, l5].map(F::from_u32)
}

/// Splits `value` into `num_limbs` least-significant-first canonical KoalaBear limbs of
/// `limb_bits` bits (`1..=30`), returning `None` if `limb_bits` or `num_limbs` is out of range
/// or `value >= 2^(limb_bits * num_limbs)`.
///
/// Matches `PublicInputs.writeLimbs` in `src/stark/PublicInputs.sol`.
pub fn encode_limbs(value: u64, limb_bits: usize, num_limbs: usize) -> Option<Vec<F>> {
    if limb_bits == 0 || limb_bits > 30 || num_limbs == 0 || num_limbs > 255 / limb_bits {
        return None;
    }
    let total_bits = limb_bits * num_limbs;
    if total_bits < 64 && (value >> total_bits) != 0 {
        return None;
    }
    let mask = (1u64 << limb_bits) - 1;
    let mut out = Vec::with_capacity(num_limbs);
    let mut rem = value;
    for _ in 0..num_limbs {
        out.push(F::from_u32((rem & mask) as u32));
        rem >>= limb_bits;
    }
    Some(out)
}

/// Reduces each of the 8 big-endian 32-bit lanes of `word` modulo `KoalaBear::ORDER_U32`.
///
/// Matches `PublicInputs.reduce(bytes32)` in `src/stark/PublicInputs.sol`.
pub fn reduce_word(word: &[u8; 32]) -> [F; 8] {
    core::array::from_fn(|i| {
        let lane = u32::from_be_bytes(word[4 * i..4 * i + 4].try_into().unwrap());
        F::from_u32(lane % F::ORDER_U32)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rescue24::{decode_digest, encode_digest};

    fn raw(xs: Vec<F>) -> Vec<u32> {
        xs.into_iter().map(|v| v.as_canonical_u32()).collect()
    }

    #[test]
    fn encode_limbs_roundtrip_and_rejects_invalid() {
        let m30 = (1u32 << 30) - 1;
        assert_eq!(
            raw(encode_limbs((1u64 << 60) - 1, 30, 2).unwrap()),
            [m30, m30]
        );
        assert!(encode_limbs(1u64 << 60, 30, 2).is_none());
        assert_eq!(raw(encode_limbs(u64::MAX, 30, 3).unwrap()), [m30, m30, 0xf]);
        assert_eq!(
            raw(encode_limbs(0x0123_4567_89ab_cdef, 16, 4).unwrap()),
            [0xcdef, 0x89ab, 0x4567, 0x0123]
        );
        assert_eq!(raw(encode_limbs(42, 30, 4).unwrap()), [42, 0, 0, 0]);
        assert_eq!(raw(encode_limbs(1, 1, 1).unwrap()), [1]);
        for (v, b, n) in [
            (0, 0, 1),
            (0, 31, 1),
            (0, 30, 0),
            (0, 16, 16),
            (0, 30, usize::MAX),
            (2, 1, 1),
        ] {
            assert!(encode_limbs(v, b, n).is_none());
        }
    }

    #[test]
    fn reduce_word_canonical_and_idempotent() {
        let p = F::ORDER_U32;
        let canon = [
            0x30, 0x40, 0x4c, 0xfb, 0x62, 0x5d, 0xc4, 0xae, 0x76, 0xa1, 0x01, 0x76, 0x6b, 0xf9,
            0x07, 0x03, 0x6b, 0xf6, 0x10, 0x15, 0x01, 0xf6, 0x9a, 0x88, 0x1b, 0x65, 0xda, 0x02,
            0x77, 0x2a, 0x27, 0x75,
        ];
        assert_eq!(reduce_word(&canon), decode_digest(canon).unwrap());
        let lanes = [p, p + 1, 2 * p - 1, u32::MAX, 0, p - 1, p + 42, 0x8000_0000];
        let mut word = [0u8; 32];
        for (i, l) in lanes.into_iter().enumerate() {
            word[4 * i..4 * i + 4].copy_from_slice(&l.to_be_bytes());
        }
        let r = reduce_word(&word);
        assert_eq!(r.map(|v| v.as_canonical_u32()), lanes.map(|l| l % p));
        assert_eq!(reduce_word(&encode_digest(&r)), r);
    }
}
