//! Canonical public-input encodings shared by statements and their Solidity encoders.

use crate::F;
use p3_field::PrimeCharacteristicRing;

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
