//! SHA-256 (FIPS 180-4) compression: a plain reference implementation, message padding, and the
//! narrow serialized STARK chip ([`chip`]) with its standalone test AIR ([`blocks_air`]).

pub mod blocks_air;
pub mod chip;

/// FIPS 180-4 §4.2.2 round constants.
pub const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// FIPS 180-4 §5.3.3 initial hash value.
pub const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

pub const fn big_sigma0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}
pub const fn big_sigma1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}
pub const fn small_sigma0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}
pub const fn small_sigma1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}
pub const fn ch(e: u32, f: u32, g: u32) -> u32 {
    (e & f) ^ (!e & g)
}
pub const fn maj(a: u32, b: u32, c: u32) -> u32 {
    (a & b) ^ (a & c) ^ (b & c)
}

/// One message block as sixteen big-endian words.
pub type Block = [u32; 16];

/// FIPS 180-4 §6.2.2 message schedule, extended past `W[63]` with the same recurrence up to `len`
/// words (the chip keeps computing it in the last 16 rounds; the extra words are never used).
pub fn schedule(block: &Block, len: usize) -> Vec<u32> {
    let mut w = block.to_vec();
    for j in 16..len {
        w.push(
            small_sigma1(w[j - 2])
                .wrapping_add(w[j - 7])
                .wrapping_add(small_sigma0(w[j - 15]))
                .wrapping_add(w[j - 16]),
        );
    }
    w
}

/// FIPS 180-4 §6.2.2 compression function.
pub fn compress(h: [u32; 8], block: &Block) -> [u32; 8] {
    let w = schedule(block, 64);
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
    for t in 0..64 {
        let t1 = hh
            .wrapping_add(big_sigma1(e))
            .wrapping_add(ch(e, f, g))
            .wrapping_add(K[t])
            .wrapping_add(w[t]);
        let t2 = big_sigma0(a).wrapping_add(maj(a, b, c));
        (hh, g, f, e, d, c, b, a) = (g, f, e, d.wrapping_add(t1), c, b, a, t1.wrapping_add(t2));
    }
    let s = [a, b, c, d, e, f, g, hh];
    core::array::from_fn(|i| h[i].wrapping_add(s[i]))
}

/// FIPS 180-4 §5.1.1 padding, split into blocks.
pub fn pad(message: &[u8]) -> Vec<Block> {
    let mut m = message.to_vec();
    let bit_len = (message.len() as u64).wrapping_mul(8);
    m.push(0x80);
    while m.len() % 64 != 56 {
        m.push(0);
    }
    m.extend_from_slice(&bit_len.to_be_bytes());
    m.chunks(64)
        .map(|c| {
            core::array::from_fn(|i| u32::from_be_bytes(c[4 * i..4 * i + 4].try_into().unwrap()))
        })
        .collect()
}

/// Chains [`compress`] from [`IV`] over `blocks`.
pub fn hash_blocks(blocks: &[Block]) -> [u32; 8] {
    blocks.iter().fold(IV, compress)
}

/// SHA-256 of `message` as 32 bytes.
pub fn sha256(message: &[u8]) -> [u8; 32] {
    let h = hash_blocks(&pad(message));
    let mut out = [0u8; 32];
    for (i, w) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

/// FIPS 180-2 Appendix B / NIST CAVP example vectors: `(message, digest)`.
pub const NIST_VECTORS: [(&[u8], &str); 4] = [
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    ),
    (
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn reference_matches_nist_vectors() {
        for (msg, digest) in NIST_VECTORS {
            assert_eq!(hex(&sha256(msg)), digest);
        }
        // FIPS 180-2 B.3: one million repetitions of "a".
        assert_eq!(
            hex(&sha256(&vec![b'a'; 1_000_000])),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }
}
