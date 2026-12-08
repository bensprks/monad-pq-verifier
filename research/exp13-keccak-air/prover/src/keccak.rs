//! Keccak-f[1600] reference: constants, one round split into the values the AIRs commit,
//! and the Keccak team's known-answer vectors.
//!
//! Lane `(x, y)` of a state is `state[x + 5y]`, as in the Keccak reference.

/// Rotation offsets `r[x][y]` of rho.
pub const R: [[u32; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

/// Round constants of iota.
pub const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

/// The only bit positions any round constant sets: 2^j − 1 for j = 0..7.
pub const RC_POS: [usize; 7] = [0, 1, 3, 7, 15, 31, 63];

pub const ROUNDS: usize = 24;

/// Where pi sends lane `(x, y)`: `B[y][(2x + 3y) mod 5] = rot(A'[x][y], r[x][y])`.
pub const fn pi_dest(x: usize, y: usize) -> (usize, usize) {
    (y, (2 * x + 3 * y) % 5)
}

/// Which lane pi brings to `B[X][Y]`.
pub const fn pi_src(bx: usize, by: usize) -> (usize, usize) {
    ((bx + 3 * by) % 5, bx)
}

pub const fn lane(x: usize, y: usize) -> usize {
    x + 5 * y
}

/// Everything one round computes, in the form the AIRs commit it.
#[derive(Clone, Debug)]
pub struct Round {
    /// Round input A.
    pub a: [u64; 25],
    /// Column parities C[x] = xor_y A[x][y].
    pub c: [u64; 5],
    /// C'[x] = C[x] ^ C[x-1] ^ rot(C[x+1], 1) = C[x] ^ D[x].
    pub c_prime: [u64; 5],
    /// Theta output A' = A ^ D.
    pub a_prime: [u64; 25],
    /// B = rho-pi(A'), indexed like a state.
    pub b: [u64; 25],
    /// Chi output before iota.
    pub chi: [u64; 25],
    /// Round output (after iota).
    pub out: [u64; 25],
}

pub fn round(a: [u64; 25], r: usize) -> Round {
    let c: [u64; 5] = core::array::from_fn(|x| (0..5).fold(0, |acc, y| acc ^ a[lane(x, y)]));
    let d: [u64; 5] = core::array::from_fn(|x| c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1));
    let c_prime: [u64; 5] = core::array::from_fn(|x| c[x] ^ d[x]);
    let a_prime: [u64; 25] = core::array::from_fn(|i| a[i] ^ d[i % 5]);
    let mut b = [0u64; 25];
    for x in 0..5 {
        for y in 0..5 {
            let (bx, by) = pi_dest(x, y);
            b[lane(bx, by)] = a_prime[lane(x, y)].rotate_left(R[x][y]);
        }
    }
    let chi: [u64; 25] = core::array::from_fn(|i| {
        let (x, y) = (i % 5, i / 5);
        b[i] ^ (!b[lane((x + 1) % 5, y)] & b[lane((x + 2) % 5, y)])
    });
    let mut out = chi;
    out[0] ^= RC[r];
    Round { a, c, c_prime, a_prime, b, chi, out }
}

/// All 24 rounds of one permutation.
pub fn rounds(input: [u64; 25]) -> Vec<Round> {
    let mut a = input;
    (0..ROUNDS)
        .map(|r| {
            let rd = round(a, r);
            a = rd.out;
            rd
        })
        .collect()
}

pub fn keccak_f(input: [u64; 25]) -> [u64; 25] {
    rounds(input).last().expect("24 rounds").out
}

/// Keccak-f[1600] of the all-zero state (KeccakF-1600-IntermediateValues.txt).
pub const KAT_ZERO: [u64; 25] = [
    0xF1258F7940E1DDE7,
    0x84D5CCF933C0478A,
    0xD598261EA65AA9EE,
    0xBD1547306F80494D,
    0x8B284E056253D057,
    0xFF97A42D7F8E6FD4,
    0x90FEE5A0A44647C4,
    0x8C5BDA0CD6192E76,
    0xAD30A6F71B19059C,
    0x30935AB7D08FFC64,
    0xEB5AA93F2317D635,
    0xA9A6E6260D712103,
    0x81A57C16DBCF555F,
    0x43B831CD0347C826,
    0x01F22F1A11A5569F,
    0x05E5635A21D9AE61,
    0x64BEFEF28CC970F2,
    0x613670957BC46611,
    0xB87C5A554FD00ECB,
    0x8C3EE88A1CCF32C8,
    0x940C7922AE3A2614,
    0x1841F924A2C509E4,
    0x16F53526E70465C2,
    0x75F644E97F30A13B,
    0xEAF1FF7B5CECA249,
];

/// Keccak-f[1600] applied to [`KAT_ZERO`] (the same file's second permutation).
pub const KAT_ZERO_TWICE: [u64; 25] = [
    0x2D5C954DF96ECB3C,
    0x6A332CD07057B56D,
    0x093D8D1270D76B6C,
    0x8A20D9B25569D094,
    0x4F9C4F99E5E7F156,
    0xF957B9A2DA65FB38,
    0x85773DAE1275AF0D,
    0xFAF4F247C3D810F7,
    0x1F1B9EE6F79A8759,
    0xE4FECC0FEE98B425,
    0x68CE61B6B9CE68A1,
    0xDEEA66C4BA8F974F,
    0x33C43D836EAFB1F5,
    0xE00654042719DBD9,
    0x7CF8A9F009831265,
    0xFD5449A6BF174743,
    0x97DDAD33D8994B40,
    0x48EAD5FC5D0BE774,
    0xE3B8C8EE55B7B03C,
    0x91A0226E649E42E9,
    0x900E3129E7BADD7B,
    0x202A9EC5FAA3CCE8,
    0x5B3402464E1C3DB6,
    0x609F4E62A44C1059,
    0x20D06CD26A8FBF5C,
];

/// The benchmark's 20 permutation inputs: a chain starting from the zero state (so the
/// first two outputs are the known-answer vectors), then fixed pseudo-random states.
pub fn inputs(n: usize, seed: u64) -> Vec<[u64; 25]> {
    let mut out = Vec::with_capacity(n);
    let mut s = [0u64; 25];
    for i in 0..n {
        if i < 2 {
            out.push(s);
            s = keccak_f(s);
        } else {
            let mut st = seed ^ (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            out.push(core::array::from_fn(|_| {
                st ^= st << 13;
                st ^= st >> 7;
                st ^= st << 17;
                st
            }));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_answers() {
        assert_eq!(keccak_f([0; 25]), KAT_ZERO);
        assert_eq!(keccak_f(KAT_ZERO), KAT_ZERO_TWICE);
    }

    #[test]
    fn matches_tiny_keccak() {
        for input in inputs(20, 7) {
            let mut t = input;
            tiny_keccak::keccakf(&mut t);
            assert_eq!(keccak_f(input), t);
        }
    }

    #[test]
    fn pi_is_a_bijection() {
        for x in 0..5 {
            for y in 0..5 {
                let (bx, by) = pi_dest(x, y);
                assert_eq!(pi_src(bx, by), (x, y));
            }
        }
    }
}
