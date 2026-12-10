//! Athena Consortium's unmodified `RESCUE(p, 24, 8)` true capacity-8 sponge over KoalaBear
//! (report v1.0.1, `t = 24, r = 16, c = 8, alpha = 3, 8` rounds).
//!
//! True sponge 2-to-1 compression (zero feed-forward):
//!   `C(a, b, tag) = perm_24(a[0..8] || b[0..8] || [tag, 0, 0, 0, 0, 0, 0, 0])[0..8]`.
//! The domain tag is chosen by the application. Digests use the Solidity `bytes32` encoding of
//! `Rescue24HintedSwar`: lane 0 first, big-endian per lane, every lane strictly below `p`.

use std::sync::OnceLock;

use crate::F;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};

#[allow(clippy::unreadable_literal, dead_code)]
pub(crate) mod rescue24_consts {
    include!("rescue24_consts.rs");
}

pub use rescue24_consts::{RESCUE_BETA, RESCUE_ROUNDS, RESCUE_TEST_VECTOR};
use rescue24_consts::{RESCUE_MDS, RESCUE_RC, RESCUE_T};

/// State width of Athena `RESCUE(p, 24, 8)`.
pub const T: usize = RESCUE_T;
/// Number of field elements in a digest.
pub const D: usize = 8;
/// Number of full Rescue-Prime rounds.
pub const ROUNDS: usize = RESCUE_ROUNDS;
/// Inverse S-box exponent `alpha^-1 mod (p - 1)` for `alpha = 3` on KoalaBear.
pub const BETA: u64 = RESCUE_BETA;
/// KoalaBear prime modulus `p = 2^31 - 2^24 + 1`.
pub const P_U32: u32 = 0x7f00_0001;
/// Exact byte length of the calldata hints for one compression.
pub const HINT_BYTES: usize = ROUNDS * T * 4;

/// A Rescue-24 digest in lane order, with each element represented by the pinned KoalaBear type.
pub type Digest = [F; D];

/// Canonical Rescue-24 capacity domain tag (`< P`), matching Solidity `Rescue24HintedSwar`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DomainTag(u32);

impl DomainTag {
    /// Returns `Some(tag)` iff `raw < P_U32`.
    pub const fn new(raw: u32) -> Option<Self> {
        if raw < P_U32 { Some(Self(raw)) } else { None }
    }

    /// Const-checked domain tag for compile-time constants; panics if `raw >= P_U32`.
    pub const fn from_const(raw: u32) -> Self {
        assert!(raw < P_U32, "Rescue-24 domain tag must be < P");
        Self(raw)
    }

    pub const fn as_u32(self) -> u32 {
        self.0
    }

    pub fn as_field(self) -> F {
        F::from_u32(self.0)
    }
}

impl TryFrom<u32> for DomainTag {
    type Error = ();

    fn try_from(raw: u32) -> Result<Self, Self::Error> {
        Self::new(raw).ok_or(())
    }
}

/// Precomputed Athena `RESCUE(p, 24, 8)` field constants (`M`, `M^-1`, round constants, and `d[r]`).
pub struct Consts {
    pub m: [[F; T]; T],
    pub mi: [[F; T]; T],
    pub rc: [[F; T]; 2 * ROUNDS],
    /// `d[r] = M^-1 * rc[2r + 1]`.
    pub d: [[F; T]; ROUNDS],
}

/// Matrix-vector product over `F_p` for the `T x T` Rescue-24 MDS matrix.
pub fn matvec(m: &[[F; T]; T], x: &[F; T]) -> [F; T] {
    core::array::from_fn(|a| (0..T).fold(F::ZERO, |acc, b| acc + m[a][b] * x[b]))
}

fn invert_mds(mut a: [[F; T]; T]) -> [[F; T]; T] {
    let mut inv: [[F; T]; T] =
        core::array::from_fn(|i| core::array::from_fn(|j| if i == j { F::ONE } else { F::ZERO }));
    for col in 0..T {
        let piv = (col..T)
            .find(|&r| a[r][col] != F::ZERO)
            .expect("invertible MDS");
        a.swap(col, piv);
        inv.swap(col, piv);
        let s = a[col][col].inverse();
        for j in 0..T {
            a[col][j] *= s;
            inv[col][j] *= s;
        }
        for r in 0..T {
            if r != col && a[r][col] != F::ZERO {
                let f = a[r][col];
                for j in 0..T {
                    let aj = a[col][j] * f;
                    let ij = inv[col][j] * f;
                    a[r][j] -= aj;
                    inv[r][j] -= ij;
                }
            }
        }
    }
    inv
}

/// Returns the cached Athena `RESCUE(p, 24, 8)` field constants.
pub fn consts() -> &'static Consts {
    static CONSTS: OnceLock<Consts> = OnceLock::new();
    CONSTS.get_or_init(|| {
        let f = F::from_u32;
        let m: [[F; T]; T] =
            core::array::from_fn(|a| core::array::from_fn(|b| f(RESCUE_MDS[a][b])));
        let mi = invert_mds(m);
        let rc: [[F; T]; 2 * ROUNDS] =
            core::array::from_fn(|r| core::array::from_fn(|a| f(RESCUE_RC[r][a])));
        let d = core::array::from_fn(|r| matvec(&mi, &rc[2 * r + 1]));
        Consts { m, mi, rc, d }
    })
}

/// Evaluates one Rescue-24 round `r`, returning `(next_state, inverse_sbox_output)`.
pub fn round(c: &Consts, state: [F; T], r: usize) -> ([F; T], [F; T]) {
    let cubed = state.map(|value| value.cube());
    let mid = matvec(&c.m, &cubed);
    let inv = core::array::from_fn(|a| (mid[a] + c.rc[2 * r][a]).exp_u64(BETA));
    let next = matvec(&c.m, &inv);
    (core::array::from_fn(|a| next[a] + c.rc[2 * r + 1][a]), inv)
}

/// The 9 states of one permutation (input, then after each round).
pub fn states(c: &Consts, input: [F; T]) -> Vec<[F; T]> {
    let mut state = input;
    let mut out = vec![state];
    for r in 0..ROUNDS {
        (state, _) = round(c, state, r);
        out.push(state);
    }
    out
}

/// Builds the 24-lane true capacity-8 sponge input `a[0..8] || b[0..8] || [domain_tag, 0..0]`.
pub fn sponge_input(a: &[F; D], b: &[F; D], domain_tag: DomainTag) -> [F; T] {
    core::array::from_fn(|i| {
        if i < D {
            a[i]
        } else if i < 2 * D {
            b[i - D]
        } else if i == 2 * D {
            domain_tag.as_field()
        } else {
            F::ZERO
        }
    })
}

pub(crate) fn compress24(c: &Consts, a: &[F; D], b: &[F; D], domain_tag: DomainTag) -> [F; D] {
    let out = states(c, sponge_input(a, b, domain_tag)).pop().unwrap();
    core::array::from_fn(|i| out[i])
}

/// Serializes a digest to its Solidity `bytes32` representation: lane 0 first, big-endian per lane.
pub fn encode_digest(digest: &Digest) -> [u8; 32] {
    pack_digest_lanes(digest.map(|lane| lane.as_canonical_u32()))
}

pub(crate) fn pack_digest_lanes(lanes: [u32; D]) -> [u8; 32] {
    let mut word = [0; 32];
    for (lane, bytes) in lanes.into_iter().zip(word.chunks_exact_mut(4)) {
        bytes.copy_from_slice(&lane.to_be_bytes());
    }
    word
}

/// Decodes a Solidity `bytes32` digest, rejecting any non-canonical lane.
pub fn decode_digest(word: [u8; 32]) -> Option<Digest> {
    let mut digest = [F::ZERO; D];
    for (lane, bytes) in digest.iter_mut().zip(word.chunks_exact(4)) {
        let value = u32::from_be_bytes(bytes.try_into().unwrap());
        if value >= P_U32 {
            return None;
        }
        *lane = F::from_u32(value);
    }
    Some(digest)
}

/// Computes a Rescue-24 compression under a canonical domain tag (`< P`).
pub fn compress(left: &Digest, right: &Digest, domain_tag: DomainTag) -> Digest {
    compress24(consts(), left, right, domain_tag)
}

/// Returns a compression and its exact 768-byte on-chain hint frame.
pub fn compress_with_hints(
    left: &Digest,
    right: &Digest,
    domain_tag: DomainTag,
) -> (Digest, [u8; HINT_BYTES]) {
    let c = consts();
    let mut state = sponge_input(left, right, domain_tag);
    let mut hints = [0; HINT_BYTES];
    for (r, frame) in hints.chunks_exact_mut(T * 4).enumerate() {
        let inv;
        (state, inv) = round(c, state, r);
        for (lane, bytes) in inv.iter().zip(frame.chunks_exact_mut(4)) {
            bytes.copy_from_slice(&lane.as_canonical_u32().to_be_bytes());
        }
    }
    (core::array::from_fn(|i| state[i]), hints)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_keccak::Keccak256Hash;

    #[test]
    fn digest_and_hints_match_solidity_vector() {
        use p3_symmetric::CryptographicHasher;
        let left = [
            0x30, 0x40, 0x4c, 0xfb, 0x62, 0x5d, 0xc4, 0xae, 0x76, 0xa1, 0x01, 0x76, 0x6b, 0xf9,
            0x07, 0x03, 0x6b, 0xf6, 0x10, 0x15, 0x01, 0xf6, 0x9a, 0x88, 0x1b, 0x65, 0xda, 0x02,
            0x77, 0x2a, 0x27, 0x75,
        ];
        let right = [
            0x6f, 0x94, 0x21, 0xa6, 0x27, 0x02, 0x19, 0xdb, 0x51, 0x77, 0x94, 0x1d, 0x3c, 0x9d,
            0xfd, 0x9c, 0x05, 0x6d, 0x1a, 0xe8, 0x6d, 0xd4, 0x5b, 0x0a, 0x79, 0xfa, 0xfd, 0x0b,
            0x60, 0xf1, 0xf7, 0xd6,
        ];
        let left_lanes = decode_digest(left).unwrap();
        let right_lanes = decode_digest(right).unwrap();
        assert_eq!(encode_digest(&left_lanes), left);
        assert_eq!(encode_digest(&right_lanes), right);
        assert!(decode_digest([0xff; 32]).is_none());

        let tag = DomainTag::from_const(1);
        let (digest, hints) = compress_with_hints(&left_lanes, &right_lanes, tag);
        assert_eq!(digest, compress(&left_lanes, &right_lanes, tag));
        assert!(DomainTag::new(P_U32).is_none() && DomainTag::new(u32::MAX).is_none());
        assert_eq!(DomainTag::new(P_U32 - 1).unwrap().as_u32(), P_U32 - 1);
        assert_eq!(
            encode_digest(&digest),
            [
                0x57, 0x7a, 0xb3, 0x84, 0x4b, 0x80, 0xe9, 0x8e, 0x62, 0xef, 0x85, 0xa7, 0x14, 0x0f,
                0x75, 0x3d, 0x66, 0xff, 0x87, 0xdc, 0x1a, 0x4f, 0xaa, 0x4a, 0x5d, 0x20, 0x4b, 0xaa,
                0x0a, 0xff, 0x47, 0xef
            ]
        );
        assert_eq!(
            crate::hex_bytes(&Keccak256Hash {}.hash_iter(hints)),
            "0x7a972d8bfffcd06736b95d75a6dd9f661f1a4dbaf2f2f15c0a470a4e98f8dbc9"
        );
    }

    #[test]
    fn athena_t24_test_vector_and_mds_inverse() {
        let c = consts();
        let out = states(c, core::array::from_fn(F::from_usize))
            .pop()
            .unwrap();
        for a in 0..T {
            assert_eq!(out[a].as_canonical_u32(), RESCUE_TEST_VECTOR[a], "lane {a}");
            for b in 0..T {
                let v = (0..T).fold(F::ZERO, |acc, j| acc + c.m[a][j] * c.mi[j][b]);
                assert_eq!(
                    v,
                    if a == b { F::ONE } else { F::ZERO },
                    "M * M^-1 ({a},{b})"
                );
            }
        }
    }

    #[test]
    fn cube_map_is_bijection_on_koalabear() {
        // Since P = 2^31 - 2^24 + 1 is prime and 3 * RESCUE_BETA == 2 * (P - 1) + 1,
        // Fermat's Little Theorem guarantees (y^3)^BETA == y for every y in F_P, so every
        // inverse-S-box hint in `Rescue24HintedSwar` is unique.
        assert_eq!(3u64 * RESCUE_BETA, 2u64 * u64::from(P_U32 - 1) + 1);
        for sample in [0u32, 1, 2, 3, 42, 0x3fff_ffff, P_U32 - 2, P_U32 - 1] {
            let y = F::from_u32(sample);
            assert_eq!(y.cube().exp_u64(RESCUE_BETA), y);
            assert_eq!(y.exp_u64(RESCUE_BETA).cube(), y);
        }
    }
}
