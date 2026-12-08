//! The configuration every prover here shares: KoalaBear⁵, Keccak-256 salted Merkle trees and a
//! Keccak-256 Fiat–Shamir transcript, as in Experiment 12 (`research-archive-exp12`), with all
//! randomness drawn from fixed seeds so two provers can be compared byte for byte.

use chacha20::ChaCha12Rng;
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_fri::FriParameters;
use p3_keccak::{Keccak256Hash, KeccakF, VECTOR_LEN};
use p3_koala_bear::KoalaBear;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{
    CompressionFunctionFromHasher, MerkleCap, PaddingFreeSponge, SerializingHasher,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::{Deserialize, Serialize};

pub type F = KoalaBear;
pub type EF = QuinticTrinomialExtensionField<F>;
pub const EXT: usize = 5;

pub type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
pub type FieldHash = SerializingHasher<U64Hash>;
pub type Compress = CompressionFunctionFromHasher<U64Hash, 2, 4>;
/// Salt per Merkle leaf, in base-field elements: 5 × 31 = 155 bits.
pub const SALT_ELEMS: usize = 5;
pub type PackedF = [F; VECTOR_LEN];
pub type PackedW = [u64; VECTOR_LEN];
pub type Digest = [u64; 4];
pub type Cap = MerkleCap<F, Digest>;

/// Plonky3's salted Keccak-256 Merkle tree, as the stock provers use it.
pub type StockMmcs =
    MerkleTreeHidingMmcs<PackedF, PackedW, FieldHash, Compress, StdRng, 2, 4, SALT_ELEMS>;
/// The FRI commit-phase trees: the same tree over extension elements, unchanged by streaming.
pub type ChallengeMmcs = ExtensionMmcs<F, EF, StockMmcs>;
pub type Challenger = SerializingChallenger32<F, HashChallenger<u8, Keccak256Hash, 32>>;
pub type Dft = Radix2DitParallel<F>;

/// Keccak-256 digests: 128-bit collision resistance.
pub const COLLISION_BITS: usize = 128;

/// FRI settings (Experiment 12's `Fri`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Fri {
    pub log_blowup: usize,
    pub num_queries: usize,
    /// Grinding before the queries are drawn.
    pub pow_bits: usize,
    /// Grinding at the out-of-domain and batching challenges.
    pub side_pow_bits: usize,
    /// Grinding before each folding challenge.
    #[serde(default)]
    pub commit_pow_bits: usize,
    pub max_log_arity: usize,
    pub log_final_poly_len: usize,
    pub cap_height: usize,
}

/// Every random choice a proof makes comes from one of these seeds.
#[derive(Clone, Copy, Debug)]
pub struct Seeds {
    /// Salts of the committed input trees.
    pub input_mmcs: [u8; 32],
    /// Salts of the FRI commit-phase trees.
    pub fri_mmcs: [u8; 32],
    /// The hiding PCS's masks (HidingFriPcs only).
    pub pcs: [u8; 32],
    /// The LeanZK prover's random rows and masks (LeanZK only).
    pub prover: [u8; 32],
}

impl Seeds {
    /// Seeds expanded from one 32-byte master seed.
    pub fn from_master(master: [u8; 32]) -> Self {
        let mut rng = ChaCha12Rng::from_seed(master);
        let mut next = || {
            let mut s = [0u8; 32];
            rng.fill_bytes(&mut s);
            s
        };
        Self {
            input_mmcs: next(),
            fri_mmcs: next(),
            pcs: next(),
            prover: next(),
        }
    }

    /// Seeds for a reproducible run.
    pub fn fixed(n: u64) -> Self {
        let mut master = [0u8; 32];
        master[..8].copy_from_slice(&n.to_le_bytes());
        Self::from_master(master)
    }
}

/// The stock salted tree with its salts drawn from `seed`.
pub fn stock_mmcs(cap_height: usize, seed: [u8; 32]) -> StockMmcs {
    let h = U64Hash::new(KeccakF {});
    StockMmcs::new(
        FieldHash::new(h),
        Compress::new(h),
        cap_height,
        StdRng::from_seed(seed),
    )
}

pub fn fri_params(fri: &Fri, seed: [u8; 32]) -> FriParameters<ChallengeMmcs> {
    FriParameters {
        log_blowup: fri.log_blowup,
        log_final_poly_len: fri.log_final_poly_len,
        max_log_arity: fri.max_log_arity,
        num_queries: fri.num_queries,
        batch_proof_of_work_bits: fri.side_pow_bits,
        commit_proof_of_work_bits: fri.commit_pow_bits,
        query_proof_of_work_bits: fri.pow_bits,
        mmcs: ChallengeMmcs::new(stock_mmcs(fri.cap_height, seed)),
    }
}

pub fn challenger() -> Challenger {
    Challenger::from_hasher(vec![], Keccak256Hash {})
}
