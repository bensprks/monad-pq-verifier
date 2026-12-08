//! The proving configuration of the repository's exporter (`prover/src/main.rs`): Plonky3
//! `HidingFriPcs` over KoalaBear with the quintic extension, standard Keccak-256 Merkle trees
//! with 5-element leaf salts, 5 random codewords per commitment, and a Keccak-256
//! `SerializingChallenger32` transcript. Only the FRI parameters vary.

use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::Keccak256Hash;
use p3_koala_bear::KoalaBear;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::StarkConfig;
use rand::SeedableRng;
use rand::rngs::StdRng;
use serde::{Deserialize, Serialize};

pub type F = KoalaBear;
pub type EF = QuinticTrinomialExtensionField<F>;
pub const EXT: usize = 5;
pub type FieldHash = SerializingHasher<Keccak256Hash>;
pub type Compress = CompressionFunctionFromHasher<Keccak256Hash, 2, 32>;
/// 5 KoalaBear elements: 155 bits of salt per Merkle leaf.
pub const SALT_ELEMS: usize = 5;
/// At least the challenge field's degree.
pub const RANDOM_CODEWORDS: usize = 5;
pub type ValMmcs = MerkleTreeHidingMmcs<F, u8, FieldHash, Compress, StdRng, 2, 32, SALT_ELEMS>;
pub type ChallengeMmcs = ExtensionMmcs<F, EF, ValMmcs>;
pub type Dft = Radix2DitParallel<F>;
pub type Pcs = HidingFriPcs<F, Dft, ValMmcs, ChallengeMmcs, StdRng>;
pub type Challenger = SerializingChallenger32<F, HashChallenger<u8, Keccak256Hash, 32>>;
pub type Config = StarkConfig<Pcs, EF, Challenger>;

/// log2 of |EF| rounded down.
pub const FIELD_BITS: usize = 154;
/// Keccak-256 digests.
pub const COLLISION_BITS: usize = 128;

/// FRI and grinding settings.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Fri {
    pub log_blowup: usize,
    pub num_queries: usize,
    /// Grinding before the query indices are drawn.
    pub query_pow_bits: usize,
    /// Grinding before each folding challenge.
    pub commit_pow_bits: usize,
    /// Grinding before the out-of-domain point, the batching challenge and (LogUp) the
    /// lookup challenges.
    pub side_pow_bits: usize,
    pub max_log_arity: usize,
    pub log_final_poly_len: usize,
}

/// 32 bytes from the operating system's CSPRNG.
pub fn os_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("OS randomness");
    seed
}

fn mmcs() -> ValMmcs {
    ValMmcs::new(FieldHash::new(Keccak256Hash {}), Compress::new(Keccak256Hash {}), 0, StdRng::from_seed(os_seed()))
}

pub fn fri_params(fri: &Fri) -> FriParameters<ChallengeMmcs> {
    FriParameters {
        log_blowup: fri.log_blowup,
        log_final_poly_len: fri.log_final_poly_len,
        max_log_arity: fri.max_log_arity,
        num_queries: fri.num_queries,
        batch_proof_of_work_bits: fri.side_pow_bits,
        commit_proof_of_work_bits: fri.commit_pow_bits,
        query_proof_of_work_bits: fri.query_pow_bits,
        mmcs: ChallengeMmcs::new(mmcs()),
    }
}

/// A configuration whose salts and masks come from fresh OS randomness.
pub fn config(fri: &Fri) -> Config {
    let pcs = Pcs::new(Dft::default(), mmcs(), fri_params(fri), RANDOM_CODEWORDS, StdRng::from_seed(os_seed()));
    Config::new(pcs, Challenger::from_hasher(vec![], Keccak256Hash {}))
        .with_ood_proof_of_work_bits(fri.side_pow_bits)
        .with_lookup_proof_of_work_bits(fri.side_pow_bits)
}
