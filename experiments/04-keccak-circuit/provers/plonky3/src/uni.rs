//! uni-stark backend: hiding FRI with salted Keccak-256 Merkle trees, so the proof is
//! zero-knowledge, over KoalaBear with a degree-4 (profile 100) or degree-8 (profile 128)
//! challenge field. Query counts are the smallest that reach the profile under
//! Plonky3's proven bound (`ProvenSecurity`: unique decoding or the Johnson-regime
//! list-decoding bound), never the conjectured one.

use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::{ExtensionMmcs, Pcs};
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::{Keccak256Hash, KeccakF, VECTOR_LEN};
use p3_koala_bear::KoalaBear;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::{
    prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed, AirLayout, OpeningShape,
    ProvenSecurity, StarkConfig, StarkGenericConfig, StarkSecurityParams,
};
use rand::rngs::StdRng;
use rand::SeedableRng;
use serde_json::json;

use crate::air::{generate_trace, KeccakChainAir, WIDTH};
use crate::{now_ms, os_seed, Options};

type F = KoalaBear;
type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
type FieldHash = SerializingHasher<U64Hash>;
type Compress = CompressionFunctionFromHasher<U64Hash, 2, 4>;
/// Salt per Merkle leaf, in base-field elements: 5 × 31 = 155 bits.
pub const SALT_ELEMS: usize = 5;
type ValMmcs =
    MerkleTreeHidingMmcs<[F; VECTOR_LEN], [u64; VECTOR_LEN], FieldHash, Compress, StdRng, 2, 4, SALT_ELEMS>;
type Challenger = SerializingChallenger32<F, HashChallenger<u8, Keccak256Hash, 32>>;
type Dft = Radix2DitParallel<F>;

/// Grinding used at every site that has one (bits). 16 bits is ~65k Keccak calls.
pub const POW_BITS: usize = 16;
/// Keccak-256 digests: 128-bit collision resistance.
const COLLISION_BITS: usize = 128;

macro_rules! backend {
    ($name:ident, $degree:literal, $field_bits:literal) => {
        pub mod $name {
            use super::*;

            pub type EF = BinomialExtensionField<F, $degree>;
            type ChallengeMmcs = ExtensionMmcs<F, EF, ValMmcs>;
            type MyPcs = HidingFriPcs<F, Dft, ValMmcs, ChallengeMmcs, StdRng>;
            type Config = StarkConfig<MyPcs, EF, Challenger>;

            /// Number of random codewords the hiding PCS appends; it must be at
            /// least the challenge field's degree.
            pub const RANDOM_CODEWORDS: usize = $degree;
            /// log2 of the challenge field size, rounded down.
            pub const FIELD_BITS: usize = $field_bits;

            fn mmcs() -> ValMmcs {
                let u64_hash = U64Hash::new(KeccakF {});
                ValMmcs::new(
                    FieldHash::new(u64_hash),
                    Compress::new(u64_hash),
                    0,
                    StdRng::from_seed(os_seed()),
                )
            }

            fn fri(log_blowup: usize, num_queries: usize) -> FriParameters<ChallengeMmcs> {
                FriParameters {
                    log_blowup,
                    log_final_poly_len: 0,
                    max_log_arity: 3,
                    num_queries,
                    batch_proof_of_work_bits: POW_BITS,
                    commit_proof_of_work_bits: 0,
                    query_proof_of_work_bits: POW_BITS,
                    mmcs: ChallengeMmcs::new(mmcs()),
                }
            }

            fn config(log_blowup: usize, num_queries: usize) -> Config {
                let pcs = MyPcs::new(
                    Dft::default(),
                    mmcs(),
                    fri(log_blowup, num_queries),
                    RANDOM_CODEWORDS,
                    StdRng::from_seed(os_seed()),
                );
                Config::new(pcs, Challenger::from_hasher(vec![], Keccak256Hash {}))
                    .with_ood_proof_of_work_bits(POW_BITS)
            }

            /// Proven bits for a query count (best of unique and list decoding).
            pub fn proven_bits(air: &KeccakChainAir, log_blowup: usize, num_queries: usize) -> ProvenSecurity {
                let fri = fri(log_blowup, num_queries);
                let log_height = p3_util::log2_strict_usize(air.height());
                let domain = <MyPcs as Pcs<EF, Challenger>>::natural_domain_for_degree(
                    config(log_blowup, num_queries).pcs(),
                    air.height(),
                );
                let mut grinding = fri.grinding_sites();
                grinding.out_of_domain = POW_BITS;
                let params = StarkSecurityParams::from_air::<F, EF, _>(
                    fri.security_regime(),
                    air,
                    AirLayout::from_air::<F>(air),
                    domain,
                    FIELD_BITS,
                    COLLISION_BITS,
                    2,
                    OpeningShape::hiding(RANDOM_CODEWORDS),
                    grinding,
                );
                // Hiding FRI commits a polynomial of twice the trace height.
                ProvenSecurity::compute_from_proof(log_height + 1, &params)
            }

            /// Smallest query count reaching `target` proven bits, if any does.
            pub fn queries_for(air: &KeccakChainAir, log_blowup: usize, target: usize) -> Option<(usize, ProvenSecurity)> {
                let reach = |q| proven_bits(air, log_blowup, q).security_bits();
                if reach(1000) < target {
                    return None;
                }
                let (mut lo, mut hi) = (1, 1000);
                while lo < hi {
                    let mid = (lo + hi) / 2;
                    if reach(mid) >= target { hi = mid } else { lo = mid + 1 }
                }
                Some((lo, proven_bits(air, log_blowup, lo)))
            }

            pub fn run(opts: &Options) -> serde_json::Value {
                let air = KeccakChainAir::new(opts.n);
                let Some((num_queries, security)) = queries_for(&air, opts.log_blowup, opts.profile) else {
                    let best = proven_bits(&air, opts.log_blowup, 1000);
                    return json!({"error": "profile unreachable", "best_proven_bits": best.security_bits()});
                };
                let config = config(opts.log_blowup, num_queries);
                let log_height = p3_util::log2_strict_usize(air.height());
                let ts = now_ms();
                let (pre_data, vk) = setup_preprocessed::<Config, _>(&config, &air, log_height)
                    .expect("setup")
                    .expect("preprocessed columns");

                let t0 = now_ms();
                let inst = keccak_xn::generate(opts.n, keccak_xn::DEFAULT_SEED);
                let trace = generate_trace::<F>(&inst);
                let public = KeccakChainAir::public_values::<F>(&inst.root);
                let t1 = now_ms();
                let proof = prove_with_preprocessed(&config, &air, trace, &public, Some(&pre_data)).expect("prove");
                let bytes = postcard::to_allocvec(&proof).expect("serialize");
                let t2 = now_ms();
                let verified = if opts.verify {
                    let proof: p3_uni_stark::Proof<Config> = postcard::from_bytes(&bytes).expect("deserialize");
                    Some(verify_with_preprocessed(&config, &air, &proof, &public, Some(&vk)).is_ok())
                } else {
                    None
                };
                let t3 = now_ms();

                let height = air.height();
                let zk_height = 2 * height;
                let quotient_chunks = proof.opened_values.quotient_chunks.len();
                let main = zk_height * (WIDTH + RANDOM_CODEWORDS);
                let quotient = height * quotient_chunks * $degree;
                let random = zk_height * $degree;
                json!({
                    "approach": "p3-uni-stark-keccak-air",
                    "variant": format!("koalabear-d{}-hiding-fri-blowup{}", $degree, 1 << opts.log_blowup),
                    "n": opts.n,
                    "profile": opts.profile,
                    "field": "KoalaBear",
                    "field_bits": 31,
                    "extension_degree": $degree,
                    "pcs": format!("hiding FRI (Plonky3 HidingFriPcs), rate 1/{}, arity 8, {} queries, {}-bit PoW at query, batch and OOD sites; salted Keccak-256 Merkle trees", 1 << opts.log_blowup, num_queries, POW_BITS),
                    "hash": "Keccak-256 (Merkle and Fiat–Shamir)",
                    "constraints": null,
                    "columns": WIDTH,
                    "preprocessed_columns": crate::air::PREPROCESSED_WIDTH,
                    "rows": height,
                    "witness_elements": height * WIDTH,
                    "committed_elements": main + quotient + random,
                    "committed_breakdown": {
                        "main trace, ZK-extended to 2x height with random columns": main,
                        "quotient chunks (base-field columns)": quotient,
                        "randomizer polynomial": random,
                        "preprocessed (public, once per N)": height * crate::air::PREPROCESSED_WIDTH,
                    },
                    "proof_bytes": bytes.len(),
                    "zk": true,
                    "zk_mechanism": format!("Plonky3 HidingFriPcs: trace randomized to 2x height plus {} random codewords, a randomizer polynomial, salted Merkle leaves ({} KoalaBear elements = 155 bits of salt per leaf); masks from a CSPRNG seeded by the OS", RANDOM_CODEWORDS, SALT_ELEMS),
                    "soundness": {
                        "regime": "proven: max(unique decoding, Johnson-regime list decoding) per p3_uni_stark::ProvenSecurity",
                        "proven_bits": security.security_bits(),
                        "unique_decoding_bits": security.unique_decoding_bits,
                        "list_decoding_bits": security.list_decoding_bits,
                        "challenge_field_bits": FIELD_BITS,
                        "conjectures": [],
                        "notes": "Plonky3's FriParameters::new_benchmark* presets are sized by the ethSTARK conjecture (conjectured_soundness_bits = log_blowup * num_queries + pow); not used here.",
                    },
                    "workload": {"C1": true, "C2": true, "C3": true, "C4": true, "C5": true},
                    "verified": verified,
                    "timings_ms": {"setup": t0 - ts, "witness": t1 - t0, "prove": t2 - t1, "verify": t3 - t2},
                })
            }

            /// Prove a possibly dishonest witness against a claimed root; true only if
            /// a proof is produced and verifies (debug builds panic inside `prove`).
            pub fn prove_verify(inst: &keccak_xn::Instance, root: &[u64; 4]) -> bool {
                let air = KeccakChainAir::new(inst.n);
                let config = config(1, 16); // few queries: a small test trace has a small hiding budget
                let log_height = p3_util::log2_strict_usize(air.height());
                let (pre_data, vk) = setup_preprocessed::<Config, _>(&config, &air, log_height)
                    .expect("setup")
                    .expect("preprocessed columns");
                let trace = generate_trace::<F>(inst);
                let public = KeccakChainAir::public_values::<F>(root);
                let proof = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    prove_with_preprocessed(&config, &air, trace, &public, Some(&pre_data))
                }));
                let Ok(Ok(proof)) = proof else { return false };
                verify_with_preprocessed(&config, &air, &proof, &public, Some(&vk)).is_ok()
            }
        }
    };
}

backend!(d4, 4, 123);
backend!(d8, 8, 247);

pub fn run(opts: &Options) -> serde_json::Value {
    match opts.ext_degree() {
        4 => d4::run(opts),
        _ => d8::run(opts),
    }
}

#[cfg(test)]
mod tests {
    use super::d4::prove_verify;

    #[test]
    fn honest_chain_verifies() {
        let inst = keccak_xn::generate(3, keccak_xn::DEFAULT_SEED);
        assert!(prove_verify(&inst, &inst.root));
    }

    #[test]
    fn wrong_root_rejected() {
        let inst = keccak_xn::generate(3, keccak_xn::DEFAULT_SEED);
        let mut root = inst.root;
        root[0] ^= 1;
        assert!(!prove_verify(&inst, &root));
    }

    #[test]
    fn unchained_input_rejected() {
        let mut inst = keccak_xn::generate(3, keccak_xn::DEFAULT_SEED);
        let p = inst.positions[1] as usize;
        inst.inputs[1][4 * p] ^= 1 << 63;
        for i in 1..3 {
            if i > 1 {
                let d = keccak_xn::digest(&inst.outputs[i - 1]);
                let q = inst.positions[i] as usize;
                inst.inputs[i][4 * q..4 * q + 4].copy_from_slice(&d);
            }
            inst.outputs[i] = keccak_xn::permute(&inst.inputs[i]);
        }
        inst.root = keccak_xn::digest(&inst.outputs[2]);
        assert!(!prove_verify(&inst, &inst.root));
    }
}
