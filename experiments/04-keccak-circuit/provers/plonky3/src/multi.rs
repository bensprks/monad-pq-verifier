//! multi-stark backend: Plonky3's SuperSpartan-style multilinear STARK over the same AIR,
//! with WHIR (Johnson bound) and Keccak-256 Merkle trees and Fiat–Shamir.
//!
//! The main trace is committed as one stacked multilinear polynomial, which is what
//! experiment 03's WHIR would open. NOT zero-knowledge: multi-stark's zerocheck and
//! WHIR openings are unmasked (`multi-stark/src/contract/mod.rs`: "no proof framed
//! here is zero-knowledge"); Plonky3's HVZK-WHIR is not wired into multi-stark.

use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_dft::Radix2DFTSmallBatch;
use p3_field::extension::BinomialExtensionField;
use p3_keccak::{Keccak256Hash, KeccakF, VECTOR_LEN};
use p3_koala_bear::KoalaBear;
use p3_matrix::Matrix;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_multi_stark::config::MultiStarkConfig;
use p3_multi_stark::{
    prove, security_report, setup, verify, ProverInstance, ProverInstances, VerifierInstance, VerifierInstances,
};
use p3_security::SecurityAssumption;
use p3_sumcheck::layout::{Layout, PrefixProver, Table, Witness};
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_util::{log2_ceil_usize, log2_strict_usize};
use p3_whir::{FoldingFactor, ProtocolParameters, WhirConfig, WhirProver};
use serde_json::json;

use crate::air::{generate_trace, KeccakChainAir, PREPROCESSED_WIDTH, WIDTH};
use crate::{now_ms, Options};

type F = KoalaBear;
type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
type FieldHash = SerializingHasher<U64Hash>;
type Compress = CompressionFunctionFromHasher<U64Hash, 2, 4>;
type Mmcs = MerkleTreeMmcs<[F; VECTOR_LEN], [u64; VECTOR_LEN], FieldHash, Compress, 2, 4>;
type Challenger = SerializingChallenger32<F, HashChallenger<u8, Keccak256Hash, 32>>;
type Dft = Radix2DFTSmallBatch<F>;

/// WHIR folding factor (variables folded per round), also the table padding floor.
pub const FOLDING: usize = 4;
/// Default grinding per WHIR round (bits); raised to the smallest value WHIR's
/// config accepts when the challenge field is too small for the target.
pub const POW_BITS: usize = 16;

fn challenger() -> Challenger {
    Challenger::from_hasher(vec![], Keccak256Hash {})
}

fn mmcs() -> Mmcs {
    let u64_hash = U64Hash::new(KeccakF {});
    Mmcs::new(FieldHash::new(u64_hash), Compress::new(u64_hash), 0)
}

/// Rates for the codewords after each WHIR round: each fold of k variables
/// lowers the rate by k − 1 bits, as in Plonky3's own WHIR tests.
fn round_rates(num_variables: usize, starting: usize, folding: &FoldingFactor) -> Vec<usize> {
    let schedule = folding.compute_folding_schedule(num_variables).expect("folding schedule");
    let mut rate = starting;
    schedule[..schedule.len() - 1]
        .iter()
        .map(|&k| {
            rate += k - 1;
            rate
        })
        .collect()
}

macro_rules! backend {
    ($name:ident, $degree:literal) => {
        pub mod $name {
            use super::*;

            pub type EF = BinomialExtensionField<F, $degree>;
            type L = PrefixProver<F, EF>;
            type Pcs = WhirProver<EF, F, Dft, Mmcs, Challenger, L>;

            pub struct Config {
                pcs: Pcs,
                preprocessed_pcs: Pcs,
            }

            impl MultiStarkConfig for Config {
                type Val = F;
                type Challenge = EF;
                type Challenger = Challenger;
                type Pcs = Pcs;

                fn pcs(&self) -> &Pcs {
                    &self.pcs
                }
                fn collision_resistance_bits(&self) -> Option<usize> {
                    Some(128)
                }
                fn preprocessed_pcs(&self) -> &Pcs {
                    &self.preprocessed_pcs
                }
                fn min_num_variables(&self) -> usize {
                    FOLDING
                }
                fn build_witness(&self, tables: Vec<Table<F>>) -> Witness<F> {
                    L::new_witness(tables, FOLDING)
                }
                fn committed_table<'a>(
                    &self,
                    prover_data: &'a p3_whir::WhirProverData<F, EF, Mmcs, L>,
                    table_index: usize,
                ) -> &'a Table<F> {
                    prover_data.table(table_index)
                }
            }

            /// WHIR for a stacked polynomial, with the smallest PoW (from 16 bits) its
            /// config accepts for the target.
            pub fn pcs_for(num_variables: usize, profile: usize, log_inv_rate: usize) -> (Pcs, usize) {
                for pow_bits in POW_BITS..=32 {
                    let folding_factor = FoldingFactor::Constant(FOLDING);
                    let params = ProtocolParameters {
                        security_level: profile,
                        pow_bits,
                        round_log_inv_rates: round_rates(num_variables, log_inv_rate, &folding_factor),
                        folding_factor,
                        soundness_type: SecurityAssumption::JohnsonBound,
                        starting_log_inv_rate: log_inv_rate,
                    };
                    if let Ok(whir) = WhirConfig::new(num_variables, params) {
                        return (Pcs::new(whir, Dft::default(), mmcs()), pow_bits);
                    }
                }
                panic!("no PoW up to 32 bits reaches {profile} bits");
            }

            pub fn run(opts: &Options) -> serde_json::Value {
                let air = KeccakChainAir::new(opts.n);
                let log_height = log2_strict_usize(air.height());
                let main_vars = log_height + log2_ceil_usize(WIDTH);
                let pre_vars = (log_height + log2_ceil_usize(PREPROCESSED_WIDTH)).max(FOLDING + 1);
                // WHIR's security_level is per error term; raise it until the composite
                // union bound (p3_multi_stark::security_report) meets the profile.
                let dummy_public = vec![F::default(); crate::air::NUM_PUBLIC];
                let mut chosen = None;
                for per_term in opts.profile..=opts.profile + 12 {
                    let (pcs, pow_bits) = pcs_for(main_vars, per_term, opts.log_blowup);
                    let (preprocessed_pcs, _) = pcs_for(pre_vars, per_term, opts.log_blowup);
                    let config = Config { pcs, preprocessed_pcs };
                    let ts = now_ms();
                    let (pk, vk) = setup(&config, &[&air], &mut challenger()).expect("setup");
                    let setup_ms = now_ms() - ts;
                    let instances_v =
                        VerifierInstances::new(vec![VerifierInstance::new(&air, &vk, log_height, &dummy_public)]);
                    let bits = security_report(&config, &instances_v).ok().and_then(|r| r.security_bits());
                    // At 128 bits the 256-bit digest's collision bound (exactly 128) is one of
                    // the union-bound terms, so the composite can only approach 128 from below.
                    let done = bits.is_some_and(|b| b >= opts.profile as f64 - 0.05);
                    chosen = Some((config, pk, vk, pow_bits, per_term, bits, setup_ms));
                    if done {
                        break;
                    }
                }
                let (config, pk, vk, pow_bits, per_term, proven_bits, setup_ms) = chosen.expect("a configuration");

                let t0 = now_ms();
                let inst = keccak_xn::generate(opts.n, keccak_xn::DEFAULT_SEED);
                let trace = generate_trace::<F>(&inst);
                let public = KeccakChainAir::public_values::<F>(&inst.root);
                let height = trace.height();
                let t1 = now_ms();
                let proof = prove(
                    &config,
                    ProverInstances::new(vec![ProverInstance::new(&air, Table::new(trace.transpose()), &pk, &public)]),
                    0,
                    &mut challenger(),
                )
                .expect("prove");
                let bytes = postcard::to_allocvec(&proof).expect("serialize");
                let t2 = now_ms();
                let verified = if opts.verify {
                    let proof: p3_multi_stark::MultiStarkProof<Config> = postcard::from_bytes(&bytes).expect("deserialize");
                    let instances = VerifierInstances::new(vec![VerifierInstance::new(&air, &vk, log_height, &public)]);
                    let ok = verify(&config, instances, &proof, 0, &mut challenger());
                    Some(ok.is_ok())
                } else {
                    None
                };
                let t3 = now_ms();

                json!({
                    "approach": "p3-multi-stark-keccak-air",
                    "variant": format!("koalabear-d{}-whir-johnson-rate{}", $degree, 1 << opts.log_blowup),
                    "n": opts.n,
                    "profile": opts.profile,
                    "field": "KoalaBear",
                    "field_bits": 31,
                    "extension_degree": $degree,
                    "pcs": format!("WHIR (Plonky3 p3-whir), JohnsonBound, starting rate 1/{}, folding factor {}, {}-bit PoW per round; Keccak-256 Merkle trees", 1 << opts.log_blowup, FOLDING, pow_bits),
                    "pow_bits": pow_bits,
                    "hash": "Keccak-256 (Merkle and Fiat–Shamir)",
                    "constraints": null,
                    "columns": WIDTH,
                    "preprocessed_columns": PREPROCESSED_WIDTH,
                    "rows": height,
                    "witness_elements": height * WIDTH,
                    "committed_elements": 1usize << main_vars,
                    "committed_num_variables": main_vars,
                    "committed_breakdown": {
                        "main trace, stacked into one multilinear (2^vars, zero-padded)": 1usize << main_vars,
                        "preprocessed (public, once per N)": 1usize << pre_vars,
                    },
                    "proof_bytes": bytes.len(),
                    "proof_breakdown": {
                        "commitment": postcard::to_allocvec(&proof.commitment).map(|v| v.len()).unwrap_or(0),
                        "zerocheck sumcheck": postcard::to_allocvec(&proof.sumcheck).map(|v| v.len()).unwrap_or(0),
                        "main opening (WHIR, incl. column evaluations)": postcard::to_allocvec(&proof.opening).map(|v| v.len()).unwrap_or(0),
                        "of which column evaluations": postcard::to_allocvec(&proof.opening.evals).map(|v| v.len()).unwrap_or(0),
                        "of which WHIR transcript": postcard::to_allocvec(&proof.opening.whir).map(|v| v.len()).unwrap_or(0),
                        "preprocessed opening (WHIR)": postcard::to_allocvec(&proof.preprocessed_opening).map(|v| v.len()).unwrap_or(0),
                    },
                    "zk": false,
                    "zk_mechanism": "none: multi-stark's zerocheck messages and WHIR openings are unmasked",
                    "soundness": {
                        "regime": "proven: WHIR SecurityAssumption::JohnsonBound; composite bound from p3_multi_stark::security_report",
                        "proven_bits": proven_bits,
                        "whir_target_bits_per_term": per_term,
                        "conjectures": [],
                        "notes": "Plonky3's own WHIR tests use SecurityAssumption::CapacityBound (a disproven conjecture); JohnsonBound is set here.",
                    },
                    "workload": {"C1": true, "C2": true, "C3": true, "C4": true, "C5": true},
                    "verified": verified,
                    "timings_ms": {"setup": setup_ms, "witness": t1 - t0, "prove": t2 - t1, "verify": t3 - t2},
                })
            }

            /// Prove a possibly dishonest witness against a claimed root; true only if
            /// a proof is produced and verifies. Debug builds check the trace (and the
            /// AIR's declarations) inside `prove`, which then panics instead.
            pub fn prove_verify(inst: &keccak_xn::Instance, root: &[u64; 4]) -> bool {
                let air = KeccakChainAir::new(inst.n);
                let log_height = log2_strict_usize(air.height());
                let main_vars = log_height + log2_ceil_usize(WIDTH);
                let pre_vars = (log_height + log2_ceil_usize(PREPROCESSED_WIDTH)).max(FOLDING + 1);
                let (pcs, _) = pcs_for(main_vars, 100, 1);
                let (preprocessed_pcs, _) = pcs_for(pre_vars, 100, 1);
                let config = Config { pcs, preprocessed_pcs };
                let (pk, vk) = setup(&config, &[&air], &mut challenger()).expect("setup");
                let trace = generate_trace::<F>(inst);
                let public = KeccakChainAir::public_values::<F>(root);
                let proof = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    prove(
                        &config,
                        ProverInstances::new(vec![ProverInstance::new(&air, Table::new(trace.transpose()), &pk, &public)]),
                        0,
                        &mut challenger(),
                    )
                }));
                let Ok(Ok(proof)) = proof else { return false };
                let instances = VerifierInstances::new(vec![VerifierInstance::new(&air, &vk, log_height, &public)]);
                verify(&config, instances, &proof, 0, &mut challenger()).is_ok()
            }
        }
    };
}

backend!(d4, 4);
backend!(d8, 8);

pub fn run(opts: &Options) -> serde_json::Value {
    match opts.ext_degree() {
        4 => d4::run(opts),
        _ => d8::run(opts),
    }
}

#[cfg(test)]
mod tests {
    use super::d8::prove_verify;

    #[test]
    fn honest_chain_verifies() {
        let inst = keccak_xn::generate(3, keccak_xn::DEFAULT_SEED);
        assert!(prove_verify(&inst, &inst.root));
    }

    #[test]
    fn wrong_root_rejected() {
        let inst = keccak_xn::generate(3, keccak_xn::DEFAULT_SEED);
        let mut root = inst.root;
        root[1] ^= 1 << 40;
        assert!(!prove_verify(&inst, &root));
    }

    #[test]
    fn unchained_input_rejected() {
        // Every permutation is computed honestly, but node 2's input no longer
        // contains node 1's digest: only the next-row wiring can catch this.
        let mut inst = keccak_xn::generate(3, keccak_xn::DEFAULT_SEED);
        let p = inst.positions[2] as usize;
        inst.inputs[2][4 * p + 3] ^= 1 << 17;
        inst.outputs[2] = keccak_xn::permute(&inst.inputs[2]);
        inst.root = keccak_xn::digest(&inst.outputs[2]);
        assert!(!prove_verify(&inst, &inst.root));
    }
}
