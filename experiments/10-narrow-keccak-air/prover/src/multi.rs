//! multi-stark (Plonky3's multilinear STARK with WHIR) over the proxy AIR, to
//! measure the column evaluations its proof carries.
//!
//! The configuration is experiment 04's `plonky3-multi` backend
//! (`experiments/04-keccak-circuit/provers/plonky3/src/multi.rs`): WHIR in
//! the Johnson regime, folding factor 4, Keccak-256 Merkle trees and transcript,
//! with WHIR's per-term target raised until multi-stark's composite report meets
//! the profile. It is not zero-knowledge.

use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_dft::Radix2DFTSmallBatch;
use p3_field::extension::BinomialExtensionField;
use p3_keccak::{Keccak256Hash, KeccakF, VECTOR_LEN};
use p3_koala_bear::KoalaBear;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_multi_stark::config::MultiStarkConfig;
use p3_multi_stark::{
    prove, security_report, setup, verify, ProverInstance, ProverInstances, VerifierInstance, VerifierInstances,
};
use p3_security::SecurityAssumption;
use p3_sumcheck::layout::{Layout, PrefixProver, Table, Witness};
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_util::log2_ceil_usize;
use p3_whir::{FoldingFactor, ProtocolParameters, WhirConfig, WhirProver};
use serde_json::json;

use crate::count::Count;
use crate::proxy::{ProxyAir, Shape};

type F = KoalaBear;
type EF = BinomialExtensionField<F, 8>;
type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
type FieldHash = SerializingHasher<U64Hash>;
type Compress = CompressionFunctionFromHasher<U64Hash, 2, 4>;
type Mmcs = MerkleTreeMmcs<[F; VECTOR_LEN], [u64; VECTOR_LEN], FieldHash, Compress, 2, 4>;
type Challenger = SerializingChallenger32<F, HashChallenger<u8, Keccak256Hash, 32>>;
type Dft = Radix2DFTSmallBatch<F>;
type L = PrefixProver<F, EF>;
type Pcs = WhirProver<EF, F, Dft, Mmcs, Challenger, L>;

/// WHIR folding factor (variables folded per round), also the table padding floor.
const FOLDING: usize = 4;
/// Smallest grinding per WHIR round tried (bits).
const POW_BITS: usize = 16;

fn challenger() -> Challenger {
    Challenger::from_hasher(vec![], Keccak256Hash {})
}

fn mmcs() -> Mmcs {
    let u64_hash = U64Hash::new(KeccakF {});
    Mmcs::new(FieldHash::new(u64_hash), Compress::new(u64_hash), 0)
}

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

/// Rates after each WHIR round: each fold of k variables lowers the rate by k − 1 bits.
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

/// WHIR for a stacked polynomial, with the smallest grinding (from 16 bits) its config accepts.
fn pcs_for(num_variables: usize, per_term: usize, log_blowup: usize) -> Pcs {
    for pow_bits in POW_BITS..=32 {
        let folding_factor = FoldingFactor::Constant(FOLDING);
        let params = ProtocolParameters {
            security_level: per_term,
            pow_bits,
            round_log_inv_rates: round_rates(num_variables, log_blowup, &folding_factor),
            folding_factor,
            soundness_type: SecurityAssumption::JohnsonBound,
            starting_log_inv_rate: log_blowup,
        };
        if let Ok(whir) = WhirConfig::new(num_variables, params) {
            return Pcs::new(whir, Dft::default(), mmcs());
        }
    }
    panic!("no grinding up to 32 bits reaches {per_term} bits per term");
}

/// Prove the proxy `proofs` times at `profile` bits, verify each proof, and count
/// the column evaluations (`opening.evals`).
pub fn evals(shape: &Shape, profile: usize, log_blowup: usize, proofs: usize) -> serde_json::Value {
    let air = ProxyAir::new(shape.clone());
    let main_vars = shape.log_height + log2_ceil_usize(shape.width);
    let pre_vars = (shape.log_height + log2_ceil_usize(shape.preprocessed_width.max(1))).max(FOLDING + 1);
    let public: Vec<F> = vec![];
    let mut chosen = None;
    for per_term in profile..=profile + 12 {
        let config = Config {
            pcs: pcs_for(main_vars, per_term, log_blowup),
            preprocessed_pcs: pcs_for(pre_vars, per_term, log_blowup),
        };
        let (pk, vk) = setup(&config, &[&air], &mut challenger()).expect("setup");
        let instances = VerifierInstances::new(vec![VerifierInstance::new(&air, &vk, shape.log_height, &public)]);
        let bits = security_report(&config, &instances).ok().and_then(|r| r.security_bits());
        // The digest's collision bound (exactly 128) is one union-bound term, so at
        // 128 the composite approaches the profile from below.
        let done = bits.is_some_and(|b| b >= profile as f64 - 0.05);
        chosen = Some((config, pk, vk, per_term, bits));
        if done {
            break;
        }
    }
    let (config, pk, vk, per_term, proven_bits) = chosen.expect("a configuration");
    let mut records = Vec::with_capacity(proofs);
    for i in 0..proofs {
        let trace = air.trace_repeat_last::<F>(i as u64);
        let proof = prove(
            &config,
            ProverInstances::new(vec![ProverInstance::new(&air, Table::new(trace.transpose()), &pk, &public)]),
            0,
            &mut challenger(),
        )
        .expect("prove");
        let bytes = postcard::to_allocvec(&proof).expect("serialize");
        let decoded: p3_multi_stark::MultiStarkProof<Config> = postcard::from_bytes(&bytes).expect("deserialize");
        let instances = VerifierInstances::new(vec![VerifierInstance::new(&air, &vk, shape.log_height, &public)]);
        let verified = verify(&config, instances, &decoded, 0, &mut challenger()).is_ok();
        records.push(json!({
            "verified": verified,
            "postcard_bytes": bytes.len(),
            "column_evaluations": Count::of(&proof.opening.evals),
            "column_evaluations_postcard_bytes": postcard::to_allocvec(&proof.opening.evals).expect("serialize").len(),
        }));
    }
    json!({
        "shape": shape,
        "ext": 8,
        "profile": profile,
        "log_blowup": log_blowup,
        "whir_bits_per_term": per_term,
        "proven_bits": proven_bits,
        "proofs": records,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn small() -> Shape {
        Shape { log_height: 8, width: 16, preprocessed_width: 2, degree: 3, constraints: 10 }
    }

    #[test]
    fn proxy_proofs_verify() {
        let out = evals(&small(), 100, 1, 1);
        assert!(out["proofs"][0]["verified"].as_bool().unwrap());
    }

    #[test]
    fn tampered_witness_is_not_proved() {
        use p3_field::PrimeCharacteristicRing;

        let shape = small();
        let air = ProxyAir::new(shape.clone());
        let config = Config {
            pcs: pcs_for(shape.log_height + log2_ceil_usize(shape.width), 100, 1),
            preprocessed_pcs: pcs_for((shape.log_height + 1).max(FOLDING + 1), 100, 1),
        };
        let (pk, vk) = setup(&config, &[&air], &mut challenger()).expect("setup");
        let mut trace = air.trace_repeat_last::<F>(3);
        let last = trace.values.len() - 1;
        trace.values[last] += F::ONE;
        let public: Vec<F> = vec![];
        // Debug builds stop in the prover's own constraint check; release builds
        // produce a proof the verifier must reject.
        let proof = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            prove(
                &config,
                ProverInstances::new(vec![ProverInstance::new(&air, Table::new(trace.transpose()), &pk, &public)]),
                0,
                &mut challenger(),
            )
        }));
        if let Ok(Ok(proof)) = proof {
            let instances = VerifierInstances::new(vec![VerifierInstance::new(&air, &vk, shape.log_height, &public)]);
            assert!(verify(&config, instances, &proof, 0, &mut challenger()).is_err());
        }
    }
}
