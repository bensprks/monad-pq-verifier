//! uni-stark with hiding FRI over KoalaBear, with Keccak-256 salted Merkle trees and
//! a Keccak-256 Fiat–Shamir transcript: the configuration of experiment 04's
//! `plonky3` prover (`experiments/04-keccak-circuit/provers/plonky3/src/uni.rs`),
//! with the FRI parameters it fixed (arity, final polynomial, cap) made settable.
//!
//! Two things are here:
//! - [`QueryRequest`]: the fewest FRI queries that reach a target under Plonky3's
//!   proven bound, for an AIR of a given shape. It needs no AIR, only the numbers
//!   `p3_uni_stark::StarkSecurityParams::from_air` would derive from one.
//! - `prove_and_count`: proofs of the [`ProxyAir`], each verified, with what each
//!   part of the proof is made of.

use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::{BinomialExtensionField, QuinticTrinomialExtensionField};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::{Keccak256Hash, KeccakF, VECTOR_LEN};
use p3_koala_bear::KoalaBear;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_security::fri::FriRegime;
use p3_security::report::SecurityReport;
use p3_security::shape::{InstanceShape, StarkAirParams};
use p3_security::stark::proven_security_report;
use p3_security::GrindingSites;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::{num_batched_openings, OpeningShape};
use rand::rngs::StdRng;
use rand::SeedableRng;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::count::Count;
use crate::proxy::{ProxyAir, Shape};

pub(crate) type F = KoalaBear;
pub(crate) type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
pub(crate) type FieldHash = SerializingHasher<U64Hash>;
pub(crate) type Compress = CompressionFunctionFromHasher<U64Hash, 2, 4>;
/// Salt per Merkle leaf, in base-field elements: 5 × 31 = 155 bits, as in experiment 04.
pub const SALT_ELEMS: usize = 5;
pub(crate) type ValMmcs =
    MerkleTreeHidingMmcs<[F; VECTOR_LEN], [u64; VECTOR_LEN], FieldHash, Compress, StdRng, 2, 4, SALT_ELEMS>;
pub(crate) type Challenger = SerializingChallenger32<F, HashChallenger<u8, Keccak256Hash, 32>>;
pub(crate) type Dft = Radix2DitParallel<F>;

/// Keccak-256 digests: 128-bit collision resistance.
pub(crate) const COLLISION_BITS: usize = 128;

/// FRI settings.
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

/// log2 of the challenge field's size, rounded down, as experiment 04 uses it.
pub fn field_bits(ext: usize) -> usize {
    match ext {
        4 => 123,
        5 => 154,
        8 => 247,
        _ => panic!("extension degree must be 4, 5 or 8"),
    }
}

/// Quotient chunks uni-stark commits under zero knowledge: the next power of two
/// at or above the constraint degree, doubled (`p3_security::shape::StarkAirParams::from_air`).
pub fn zk_quotient_chunks(degree: usize) -> usize {
    degree.max(2).next_power_of_two() * 2
}

/// A request for the fewest queries reaching `target` proven bits.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QueryRequest {
    #[serde(flatten)]
    pub shape: Shape,
    pub ext: usize,
    pub log_blowup: usize,
    pub pow_bits: usize,
    pub side_pow_bits: usize,
    #[serde(default)]
    pub commit_pow_bits: usize,
    pub max_log_arity: usize,
    pub log_final_poly_len: usize,
    pub target: f64,
    /// Lean zero-knowledge layout: no trace doubling (random trace rows hide the
    /// witness), so every committed polynomial has degree below the trace height.
    #[serde(default)]
    pub lean: Option<Lean>,
}

/// What the lean layout changes in the proven report.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Lean {
    /// Committed quotient chunks.
    pub quotient_chunks: usize,
    /// Columns × points the PCS batches into its one low-degree test.
    pub batched: usize,
    /// Random trace rows in place of doubling: constraints are divided by Z_H / Z_S.
    #[serde(default)]
    pub random_rows: bool,
}

impl QueryRequest {
    /// Proven bits from Plonky3's report.
    pub fn bits(&self, num_queries: usize) -> f64 {
        self.report(num_queries).security_bits()
    }

    /// Plonky3's proven report (unique decoding and Johnson-regime list decoding).
    pub fn report(&self, num_queries: usize) -> SecurityReport {
        let s = &self.shape;
        let (chunks, batched, log_trace_length) = match &self.lean {
            None => (
                zk_quotient_chunks(s.degree),
                num_batched_openings(
                    s.width,
                    true,
                    s.preprocessed_width,
                    false,
                    zk_quotient_chunks(s.degree),
                    self.ext,
                    OpeningShape::hiding(self.ext),
                ),
                // Hiding FRI commits a polynomial of twice the trace height.
                s.log_height + 1,
            ),
            Some(l) => (l.quotient_chunks, l.batched, s.log_height),
        };
        let fri = FriRegime {
            log_blowup: self.log_blowup,
            num_queries,
            log_final_poly_len: self.log_final_poly_len,
            max_log_arity: self.max_log_arity,
            commit_pow_bits: self.commit_pow_bits,
            query_pow_bits: self.pow_bits,
        };
        // The lean layout divides by Z_H / Z_S (S: the random rows and the row before
        // them, |S| < n), which raises the DEEP-ALI identity's degree by |S|. Charging a
        // whole extra trace degree covers it.
        let degree = s.degree + usize::from(self.lean.as_ref().is_some_and(|l| l.random_rows));
        let air = StarkAirParams {
            num_constraints: s.constraints,
            max_constraint_degree: degree,
            num_quotient_chunks: chunks,
            max_combo: 2,
        };
        let shape = InstanceShape {
            log_trace_length,
            modulus_bits: field_bits(self.ext),
            collision_resistance: COLLISION_BITS,
            num_batched_functions: batched,
        };
        let grinding = GrindingSites {
            out_of_domain: self.side_pow_bits,
            batch_combination: self.side_pow_bits,
            ..GrindingSites::NONE
        };
        proven_security_report(&fri, &air, &shape, &[], &grinding)
    }

    /// The fewest queries (up to 2,000) that reach the target, with the report.
    pub fn solve(&self) -> serde_json::Value {
        let bits = |q| self.bits(q);
        let cap = 2000;
        if bits(cap) < self.target {
            return json!({"request": self, "num_queries": null, "best_bits": bits(cap)});
        }
        let (mut lo, mut hi) = (1, cap);
        while lo < hi {
            let mid = (lo + hi) / 2;
            if bits(mid) >= self.target { hi = mid } else { lo = mid + 1 }
        }
        let report = self.report(lo);
        let (regime, binding) = report.binding();
        json!({
            "request": self,
            "num_queries": lo,
            "proven_bits": self.bits(lo),
            "report_bits": report.security_bits(),
            "regime": format!("{regime:?}"),
            "binding_term": binding.label,
            "report": report,
        })
    }
}

macro_rules! backend {
    ($name:ident, $degree:literal, $ef:ty) => {
        pub mod $name {
            use p3_uni_stark::{
                prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed, AirLayout,
                ProvenSecurity, StarkConfig, StarkGenericConfig, StarkSecurityParams,
            };

            use super::*;

            pub type EF = $ef;
            type ChallengeMmcs = ExtensionMmcs<F, EF, ValMmcs>;
            type MyPcs = HidingFriPcs<F, Dft, ValMmcs, ChallengeMmcs, StdRng>;
            pub type Config = StarkConfig<MyPcs, EF, Challenger>;

            fn mmcs(cap_height: usize) -> ValMmcs {
                let u64_hash = U64Hash::new(KeccakF {});
                ValMmcs::new(
                    FieldHash::new(u64_hash),
                    Compress::new(u64_hash),
                    cap_height,
                    StdRng::from_seed(crate::os_seed()),
                )
            }

            fn fri_params(fri: &Fri) -> FriParameters<ChallengeMmcs> {
                FriParameters {
                    log_blowup: fri.log_blowup,
                    log_final_poly_len: fri.log_final_poly_len,
                    max_log_arity: fri.max_log_arity,
                    num_queries: fri.num_queries,
                    batch_proof_of_work_bits: fri.side_pow_bits,
                    commit_proof_of_work_bits: fri.commit_pow_bits,
                    query_proof_of_work_bits: fri.pow_bits,
                    mmcs: ChallengeMmcs::new(mmcs(fri.cap_height)),
                }
            }

            /// A configuration whose salts and masks come from fresh OS randomness.
            pub fn config(fri: &Fri) -> Config {
                let pcs = MyPcs::new(
                    Dft::default(),
                    mmcs(fri.cap_height),
                    fri_params(fri),
                    $degree, // random codewords: at least the challenge field's degree
                    StdRng::from_seed(crate::os_seed()),
                );
                Config::new(pcs, Challenger::from_hasher(vec![], Keccak256Hash {}))
                    .with_ood_proof_of_work_bits(fri.side_pow_bits)
            }

            /// Proven bits Plonky3 derives from the AIR itself, to check [`QueryRequest`] against.
            pub fn proven_from_air(air: &ProxyAir, fri: &Fri) -> usize {
                let params = fri_params(fri);
                let domain = <MyPcs as p3_commit::Pcs<EF, Challenger>>::natural_domain_for_degree(
                    config(fri).pcs(),
                    air.height(),
                );
                let mut grinding = params.grinding_sites();
                grinding.out_of_domain = fri.side_pow_bits;
                let sp = StarkSecurityParams::from_air::<F, EF, _>(
                    params.security_regime(),
                    air,
                    AirLayout::from_air::<F>(air),
                    domain,
                    field_bits($degree),
                    COLLISION_BITS,
                    2,
                    OpeningShape::hiding($degree),
                    grinding,
                );
                ProvenSecurity::compute_from_proof(air.shape.log_height + 1, &sp).security_bits()
            }

            /// Prove `proofs` times with independent randomness, verify each proof,
            /// and count what each is made of.
            pub fn prove_and_count(shape: &Shape, fri: &Fri, proofs: usize) -> serde_json::Value {
                let air = ProxyAir::new(shape.clone());
                let config = config(fri);
                let setup = setup_preprocessed::<Config, _>(&config, &air, shape.log_height).expect("setup");
                let (pre_data, vk) = setup.map_or((None, None), |(d, k)| (Some(d), Some(k)));
                let mut records = Vec::with_capacity(proofs);
                for i in 0..proofs {
                    let trace = air.trace::<F>(i as u64);
                    let start = std::time::Instant::now();
                    let proof = prove_with_preprocessed(&config, &air, trace, &[], pre_data.as_ref())
                        .expect("prove");
                    let prove_ms = start.elapsed().as_secs_f64() * 1e3;
                    let bytes = postcard::to_allocvec(&proof).expect("serialize");
                    let decoded: p3_uni_stark::Proof<Config> = postcard::from_bytes(&bytes).expect("deserialize");
                    let verified = verify_with_preprocessed(&config, &air, &decoded, &[], vk.as_ref()).is_ok();
                    let mut record = count(&proof, bytes.len(), verified);
                    record["prove_ms"] = json!(prove_ms);
                    records.push(record);
                }
                let quotient_chunks = zk_quotient_chunks(shape.degree);
                json!({
                    "shape": shape,
                    "ext": $degree,
                    "fri": fri,
                    "salt_elements": SALT_ELEMS,
                    "random_codewords": $degree,
                    "quotient_chunks": quotient_chunks,
                    "proven_bits_from_air": proven_from_air(&air, fri),
                    "proofs": records,
                })
            }

            fn count(proof: &p3_uni_stark::Proof<Config>, postcard_bytes: usize, verified: bool) -> serde_json::Value {
                let (random_openings, fri) = &proof.opening_proof;
                let inputs: Vec<_> = fri
                    .input_openings
                    .iter()
                    .map(|b| {
                        let widths: Vec<usize> = b.opened_values[0].iter().map(Vec::len).collect();
                        json!({
                            "matrix_widths": widths,
                            "rows": Count::of(&b.opened_values),
                            "salts": Count::of(&b.opening_proof.0),
                            "digests": Count::of(&b.opening_proof.1),
                        })
                    })
                    .collect();
                let rounds: Vec<_> = fri
                    .commit_phase_openings
                    .iter()
                    .map(|r| {
                        json!({
                            "arity": r.sibling_values.first().map_or(0, |s| s.len() + 1),
                            "siblings": Count::of(&r.sibling_values),
                            "salts": Count::of(&r.opening_proof.0),
                            "digests": Count::of(&r.opening_proof.1),
                        })
                    })
                    .collect();
                let pow = Count::of(&fri.batch_pow_witness)
                    + Count::of(&fri.query_pow_witness)
                    + Count::of(&fri.commit_pow_witnesses)
                    + Count::of(&proof.ood_pow_witness);
                json!({
                    "verified": verified,
                    "postcard_bytes": postcard_bytes,
                    "degree_bits": proof.degree_bits,
                    "whole": Count::of(proof),
                    "commitments": Count::of(&proof.commitments) + Count::of(&fri.commit_phase_commits),
                    "ood_openings": Count::of(&proof.opened_values) + Count::of(random_openings),
                    "final_poly": Count::of(&fri.final_poly),
                    "pow_witnesses": pow,
                    "inputs": inputs,
                    "rounds": rounds,
                })
            }

            #[cfg(test)]
            mod tests {
                use p3_field::PrimeCharacteristicRing;

                use super::*;

                fn small() -> (Shape, Fri) {
                    let shape = Shape { log_height: 8, width: 16, preprocessed_width: 2, degree: 3, constraints: 10 };
                    let fri = Fri {
                        log_blowup: 2,
                        num_queries: 20,
                        pow_bits: 1,
                        side_pow_bits: 1,
                        commit_pow_bits: 1,
                        max_log_arity: 3,
                        log_final_poly_len: 2,
                        cap_height: 1,
                    };
                    (shape, fri)
                }

                #[test]
                fn proofs_verify_and_counts_add_up() {
                    let (shape, fri) = small();
                    let out = prove_and_count(&shape, &fri, 2);
                    for p in out["proofs"].as_array().unwrap() {
                        assert!(p["verified"].as_bool().unwrap());
                        let whole = p["whole"]["element_bytes"].as_u64().unwrap()
                            + 8 * p["whole"]["words"].as_u64().unwrap();
                        let mut parts = 0;
                        for k in ["commitments", "ood_openings", "final_poly", "pow_witnesses"] {
                            parts += p[k]["element_bytes"].as_u64().unwrap() + 8 * p[k]["words"].as_u64().unwrap();
                        }
                        for list in ["inputs", "rounds"] {
                            for item in p[list].as_array().unwrap() {
                                for v in item.as_object().unwrap().values().filter(|v| v.is_object()) {
                                    parts += v["element_bytes"].as_u64().unwrap() + 8 * v["words"].as_u64().unwrap();
                                }
                            }
                        }
                        // The whole proof also carries `degree_bits`, one word.
                        assert_eq!(whole, parts + 8);
                    }
                }

                #[test]
                fn tampered_witness_is_not_proved() {
                    let (shape, fri) = small();
                    let air = ProxyAir::new(shape.clone());
                    let config = config(&fri);
                    let (pre_data, vk) = setup_preprocessed::<Config, _>(&config, &air, shape.log_height)
                        .expect("setup")
                        .expect("preprocessed columns");
                    let mut trace = air.trace::<F>(7);
                    let last = trace.values.len() - 1;
                    trace.values[last] += F::from_u8(1);
                    // Debug builds stop in the prover's own constraint check; release
                    // builds produce a proof the verifier must reject.
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        prove_with_preprocessed(&config, &air, trace, &[], Some(&pre_data))
                    }));
                    if let Ok(Ok(proof)) = result {
                        assert!(verify_with_preprocessed(&config, &air, &proof, &[], Some(&vk)).is_err());
                    }
                }

                #[test]
                fn shape_only_security_matches_the_air() {
                    let (shape, fri) = small();
                    let air = ProxyAir::new(shape.clone());
                    let req = QueryRequest {
                        shape,
                        ext: $degree,
                        log_blowup: fri.log_blowup,
                        pow_bits: fri.pow_bits,
                        side_pow_bits: fri.side_pow_bits,
                        commit_pow_bits: fri.commit_pow_bits,
                        max_log_arity: fri.max_log_arity,
                        log_final_poly_len: fri.log_final_poly_len,
                        target: 0.0,
                        lean: None,
                    };
                    let from_shape = req.report(fri.num_queries).security_bits() as usize;
                    assert_eq!(from_shape, proven_from_air(&air, &fri));
                }
            }
        }
    };
}

backend!(d4, 4, BinomialExtensionField<F, 4>);
backend!(d5, 5, QuinticTrinomialExtensionField<F>);
backend!(d8, 8, BinomialExtensionField<F, 8>);

pub fn prove_and_count(shape: &Shape, ext: usize, fri: &Fri, proofs: usize) -> serde_json::Value {
    match ext {
        4 => d4::prove_and_count(shape, fri, proofs),
        5 => d5::prove_and_count(shape, fri, proofs),
        8 => d8::prove_and_count(shape, fri, proofs),
        _ => panic!("extension degree must be 4, 5 or 8"),
    }
}
