//! Shared Plonky3 `HidingFriPcs` (KoalaBear^5, Keccak-256) configuration and the flat
//! calldata encoding that `HidingFriVerifier` reads.
//!
//! Both binaries use this module: `monad-pq-prover` (PCS-only fixtures) and `monad-pq-stark`
//! (uni-STARK fixtures and constraint code generation), so a PCS proof embedded in a STARK
//! proof is byte-for-byte the format the PCS fixtures pin.

use p3_challenger::{CanObserve, HashChallenger, SerializingChallenger32};
use p3_commit::{ExtensionMmcs, Pcs};
use p3_dft::Radix2DitParallel;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_field::{BasedVectorSpace, PrimeField32};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::Keccak256Hash;
use p3_koala_bear::KoalaBear;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde_json::{Map, Value, json};

pub mod air_check;
pub mod aux_stark;
pub mod codegen;
pub mod encoding;
pub mod examples;
pub mod rescue24;
pub mod rsa2048;
pub mod sha256;
pub mod sponge;
pub mod stark_gen;
pub mod stark_wire;
pub mod stream;
pub mod synthetic;

pub type F = KoalaBear;
pub type EF = QuinticTrinomialExtensionField<F>;
pub type ByteHash = Keccak256Hash;
pub type FieldHash = SerializingHasher<ByteHash>;
pub type Compress = CompressionFunctionFromHasher<ByteHash, 2, 32>;

/// 8 KoalaBear elements = 248 bits (32 bytes) of salt per Merkle leaf.
/// Keeps the QROM HVZK salt distinguishing term `q * sqrt(N_leaves * P^-8)` negligible well past
/// 2^110 quantum queries (vs ~2^66 with 5 elements).
pub const SALT_ELEMS: usize = 8;
/// At least `EF::DIMENSION = 5` random codewords per hiding commitment.
pub const RANDOM_CODEWORDS: usize = 5;

pub type ValMmcs = MerkleTreeHidingMmcs<F, u8, FieldHash, Compress, StdRng, 2, 32, SALT_ELEMS>;
pub type ChallengeMmcs = ExtensionMmcs<F, EF, ValMmcs>;
pub type Dft = Radix2DitParallel<F>;
pub type MyPcs = HidingFriPcs<F, Dft, ValMmcs, ChallengeMmcs, StdRng>;
pub type Challenger = SerializingChallenger32<F, HashChallenger<u8, ByteHash, 32>>;
pub type PcsProof = <MyPcs as Pcs<EF, Challenger>>::Proof;

/// FRI parameters of a `HidingFriPcs` instance (the MMCS is built by [`build_pcs`]).
pub struct FriConfig {
    pub log_blowup: usize,
    pub log_final_poly_len: usize,
    pub max_log_arity: usize,
    pub num_queries: usize,
    pub batch_pow_bits: usize,
    pub commit_pow_bits: usize,
    pub query_pow_bits: usize,
}

/// Builds the pinned `HidingFriPcs`, drawing the input-MMCS, FRI-MMCS and PCS salt/mask RNG seeds
/// from `rng` in that order.
pub fn build_pcs(rng: &mut StdRng, c: &FriConfig) -> (MyPcs, FriParameters<ChallengeMmcs>) {
    let make_mmcs = |r: &mut StdRng| {
        let mut s = [0u8; 32];
        r.fill(&mut s);
        ValMmcs::new(
            FieldHash::new(Keccak256Hash {}),
            Compress::new(Keccak256Hash {}),
            0,
            StdRng::from_seed(s),
        )
    };
    let input_mmcs = make_mmcs(rng);
    let fri_mmcs = ChallengeMmcs::new(make_mmcs(rng));
    let fri_params = FriParameters {
        log_blowup: c.log_blowup,
        log_final_poly_len: c.log_final_poly_len,
        max_log_arity: c.max_log_arity,
        num_queries: c.num_queries,
        batch_proof_of_work_bits: c.batch_pow_bits,
        commit_proof_of_work_bits: c.commit_pow_bits,
        query_proof_of_work_bits: c.query_pow_bits,
        mmcs: fri_mmcs,
    };
    let mut pcs_seed = [0u8; 32];
    rng.fill(&mut pcs_seed);
    let pcs = MyPcs::new(
        Dft::default(),
        input_mmcs,
        fri_params.clone(),
        RANDOM_CODEWORDS,
        StdRng::from_seed(pcs_seed),
    );
    (pcs, fri_params)
}

/// Recording wrapper that captures the exact byte sequence a Plonky3 `DomainSeparator::seed`
/// absorbs into `SerializingChallenger32<KoalaBear, ...>`.
#[derive(Default)]
pub struct SeedRecorder(pub Vec<u8>);

impl CanObserve<F> for SeedRecorder {
    fn observe(&mut self, value: F) {
        self.0
            .extend_from_slice(&value.to_unique_u32().to_le_bytes());
    }
}

pub fn push_field_le(out: &mut Vec<u8>, layout: &mut Vec<Value>, f: F) {
    layout.push(json!({"offset": out.len(), "size": 4, "modulus": F::ORDER_U32, "endian": "le"}));
    append_field_le(out, f);
}

fn append_field_le(out: &mut Vec<u8>, f: F) {
    out.extend_from_slice(&f.to_unique_u32().to_le_bytes());
}

pub fn push_ef_le(out: &mut Vec<u8>, layout: &mut Vec<Value>, e: EF) {
    for &c in e.as_basis_coefficients_slice() {
        push_field_le(out, layout, c);
    }
}

pub fn hex_bytes(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2 + 2);
    s.push_str("0x");
    for &x in b {
        use std::fmt::Write;
        let _ = write!(&mut s, "{x:02x}");
    }
    s
}

/// A `HidingFriPcs` opening proof in `HidingFriVerifier`'s flat wire format.
pub struct PcsWire {
    pub bytes: Vec<u8>,
    /// Offset, size and modulus of every field element in `bytes`.
    pub layout: Vec<Value>,
    /// `[start, end)` byte range of each proof section.
    pub sections: Map<String, Value>,
}

#[derive(Default)]
struct WireDiagnostics {
    layout: Vec<Value>,
    sections: Map<String, Value>,
}

#[derive(Default)]
struct ProofEncoder {
    bytes: Vec<u8>,
    diagnostics: Option<WireDiagnostics>,
}

impl ProofEncoder {
    fn recording() -> Self {
        Self {
            bytes: Vec::new(),
            diagnostics: Some(WireDiagnostics::default()),
        }
    }

    fn field(&mut self, value: F) {
        if let Some(diagnostics) = &mut self.diagnostics {
            push_field_le(&mut self.bytes, &mut diagnostics.layout, value);
        } else {
            append_field_le(&mut self.bytes, value);
        }
    }

    fn extension(&mut self, value: EF) {
        for &coefficient in value.as_basis_coefficients_slice() {
            self.field(coefficient);
        }
    }

    fn section(&mut self, prefix: &str, name: &str, start: usize) {
        if let Some(diagnostics) = &mut self.diagnostics {
            diagnostics
                .sections
                .insert(format!("{prefix}{name}"), json!([start, self.bytes.len()]));
        }
    }
}

/// Packs a `HidingFriPcs` proof into the flat calldata layout `HidingFriVerifier` parses.
///
/// Sections, in order: random-codeword openings, batch PoW, FRI commit phase (roots + PoW),
/// final polynomial, query PoW, input openings (per commitment: per query, every matrix's row
/// followed by its salt, then pruned Merkle siblings), FRI commit-phase openings.
pub fn encode_pcs_proof(proof: &PcsProof, num_queries: usize, num_rounds: usize) -> PcsWire {
    let mut encoder = ProofEncoder::recording();
    append_pcs_proof(&mut encoder, proof, num_queries, num_rounds, "");
    let diagnostics = encoder.diagnostics.unwrap();
    PcsWire {
        bytes: encoder.bytes,
        layout: diagnostics.layout,
        sections: diagnostics.sections,
    }
}

fn append_pcs_proof(
    encoder: &mut ProofEncoder,
    proof: &PcsProof,
    num_queries: usize,
    num_rounds: usize,
    prefix: &str,
) {
    let (rand_openings, fri_proof) = proof;

    // Section 1: Hiding random-codeword openings
    let s1 = encoder.bytes.len();
    for rand_round in rand_openings {
        for rand_mat in rand_round {
            for rand_pt in rand_mat {
                assert_eq!(rand_pt.len(), RANDOM_CODEWORDS);
                for &v in rand_pt {
                    encoder.extension(v);
                }
            }
        }
    }
    encoder.section(prefix, "random_openings", s1);

    // Section 2: Batch PoW witness
    let s2 = encoder.bytes.len();
    encoder.field(fri_proof.batch_pow_witness);
    encoder.section(prefix, "batch_pow", s2);

    // Section 3: FRI commit phase roots + commit PoW witnesses
    let s3 = encoder.bytes.len();
    assert_eq!(fri_proof.commit_phase_commits.len(), num_rounds);
    assert_eq!(fri_proof.commit_pow_witnesses.len(), num_rounds);
    for (cap, &pow_w) in fri_proof
        .commit_phase_commits
        .iter()
        .zip(fri_proof.commit_pow_witnesses.iter())
    {
        assert_eq!(cap.roots().len(), 1);
        encoder.bytes.extend_from_slice(&cap.roots()[0]);
        encoder.field(pow_w);
    }
    encoder.section(prefix, "commit_phase", s3);

    // Section 4: Final polynomial
    let s4 = encoder.bytes.len();
    for &c in &fri_proof.final_poly {
        encoder.extension(c);
    }
    encoder.section(prefix, "final_poly", s4);

    // Section 5: Query PoW witness
    let s5 = encoder.bytes.len();
    encoder.field(fri_proof.query_pow_witness);
    encoder.section(prefix, "query_pow", s5);

    // Section 6: Input batch openings (rows + salts + pruned Merkle siblings)
    let s6 = encoder.bytes.len();
    for batch in &fri_proof.input_openings {
        let (salts, pruned) = &batch.opening_proof;
        assert_eq!(batch.opened_values.len(), num_queries);
        assert_eq!(salts.len(), num_queries);
        for (q_rows, q_salts) in batch.opened_values.iter().zip(salts.iter()) {
            assert_eq!(q_rows.len(), q_salts.len());
            for (row, salt) in q_rows.iter().zip(q_salts.iter()) {
                for &v in row {
                    encoder.field(v);
                }
                assert_eq!(salt.len(), SALT_ELEMS);
                for &sv in salt {
                    encoder.field(sv);
                }
            }
        }
        let n_sibs = u16::try_from(pruned.sibling_hashes.len()).expect("siblings fit u16");
        encoder.bytes.extend_from_slice(&n_sibs.to_be_bytes());
        for sib in &pruned.sibling_hashes {
            encoder.bytes.extend_from_slice(sib);
        }
    }
    encoder.section(prefix, "input_openings", s6);

    // Section 7: FRI commit-phase openings (sibling EF5s + salts + pruned Merkle siblings)
    let s7 = encoder.bytes.len();
    for opening in &fri_proof.commit_phase_openings {
        let (salts, pruned) = &opening.opening_proof;
        assert_eq!(opening.sibling_values.len(), num_queries);
        assert_eq!(salts.len(), num_queries);
        for (sib_vals, q_salts) in opening.sibling_values.iter().zip(salts.iter()) {
            for &sv in sib_vals {
                encoder.extension(sv);
            }
            assert_eq!(q_salts.len(), 1);
            assert_eq!(q_salts[0].len(), SALT_ELEMS);
            for &s in &q_salts[0] {
                encoder.field(s);
            }
        }
        let n_sibs = u16::try_from(pruned.sibling_hashes.len()).expect("siblings fit u16");
        encoder.bytes.extend_from_slice(&n_sibs.to_be_bytes());
        for sib in &pruned.sibling_hashes {
            encoder.bytes.extend_from_slice(sib);
        }
    }
    encoder.section(prefix, "fri_openings", s7);
}

pub type PcsCommitment = <MyPcs as Pcs<EF, Challenger>>::Commitment;

/// The single Merkle root of a cap-height-0 commitment.
pub fn commitment_root(c: &PcsCommitment) -> Vec<u8> {
    cap_root(c).to_vec()
}

fn cap_root(c: &PcsCommitment) -> &[u8] {
    assert_eq!(c.roots().len(), 1, "cap_height must be 0");
    &c.roots()[0]
}
