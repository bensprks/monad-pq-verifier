//! Flat calldata encoding used by the uni-STARK exporter and the Rescue-24 prover.

use crate::aux_stark::AuxProof;
use crate::{Challenger, EF, MyPcs, ProofEncoder, append_pcs_proof, cap_root, hex_bytes};
use serde_json::{Map, Value};

pub type StarkConfig = p3_uni_stark::StarkConfig<MyPcs, EF, Challenger>;

pub struct StarkProofWire {
    pub bytes: Vec<u8>,
    pub layout: Vec<Value>,
    pub sections: Map<String, Value>,
    pub pcs_offset: usize,
    pub pcs_commitments: Vec<String>,
}

pub fn encode_stark_proof(
    proof: &p3_uni_stark::Proof<StarkConfig>,
    num_queries: usize,
    num_rounds: usize,
) -> StarkProofWire {
    encode_aux_stark_proof(&AuxProof::from_uni_stark(proof), num_queries, num_rounds)
}

/// Uses the same serializer as the fixture exporter without recording diagnostic metadata.
pub fn encode_stark_proof_bytes(
    proof: &p3_uni_stark::Proof<StarkConfig>,
    num_queries: usize,
    num_rounds: usize,
) -> Vec<u8> {
    encode_aux_stark_proof_bytes(&AuxProof::from_uni_stark(proof), num_queries, num_rounds)
}

/// Wire format of a proof with or without an aux phase. Without one it is exactly
/// [`encode_stark_proof`]'s; with one, the aux root follows the quotient root and the aux openings
/// at `zeta` and `zeta * g` follow the quotient openings.
pub fn encode_aux_stark_proof(proof: &AuxProof<StarkConfig>, num_queries: usize, num_rounds: usize) -> StarkProofWire {
    let mut encoder = ProofEncoder::recording();
    let pcs_offset = append_stark_proof(&mut encoder, proof, num_queries, num_rounds);
    let num_roots = 3 + usize::from(proof.commitments.aux.is_some());
    let pcs_commitments = encoder.bytes[..32 * num_roots].chunks_exact(32).map(hex_bytes).collect();
    let diagnostics = encoder.diagnostics.unwrap();
    StarkProofWire {
        bytes: encoder.bytes,
        layout: diagnostics.layout,
        sections: diagnostics.sections,
        pcs_offset,
        pcs_commitments,
    }
}

pub fn encode_aux_stark_proof_bytes(proof: &AuxProof<StarkConfig>, num_queries: usize, num_rounds: usize) -> Vec<u8> {
    let mut encoder = ProofEncoder::default();
    append_stark_proof(&mut encoder, proof, num_queries, num_rounds);
    encoder.bytes
}

fn append_stark_proof(
    encoder: &mut ProofEncoder,
    proof: &AuxProof<StarkConfig>,
    num_queries: usize,
    num_rounds: usize,
) -> usize {
    let ov = &proof.opened_values;
    let c = &proof.commitments;
    let random_commitment = c.random.as_ref().expect("ZK proof has a random commitment");
    // Flat proof: commitments (PCS order), OOD PoW witness, opened values, then the PCS opening proof.
    let mut roots = vec![
        ("random_commitment", random_commitment),
        ("trace_commitment", &c.trace),
        ("quotient_commitment", &c.quotient_chunks),
    ];
    if let Some(aux) = &c.aux {
        roots.push(("aux_commitment", aux));
    }
    for (name, commitment) in roots {
        let start = encoder.bytes.len();
        encoder.bytes.extend_from_slice(cap_root(commitment));
        encoder.section("", name, start);
    }
    let start = encoder.bytes.len();
    encoder.field(proof.ood_pow_witness);
    encoder.section("", "ood_pow", start);

    let random = ov.random.as_deref().expect("ZK proof has a random opening");
    write_opening(encoder, "opened_random", random);
    write_opening(encoder, "opened_trace_local", &ov.trace_local);
    if let Some(next) = &ov.trace_next {
        write_opening(encoder, "opened_trace_next", next);
    }
    write_opening(encoder, "opened_quotient", ov.quotient_chunks.iter().flatten());
    if c.aux.is_some() {
        write_opening(encoder, "opened_aux_local", &ov.aux_local);
        write_opening(encoder, "opened_aux_next", &ov.aux_next);
    }

    let pcs_offset = encoder.bytes.len();
    append_pcs_proof(encoder, &proof.opening_proof, num_queries, num_rounds, "pcs_");
    pcs_offset
}

fn write_opening<'a>(encoder: &mut ProofEncoder, name: &str, values: impl IntoIterator<Item = &'a EF>) {
    let start = encoder.bytes.len();
    for &value in values {
        encoder.extension(value);
    }
    encoder.section("", name, start);
}
