//! Flat calldata encoding used by the uni-STARK exporter and the Rescue-24 prover.

use crate::{Challenger, EF, MyPcs, commitment_root, encode_pcs_proof, hex_bytes, push_ef_le, push_field_le};
use serde_json::{Map, Value, json};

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
    let ov = &proof.opened_values;
    let rand_com = proof
        .commitments
        .random
        .as_ref()
        .expect("ZK proof has a random commitment");
    let random_vals = ov.random.as_ref().expect("ZK proof has a random opening");
    // Flat proof: commitments, OOD PoW witness, opened values, then the PCS opening proof.
    let mut bytes = Vec::new();
    let mut layout = Vec::new();
    let mut sections = Map::new();
    let mut section = |name: &str, start: usize, end: usize| {
        sections.insert(name.to_string(), json!([start, end]));
    };
    let pcs_commitments: Vec<String> = [
        rand_com,
        &proof.commitments.trace,
        &proof.commitments.quotient_chunks,
    ]
    .iter()
    .map(|c| {
        bytes.extend_from_slice(&commitment_root(c));
        hex_bytes(&commitment_root(c))
    })
    .collect();
    section("random_commitment", 0, 32);
    section("trace_commitment", 32, 64);
    section("quotient_commitment", 64, 96);
    push_field_le(&mut bytes, &mut layout, proof.ood_pow_witness);
    section("ood_pow", 96, 100);
    let put = |name: &str, vals: &[EF], bytes: &mut Vec<u8>, layout: &mut Vec<Value>| {
        let start = bytes.len();
        for &v in vals {
            push_ef_le(bytes, layout, v);
        }
        (name.to_string(), start, bytes.len())
    };
    let mut opened_sections = vec![
        put("opened_random", random_vals, &mut bytes, &mut layout),
        put("opened_trace_local", &ov.trace_local, &mut bytes, &mut layout),
    ];
    if let Some(next) = &ov.trace_next {
        opened_sections.push(put("opened_trace_next", next, &mut bytes, &mut layout));
    }
    let flat_chunks: Vec<EF> = ov.quotient_chunks.iter().flatten().copied().collect();
    opened_sections.push(put("opened_quotient", &flat_chunks, &mut bytes, &mut layout));
    for (name, s, e) in opened_sections {
        section(&name, s, e);
    }
    let pcs_offset = bytes.len();
    let wire = encode_pcs_proof(&proof.opening_proof, num_queries, num_rounds);
    for mut entry in wire.layout {
        let off = entry["offset"].as_u64().unwrap() as usize + pcs_offset;
        entry["offset"] = json!(off);
        layout.push(entry);
    }
    for (name, range) in &wire.sections {
        let r = range.as_array().unwrap();
        let (s, e) = (r[0].as_u64().unwrap() as usize, r[1].as_u64().unwrap() as usize);
        section(&format!("pcs_{name}"), s + pcs_offset, e + pcs_offset);
    }
    bytes.extend_from_slice(&wire.bytes);

    StarkProofWire {
        bytes,
        layout,
        sections,
        pcs_offset,
        pcs_commitments,
    }
}
