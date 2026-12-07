//! The cost of zero knowledge: Plonky3's HVZK WHIR (`HidingWhirPcs`, eprint 2026/391) against the
//! plain prover at the same parameters, with the same Keccak Merkle trees and Fiat–Shamir sponge.
//!
//! Only the prover side is measured (time and serialized proof size). There is no EVM verifier
//! for the hiding protocol in this experiment.

use std::time::Instant;

use p3_commit::MultilinearPcs;
use p3_dft::Radix2DFTSmallBatch;
use p3_multilinear_util::point::Point;
use p3_multilinear_util::poly::Poly;
use p3_whir::pcs::zk::{HidingWhirPcs, ZkParameters, ZkWhirConfig};
use rand::SeedableRng;
use rand::rngs::StdRng;
use serde_json::{Value, json};

use p3_field::extension::BinomialExtensionField;
use p3_field::{ExtensionField, TwoAdicField};
use rand::distr::{Distribution, StandardUniform};

use crate::params::{Challenger, EF5, F, Params, a2d32, fresh_challenger, os_seed, protocol_params};

type ZkPcs<EF> = HidingWhirPcs<EF, F, Radix2DFTSmallBatch<F>, a2d32::Mmcs, Challenger, StdRng>;
/// KoalaBear's degree-8 binomial extension (about 247 bits), for comparison only.
pub type EF8 = BinomialExtensionField<F, 8>;

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

/// Plain and hiding provers at the plain configuration's per-term level (arity 2, 32-byte
/// digests). `ell_zk` and `mask_log_inv_rate` are the hiding protocol's mask parameters.
pub fn compare(p: &Params, ell_zk: usize, mask_log_inv_rate: usize) -> Value {
    let (level, config) = match a2d32::choose(p) {
        Ok(x) => x,
        Err(e) => return json!({"label": p.label(), "feasible": false, "error": e}),
    };
    let reps = p.reps.max(1);

    // Plain.
    let plain = a2d32::pcs(config.clone());
    let mut plain_ms = Vec::new();
    let mut plain_bytes = 0;
    for r in 0..=reps {
        let (c, proof, ms) = a2d32::prove_one(&plain, p, os_seed().wrapping_add(r as u64));
        if r == 0 {
            assert!(a2d32::verify(&plain, p, &c, &proof));
            plain_bytes = postcard::to_allocvec(&proof).unwrap().len();
            continue; // warm-up
        }
        plain_ms.push(ms);
    }

    let (zk_ms, zk_bytes, base_case) = match hiding::<EF5>(p, level, reps, ell_zk, mask_log_inv_rate, config.max_fft_size()) {
        Ok(x) => x,
        Err(e) => return json!({"label": p.label(), "feasible": false, "error": e}),
    };

    json!({
        "label": p.label(),
        "feasible": true,
        "security_level_requested": level,
        "ell_zk": ell_zk,
        "mask_log_inv_rate": mask_log_inv_rate,
        "reps": reps,
        "plain_prove_ms_median": median(plain_ms.clone()),
        "plain_prove_ms": plain_ms,
        "plain_proof_bytes_postcard": plain_bytes,
        "zk_prove_ms_median": median(zk_ms.clone()),
        "zk_prove_ms": zk_ms,
        "zk_proof_bytes_postcard": zk_bytes,
        "zk_base_case_report_debug": base_case,
    })
}

/// The hiding prover at a given extension, at the plain configuration's per-term level, from a
/// CSPRNG seeded by the OS: (timed runs in ms, postcard proof bytes, Plonky3's base-case report).
pub fn hiding<EF>(p: &Params, level: usize, reps: usize, ell_zk: usize, mask_lir: usize, fft: usize) -> Result<(Vec<f64>, usize, String), String>
where
    EF: ExtensionField<F> + TwoAdicField,
    StandardUniform: Distribution<EF> + Distribution<F>,
{
    let zk_config = ZkWhirConfig::<EF, F, Challenger>::new(p.k, protocol_params(p, level), ZkParameters { ell_zk, mask_log_inv_rate: mask_lir })
        .map_err(|e| format!("zk config: {e:?}"))?;
    let base_case = format!("{:?}", zk_config.hiding_base_case_security_report());
    let zk = ZkPcs::<EF>::new(zk_config, Radix2DFTSmallBatch::<F>::new(1 << fft), a2d32::mmcs(), StdRng::seed_from_u64(os_seed()));
    let mut zk_ms = Vec::new();
    let mut zk_bytes = 0;
    for r in 0..=reps {
        let mut rng = StdRng::seed_from_u64(os_seed());
        let witness = Poly::<F>::rand(&mut rng, p.k);
        let point = Point::<EF>::rand(&mut rng, p.k);
        let mut ch = fresh_challenger(None);
        let t = Instant::now();
        let (commitment, data) = zk.commit(witness, &mut ch).unwrap();
        let proof = zk.open(data, vec![point.clone()], &mut ch).unwrap();
        let ms = t.elapsed().as_secs_f64() * 1e3;
        if r == 0 {
            let mut vch = fresh_challenger(None);
            zk.verify(&commitment, &proof, &mut vch, vec![point]).expect("hiding proof rejected");
            zk_bytes = postcard::to_allocvec(&proof).unwrap().len();
            continue; // warm-up
        }
        zk_ms.push(ms);
    }
    Ok((zk_ms, zk_bytes, base_case))
}

/// The hiding prover over the octic extension at the same per-term level as the quintic plain
/// configuration: does the larger field make Plonky3's hiding base-case accounting non-vacuous?
pub fn octic(p: &Params, ell_zk: usize, mask_lir: usize) -> Value {
    let (level, config) = match a2d32::choose(p) {
        Ok(x) => x,
        Err(e) => return json!({"label": p.label(), "feasible": false, "error": e}),
    };
    match hiding::<EF8>(p, level, p.reps.max(1), ell_zk, mask_lir, config.max_fft_size()) {
        Err(e) => json!({"label": p.label(), "ext": 8, "feasible": false, "error": e}),
        Ok((ms, bytes, report)) => json!({
            "label": p.label(), "ext": 8, "feasible": true, "security_level_requested": level,
            "ell_zk": ell_zk, "mask_log_inv_rate": mask_lir,
            "zk_prove_ms_median": median(ms.clone()), "zk_prove_ms": ms, "zk_proof_bytes_postcard": bytes,
            "zk_base_case_report_debug": report,
        }),
    }
}
