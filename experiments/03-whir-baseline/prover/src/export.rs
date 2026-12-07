//! A Plonky3 WHIR proof as plain JSON: every field element as its canonical u32, every digest as
//! hex, in the order Plonky3's verifier reads them. `scripts/whir.py` turns this into EVM calldata
//! (and checks it against the sponge trace), so the calldata format lives in one place.

use p3_commit::Mmcs;
use p3_field::{BasedVectorSpace, PrimeField32};
use p3_merkle_tree::PrunedMerklePaths;
use p3_sumcheck::SumcheckData;
use p3_symmetric::MerkleCap;
use p3_whir::{PcsProof, QueryOpenings};
use serde_json::{Value, json};

use crate::params::{EF5, F};
use crate::trace::hex;

fn base(x: &F) -> u32 {
    x.as_canonical_u32()
}

fn ext(x: &EF5) -> Value {
    json!(x.as_basis_coefficients_slice().iter().map(base).collect::<Vec<_>>())
}

fn exts(xs: &[EF5]) -> Value {
    Value::Array(xs.iter().map(ext).collect())
}

fn sumcheck(s: &SumcheckData<F, EF5>) -> Value {
    json!({
        "rounds": s.polynomial_evaluations.iter().map(|[a, b]| json!([ext(a), ext(b)])).collect::<Vec<_>>(),
        "pow_witnesses": s.pow_witnesses.iter().map(base).collect::<Vec<_>>(),
    })
}

fn openings<const D: usize>(o: &QueryOpenings<F, EF5, PrunedMerklePaths<u8, D>>) -> Value {
    let siblings = |p: &PrunedMerklePaths<u8, D>| p.sibling_hashes.iter().map(|d| hex(d)).collect::<Vec<_>>();
    match o {
        QueryOpenings::Base(s) => json!({
            "kind": "base",
            "rows": s.rows.iter().map(|r| r.iter().map(base).collect::<Vec<_>>()).collect::<Vec<_>>(),
            "siblings": siblings(&s.proof),
        }),
        QueryOpenings::Extension(s) => json!({
            "kind": "ext",
            "rows": s.rows.iter().map(|r| exts(r)).collect::<Vec<_>>(),
            "siblings": siblings(&s.proof),
        }),
    }
}

fn root<const D: usize>(c: &MerkleCap<F, [u8; D]>) -> String {
    assert_eq!(c.roots().len(), 1, "cap height 0: one root");
    hex(&c.roots()[0])
}

pub fn proof_json<const D: usize, MT>(commitment: &MerkleCap<F, [u8; D]>, proof: &PcsProof<F, EF5, MT>) -> Value
where
    MT: Mmcs<F, Commitment = MerkleCap<F, [u8; D]>, MultiProof = PrunedMerklePaths<u8, D>>,
{
    let w = &proof.whir;
    json!({
        "root": root(commitment),
        "evals": proof.evals.iter().map(|b| exts(b.current())).collect::<Vec<_>>(),
        "initial_ood_answers": exts(&w.initial_ood_answers),
        "initial_sumcheck": sumcheck(&w.initial_sumcheck),
        "rounds": w.rounds.iter().map(|r| json!({
            "root": root(r.commitment.as_ref().expect("round commitment")),
            "ood_answers": exts(&r.ood_answers),
            "pow_witness": base(&r.pow_witness),
            "openings": openings(&r.openings),
            "sumcheck": sumcheck(&r.sumcheck),
        })).collect::<Vec<_>>(),
        "final_poly": exts(w.final_poly.as_ref().expect("final poly").as_slice()),
        "final_pow_witness": base(&w.final_pow_witness),
        "final_openings": openings(&w.final_openings),
        "final_sumcheck": w.final_sumcheck.as_ref().map(sumcheck),
    })
}
