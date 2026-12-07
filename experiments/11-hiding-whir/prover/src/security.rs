//! Every soundness error term of one plain WHIR opening, itemised.
//!
//! Copied from experiment 03 (`experiments/03-whir-baseline/prover/src/security.rs`), made
//! generic over the base field. It mirrors `p3_whir::pcs::security::
//! prescribed_security` term by term, so a profile can be checked against the sum of all terms
//! (the union bound) rather than against each term on its own. Experiment 03 checked that the
//! sum matches Plonky3's own total to the last digit.
//!
//! Hiding WHIR reuses this schedule (`ZkWhirConfig` wraps a plain `WhirConfig`), so the per-term
//! level that brings plain WHIR to a profile is the level the hiding configuration is built at.

use p3_challenger::{FieldChallenger, GrindingChallenger};
use p3_field::{ExtensionField, Field};
use p3_security::{ErrorBits, SecurityAssumption};
use p3_whir::parameters::WhirConfig;
use serde_json::{Value, json};

pub struct Term {
    pub name: String,
    /// Security bits of the term, grinding included: the term's error is 2^-bits.
    pub bits: f64,
    /// Grinding bits already included in `bits`.
    pub pow_bits: usize,
}

pub struct Report {
    pub field_bits: usize,
    pub terms: Vec<Term>,
    /// -log2 of the sum of all terms (union bound).
    pub total_bits: f64,
}

impl Report {
    pub fn to_json(&self) -> Value {
        json!({
            "field_bits_lower_bound": self.field_bits,
            "union_bound_bits": self.total_bits,
            "terms": self.terms.iter().map(|t| json!({"name": t.name, "bits": t.bits, "pow_bits": t.pow_bits})).collect::<Vec<_>>(),
        })
    }
}

/// `num_openings`: claims the opening proves besides the commitment's OOD samples (1 here).
pub fn terms<F, EF, Ch>(config: &WhirConfig<EF, F, Ch>, num_openings: usize) -> Report
where
    F: Field,
    EF: ExtensionField<F>,
    Ch: FieldChallenger<F> + GrindingChallenger<Witness = F>,
{
    let a = config.soundness_type;
    // As Plonky3: the bit length rounds up, so one bit less lower-bounds log2|EF|.
    let field_bits = EF::bits() - 1;
    let mut terms = Vec::new();
    let mut push = |name: String, bits: f64, pow: usize| terms.push(Term { name, bits, pow_bits: pow });

    let num_claims = num_openings + config.commitment_ood_samples();
    let init = config.initial_claims_error(num_claims);
    push(format!("initial claim batching ({num_claims} claims)"), init, 0);

    let add_ood = |push: &mut dyn FnMut(String, f64, usize), label: &str, vars, rate, samples: usize| {
        if a != SecurityAssumption::UniqueDecoding && samples > 0 {
            push(format!("{label}: out-of-domain ({samples} samples)"), a.ood_error(vars, rate, field_bits, samples), 0);
        }
    };
    let add_folds = |push: &mut dyn FnMut(String, f64, usize), label: &str, vars, rate, folds, pow: usize| {
        let gap = a.prox_gaps_error(vars, rate, field_bits, 2) - if a == SecurityAssumption::JohnsonBound { 1.0 } else { 0.0 };
        let sumcheck = a.fold_sumcheck_error(field_bits, vars, rate);
        for f in 0..folds {
            push(format!("{label}: fold {f} proximity gap"), gap + pow as f64, pow);
            push(format!("{label}: fold {f} sumcheck"), sumcheck + pow as f64, pow);
        }
    };

    add_ood(&mut push, "commitment", config.num_variables(), config.starting_log_inv_rate, config.commitment_ood_samples());
    add_folds(&mut push, "round 0", config.num_variables(), config.starting_log_inv_rate, config.folding_schedule()[0], config.starting_folding_pow_bits());
    let mut old_rate = config.starting_log_inv_rate;
    for (i, r) in config.round_parameters().iter().enumerate() {
        let label = format!("round {}", i + 1);
        add_ood(&mut push, &label, r.num_variables, r.log_inv_rate, r.ood_samples);
        push(format!("{label}: {} queries at rate 2^-{old_rate}", r.num_queries), a.queries_error(old_rate, r.num_queries) + r.pow_bits as f64, r.pow_bits);
        push(
            format!("{label}: query/OOD combination"),
            a.queries_combination_error(field_bits, r.num_variables, r.log_inv_rate, r.ood_samples, r.num_queries) + r.pow_bits as f64,
            r.pow_bits,
        );
        add_folds(&mut push, &label, r.num_variables, r.log_inv_rate, config.folding_schedule()[i + 1], r.folding_pow_bits);
        old_rate = r.log_inv_rate;
    }
    let t = config.terminal();
    push(format!("final: {} queries at rate 2^-{old_rate}", t.num_queries), a.queries_error(old_rate, t.num_queries) + t.pow_bits as f64, t.pow_bits);
    for i in 0..config.final_sumcheck_rounds() {
        push(format!("final sumcheck round {i}"), field_bits as f64 - 1.0 + config.final_folding_pow_bits() as f64, config.final_folding_pow_bits());
    }

    let total = ErrorBits::sum(&terms.iter().map(|t| ErrorBits::from_log2(t.bits)).collect::<Vec<_>>()).bits();
    Report { field_bits, total_bits: total, terms }
}

pub fn schedule_json<F, EF, Ch>(config: &WhirConfig<EF, F, Ch>) -> Value
where
    F: Field,
    EF: ExtensionField<F>,
    Ch: FieldChallenger<F> + GrindingChallenger<Witness = F>,
{
    let rounds: Vec<Value> = config
        .round_parameters()
        .iter()
        .map(|r| {
            json!({
                "num_variables": r.num_variables,
                "folding_factor": r.folding_factor,
                "log_inv_rate": r.log_inv_rate,
                "domain_size": r.domain_size,
                "num_queries": r.num_queries,
                "ood_samples": r.ood_samples,
                "pow_bits": r.pow_bits,
                "folding_pow_bits": r.folding_pow_bits,
            })
        })
        .collect();
    let fin = config.final_round_config();
    json!({
        "num_variables": config.num_variables(),
        "starting_log_inv_rate": config.starting_log_inv_rate,
        "folding_schedule": config.folding_schedule(),
        "commitment_ood_samples": config.commitment_ood_samples(),
        "starting_folding_pow_bits": config.starting_folding_pow_bits(),
        "rounds": rounds,
        "final": {
            "num_variables": fin.num_variables,
            "log_inv_rate": fin.log_inv_rate,
            "domain_size": fin.domain_size,
            "folding_factor": fin.folding_factor,
            "num_queries": config.terminal().num_queries,
            "pow_bits": config.terminal().pow_bits,
        },
        "final_sumcheck_rounds": config.final_sumcheck_rounds(),
        "final_folding_pow_bits": config.final_folding_pow_bits(),
        "max_pow_bits": config.max_pow_bits(),
    })
}
