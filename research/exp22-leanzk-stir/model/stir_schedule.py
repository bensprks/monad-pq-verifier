#!/usr/bin/env python3
"""Port of Plonky3 `p3-stir`'s parameter schedule (pinned rev 0d803737, Johnson regime only).

Mirrors `StirConfig::try_new_with_fold_count` (stir/src/config.rs), the `StirSoundness` impl for
`SecurityAssumption::JohnsonBound` (stir/src/soundness.rs), `PcsBatch` (stir/src/pcs_budget.rs)
and the `p3-security` formulas they call (assumption.rs, whir/mod.rs, proximity.rs). Used by
`TwoAdicStirPcs`, which builds the schedule with a `PcsBatch` of one class per native height.

Checked against the Rust schedule by `../exporter` (`stir-schedule` binary); any mismatch is a
bug here, not there.
"""

import math

LOG2_10 = math.log2(10.0)
USIZE_BITS = 64


def field_bits_johnson(ext_bits=155):
    """`pcs_budget::field_bits`: EF::order().bits() - 1, minus one more under Johnson."""
    return ext_bits - 1 - 1


# ---------------------------------------------------------------- p3-security (Johnson)

def list_size_bits(log_inv_rate, log_eta):
    """`list_size_bits_at_log_eta`: log2(1 / (2 eta sqrt(rho)))."""
    return log_inv_rate / 2.0 - (1.0 + log_eta)


def johnson_line_count_log2(log_degree, log_inv_rate, m):
    """`proximity::johnson_exceptional_line_count_log2`: DKT26 Thm 5.12, 8 n (m + 1/2)^3 / (3 rho^-)."""
    if m < 3 or log_inv_rate == 0:
        return math.inf
    if log_degree == 0:
        log_n_minus_one = log_inv_rate + math.log2(1.0 - 2.0 ** -log_inv_rate)
        return log_inv_rate + log_n_minus_one - 1.0
    log_n = log_degree + log_inv_rate
    log_rho_minus = math.log2(1.0 - 2.0 ** -log_degree) - log_inv_rate
    return 3.0 + log_n + 3.0 * math.log2(m + 0.5) - math.log2(3.0) - log_rho_minus


def prox_gaps_bits(log_degree, log_inv_rate, field_bits, num_functions, log_eta):
    """`prox_gaps_error_at_log_eta` (Johnson): m = max(ceil(sqrt(rho) / (2 eta)), 3)."""
    assert num_functions >= 2
    log_sqrt_rho_over_2eta = -log_inv_rate / 2.0 - 1.0 - log_eta
    m = max(math.ceil(2.0 ** log_sqrt_rho_over_2eta), 3)
    err = johnson_line_count_log2(log_degree, log_inv_rate, m)
    return field_bits - (err + math.log2(num_functions - 1.0))


def ood_bits(log_degree, log_inv_rate, field_bits, s, log_eta):
    """`ood_error_at_log_eta`: s |F| + 1 - (2 log l + s log d)."""
    lb = list_size_bits(log_inv_rate, log_eta)
    return s * field_bits + 1.0 - (2.0 * lb + log_degree * s)


def sumcheck_bits(field_bits, log_degree, log_inv_rate, log_eta):
    """`fold_sumcheck_error_at_log_eta`: |F| - (log l + 1)."""
    return field_bits - (list_size_bits(log_inv_rate, log_eta) + 1.0)


def query_combination_bits(field_bits, log_degree, log_inv_rate, s, t, log_eta):
    """`queries_combination_error_at_log_eta`: |F| - (log(s + t) + log l + 1)."""
    return field_bits - (math.log2(s + t) + list_size_bits(log_inv_rate, log_eta) + 1.0)


# ---------------------------------------------------------------- p3-stir soundness.rs

def failure_base(log_inv_rate, eta):
    return math.sqrt(2.0 ** -log_inv_rate) + eta


def eta_upper(log_inv_rate):
    return math.sqrt(2.0 ** -log_inv_rate) / 20.0


def minimum_eta(upper, target, bits_at_eta, label):
    if bits_at_eta(upper) < target:
        raise ValueError(f"eta infeasible: {label} ({bits_at_eta(upper):.2f} < {target})")
    lo, hi = 0.0, upper
    for _ in range(80):
        mid = (lo + hi) / 2.0
        if bits_at_eta(mid) >= target:
            hi = mid
        else:
            lo = mid
    return hi


def fold_alg_bits(field_bits, log_degree, log_inv_rate, log_eta):
    return min(prox_gaps_bits(log_degree, log_inv_rate, field_bits, 2, log_eta),
               sumcheck_bits(field_bits, log_degree, log_inv_rate, log_eta))


def ans_check_bits(field_bits, t, s):
    return field_bits - max(math.log2(2.0 * (t + s)), 0.0)


def log2_field_minus_domain(field_bits, log_domain):
    if field_bits <= log_domain:
        raise ValueError("field too small for domain")
    return field_bits + math.log2(1.0 - 2.0 ** (log_domain - field_bits))


def initial_eta(pow_target, unprotected_target, log_degree, log_inv_rate, field_bits, s=1):
    up = eta_upper(log_inv_rate)
    fold = minimum_eta(up, pow_target,
                       lambda e: fold_alg_bits(field_bits, log_degree, log_inv_rate, math.log2(e)),
                       "initial folding")
    ood = minimum_eta(up, unprotected_target,
                      lambda e: ood_bits(log_degree, log_inv_rate, field_bits, s, math.log2(e)),
                      "initial OOD")
    return max(fold, ood)


def recursive_eta(pow_target, unprotected_target, log_degree, log_inv_rate, log_domain,
                  field_bits, prev_queries, s=1):
    lfmd = log2_field_minus_domain(field_bits, log_domain)
    # l^2/2 (d / (|F| - |L|))^s >= 2^-target with l = 1/(2 eta sqrt(rho)); s = 1 is p3-stir's formula.
    log_ood_term = (unprotected_target + s * log_degree - 1.0 - 2.0 + log_inv_rate - s * lfmd) / 2.0
    up = eta_upper(log_inv_rate)
    degcor = minimum_eta(up, pow_target,
                         lambda e: prox_gaps_bits(log_degree, log_inv_rate, field_bits,
                                                  prev_queries + s, math.log2(e)),
                         "recursive degree correction")
    sched = max(2.0 ** log_ood_term, degcor)
    fold = minimum_eta(up, pow_target,
                       lambda e: fold_alg_bits(field_bits, log_degree, log_inv_rate, math.log2(e)),
                       "recursive folding")
    ood = minimum_eta(up, unprotected_target,
                      lambda e: ood_bits(log_degree, log_inv_rate, field_bits, s, math.log2(e)),
                      "recursive OOD")
    return max(sched, fold, ood)


# ---------------------------------------------------------------- pcs_budget.rs

def pcs_min_eta(log_inv_rate):
    return 2.0 ** (-0.5 * log_inv_rate - USIZE_BITS)


def add_error_bits(a, b):
    if a == math.inf:
        return b
    if b == math.inf:
        return a
    sm = min(a, b)
    return sm - math.log2(1.0 + 2.0 ** (sm - max(a, b)))


def batch_alg_bits(classes, log_degree, log_inv_rate, field_bits, eta):
    """`PcsBatch::algebraic_bits` for classes [(log_native_height, count)] without Combine."""
    if eta < pcs_min_eta(log_inv_rate):
        return 0.0
    log_domain = log_degree + log_inv_rate
    agreement = math.sqrt(2.0 ** -log_inv_rate) + eta
    bits = math.inf
    for h, count in classes:
        if count <= 1:
            continue
        cl = log_domain - h
        ce = eta if h == log_degree else agreement - math.sqrt(2.0 ** -cl)
        bits = add_error_bits(bits, prox_gaps_bits(h, cl, field_bits, count, math.log2(ce)))
    return max(bits, 0.0)


def batch_eta(classes, log_degree, log_inv_rate, field_bits, target, batch_pow):
    if not any(c > 1 for _, c in classes):
        return 0.0
    e = minimum_eta(eta_upper(log_inv_rate), target,
                    lambda e: batch_alg_bits(classes, log_degree, log_inv_rate, field_bits, e)
                    + batch_pow, "PCS joint alpha bound")
    return max(e, pcs_min_eta(log_inv_rate))


# ---------------------------------------------------------------- config.rs

def schedule(log_degree, classes, lam, max_pow, log_blowup, lk, lk0, final_cap=None,
             batch_pow=0, ext_bits=155, forced_extra=None, s=1):
    """`StirConfig::try_new_with_pcs_batch` for one bucket (single LDE height, no Combine).

    classes: [(log_native_height, num_quotients)], first entry at log_degree.
    s: OOD samples per round. p3-stir fixes s = 1 under Johnson; s = 2 is a hypothetical patch
    (STIR's Lemma 5.4.4 holds for any s), not the pinned code."""
    fb = field_bits_johnson(ext_bits)
    assert lk >= 2 and lk0 >= 2 and lam > max_pow and lk0 <= log_degree
    log_domain = log_degree + log_blowup
    after0 = log_degree - lk0
    if final_cap is None:
        extra = after0 // lk
    else:
        if final_cap < after0 % lk:
            raise ValueError("final cap unreachable")
        extra = -(-max(after0 - final_cap, 0) // lk)
    if forced_extra is not None:
        extra = min(extra, forced_extra)
    total_folds = 1 + extra
    num_rounds = total_folds - 1
    log_final_degree = after0 - extra * lk

    has_error = any(c > 1 for _, c in classes)
    combine_term = 1 if has_error else 0
    num_alg_terms = 6 * (total_folds - 1) + 3 + combine_term
    buffer = math.ceil(math.log2(num_alg_terms))
    buffered = lam + buffer
    pow_target = lam - max_pow + buffer

    def derive_pow(alg):
        need = math.ceil(max(buffered - alg, 0.0))
        if need > max_pow:
            raise ValueError(f"pow budget exceeded: need {need} > {max_pow}")
        return need

    def qcount(lir, eta):
        fbase = failure_base(lir, eta)
        assert 0 < fbase < 1
        return math.ceil(pow_target / -math.log2(fbase))

    lir, ld, ldom = log_blowup, log_degree, log_domain
    eta = initial_eta(pow_target, buffered, ld, lir, fb, s)
    beta = batch_eta(classes, ld, lir, fb, buffered, batch_pow)
    eta = max(eta, beta, pcs_min_eta(lir))
    assert 0 < eta <= eta_upper(lir)
    eta0 = eta

    rounds = []
    prev_t = 0
    for r in range(num_rounds):
        k_log = lk0 if r == 0 else lk
        if r != 0:
            eta = recursive_eta(pow_target, buffered, ld, lir, ldom, fb, prev_t, s)
            eta = max(eta, pcs_min_eta(lir))
            assert eta <= eta_upper(lir)
            prev = rounds[-1]
            dc = prox_gaps_bits(ld, lir, fb, prev["t"] + prev["s"], math.log2(eta))
            prev["degcor_bits"] = dc
            prev["pow_bits"] = max(prev["pow_bits"], derive_pow(dc))
        t = qcount(lir, eta)
        if t + s > 2 ** (ld - k_log):
            return schedule(log_degree, classes, lam, max_pow, log_blowup, lk, lk0, final_cap,
                            batch_pow, ext_bits, forced_extra=r, s=s)
        le = math.log2(eta)
        fold_alg = fold_alg_bits(fb, ld, lir, le)
        fbase = failure_base(lir, eta)
        query_alg = min(-t * math.log2(fbase), query_combination_bits(fb, ld, lir, s, t, le))
        unprot = min(ood_bits(ld, lir, fb, s, le), ans_check_bits(fb, t, s))
        if unprot < buffered:
            raise ValueError("unprotected checks below target")
        rounds.append({
            "log_degree": ld, "log_domain": ldom, "log_inv_rate": lir, "log_arity": k_log,
            "eta": eta, "t": t, "s": s,
            "folding_pow_bits": derive_pow(fold_alg), "pow_bits": derive_pow(query_alg),
            "fold_bits": fold_alg, "query_bits": -t * math.log2(fbase),
            "qcomb_bits": query_combination_bits(fb, ld, lir, s, t, le),
            "ood_bits": ood_bits(ld, lir, fb, s, le), "ans_bits": ans_check_bits(fb, t, s),
            "list_bits": list_size_bits(lir, le),
        })
        prev_t = t
        ld -= k_log
        ldom -= 1
        lir += k_log - 1

    final_lk = lk if total_folds != 1 else lk0
    if total_folds != 1:
        eta = recursive_eta(pow_target, buffered, ld, lir, ldom, fb, prev_t, s)
        eta = max(eta, pcs_min_eta(lir))
        assert eta <= eta_upper(lir)
        prev = rounds[-1]
        dc = prox_gaps_bits(ld, lir, fb, prev["t"] + prev["s"], math.log2(eta))
        prev["degcor_bits"] = dc
        prev["pow_bits"] = max(prev["pow_bits"], derive_pow(dc))
    tf = qcount(lir, eta)
    le = math.log2(eta)
    final_fold = fold_alg_bits(fb, ld, lir, le)
    final_q = -tf * math.log2(failure_base(lir, eta))
    final = {
        "log_degree": ld, "log_domain": ldom, "log_inv_rate": lir, "log_arity": final_lk,
        "eta": eta, "t": tf, "folding_pow_bits": derive_pow(final_fold),
        "pow_bits": derive_pow(final_q), "fold_bits": final_fold, "query_bits": final_q,
        "log_final_degree": log_final_degree, "list_bits": list_size_bits(lir, le),
    }
    return {
        "lam": lam, "max_pow": max_pow, "buffer": buffer, "buffered": buffered,
        "pow_target": pow_target, "field_bits": fb, "log_blowup": log_blowup, "lk": lk, "lk0": lk0,
        "eta0": eta0, "batch_eta": beta, "batch_pow": batch_pow,
        "batch_bits": batch_alg_bits(classes, log_degree, log_blowup, fb, eta0),
        "rounds": rounds, "final": final, "log_final_degree": log_final_degree,
        "first_round_draws": rounds[0]["t"] if rounds else tf,
        "log_degree": log_degree, "classes": classes, "s": s,
    }


if __name__ == "__main__":
    import json
    import sys
    a = [int(x) for x in sys.argv[1:]] if len(sys.argv) > 1 else [20, 882 + 30, 100, 20, 3, 3, 3]
    ld, n, lam, mp, lb, lk, lk0 = a[:7]
    print(json.dumps(schedule(ld, [(ld, n)], lam, mp, lb, lk, lk0, batch_pow=mp), indent=1))
