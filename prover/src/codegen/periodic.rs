//! Periodic columns at the out-of-domain point: how each is evaluated, and the Solidity that does it.
//!
//! A column of period `p` is its interpolant over the order-`p` subgroup `<w>`, evaluated at
//! `y = zeta^(N / p)`. A short interpolant is evaluated by Horner's rule (`BasePolyEval.horner`);
//! otherwise columns sharing `y` share one table of baby steps `y^0 .. y^(m-1)` and are
//! evaluated by baby-step giant-step (`BasePolyEval.eval`: two multiplications per coefficient and
//! one `y^m` step per block), or, when only a few rows are nonzero, as a sparse sum of Lagrange
//! basis values `L_k(y) = w^k (y^p - 1) / (p (y - w^k))` with one batch inversion for all of them.
//! The choice minimizes [`plan`]'s gas estimate, per column and per table size.

use std::collections::BTreeMap;
use std::fmt::Write;

use super::{hex, lit, periodic_coefficients};
use crate::{EF, F};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField};

// Gas estimates (foundry microbenchmarks of `BasePolyEval` and `KoalaBear5`); they only steer the choice.
/// `powers`: two `storeMat`s and the call.
const TABLE_FIXED: usize = 2_700;
/// Each baby step (`storePowersWide` iteration).
const TABLE_POWER: usize = 585;
/// `BasePolyEval.eval`: the call, its first block's reduction and the store.
const EVAL_CALL: usize = 700;
/// Each coefficient of a block dot product.
const COEFF: usize = 72;
/// Each further block: giant step, addition and reduction.
const BLOCK: usize = 1_120;
/// Each `y - w^k` (subtraction and its share of the batch inversion).
const SPARSE_POINT: usize = 3_000;
/// Each nonzero row of a sparse column.
const SPARSE_TERM: usize = 300;
/// Each sparse column: the product with `y^p - 1` and the call.
const SPARSE_COLUMN: usize = 1_000;
/// The batch inversion's single extension inversion, plus `y^p - 1`.
const SPARSE_FIXED: usize = 7_500;
/// `BasePolyEval.horner`: the call.
const HORNER_FIXED: usize = 100;
/// Each Horner step: an extension multiplication and an addition.
const HORNER_STEP: usize = 805;

/// How one used periodic column is evaluated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Method {
    /// The interpolant is constant.
    Constant(u32),
    /// `BasePolyEval.horner` over the interpolant.
    Horner,
    /// `BasePolyEval.eval` over the shared table of its point.
    Bsgs,
    /// `(y^p - 1) * sum e_k / (y - w^k)` over its nonzero rows `(k, e_k)`, `e_k = v_k w^k / p`.
    Sparse(Vec<(usize, F)>),
}

/// Columns sharing one evaluation point `zeta^(N / 2^log_period)`.
#[derive(Clone, Debug)]
pub struct Group {
    pub log_period: usize,
    /// Baby steps in the table, when some column uses it.
    pub table: Option<usize>,
    pub columns: Vec<(usize, Method)>,
}

/// Interpolant coefficients without trailing zeros (at least one).
fn trimmed(col: &[F]) -> Vec<F> {
    let mut c = periodic_coefficients(col);
    while c.len() > 1 && c.last() == Some(&F::ZERO) {
        c.pop();
    }
    c
}

fn sparse_terms(col: &[F]) -> Vec<(usize, F)> {
    let p = col.len();
    let w = F::two_adic_generator(p.trailing_zeros() as usize);
    let p_inv = F::from_u32(p as u32).inverse();
    col.iter()
        .enumerate()
        .filter(|(_, v)| **v != F::ZERO)
        .map(|(k, &v)| (k, v * w.exp_u64(k as u64) * p_inv))
        .collect()
}

fn bsgs_cost(n: usize, m: usize) -> usize {
    EVAL_CALL + n * COEFF + (n.div_ceil(m) - 1) * BLOCK
}

fn horner_cost(n: usize) -> usize {
    HORNER_FIXED + (n - 1) * HORNER_STEP
}

fn sparse_cost(s: usize) -> usize {
    s * (SPARSE_TERM + SPARSE_POINT) + SPARSE_COLUMN
}

/// Chooses the evaluation of every used column (`used[i]`), grouped by period.
pub fn plan(periodic: &[Vec<F>], used: &[bool]) -> Vec<Group> {
    let mut by_period: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (i, col) in periodic.iter().enumerate() {
        if used[i] {
            by_period
                .entry(col.len().trailing_zeros() as usize)
                .or_default()
                .push(i);
        }
    }
    let mut groups: Vec<Group> = by_period
        .into_iter()
        .map(|(log_period, idx)| plan_group(periodic, log_period, &idx, true))
        .collect();
    // The batch inversion is paid once; drop sparse evaluation if it does not cover that.
    let total = |gs: &[Group]| -> usize {
        gs.iter().map(|g| group_cost(periodic, g)).sum::<usize>() + sparse_fixed(gs)
    };
    let dense: Vec<Group> = groups
        .iter()
        .map(|g| {
            let idx: Vec<usize> = g.columns.iter().map(|(i, _)| *i).collect();
            plan_group(periodic, g.log_period, &idx, false)
        })
        .collect();
    if total(&dense) <= total(&groups) {
        groups = dense;
    }
    groups
}

fn sparse_fixed(gs: &[Group]) -> usize {
    if gs
        .iter()
        .flat_map(|g| &g.columns)
        .any(|(_, m)| matches!(m, Method::Sparse(_)))
    {
        SPARSE_FIXED
    } else {
        0
    }
}

fn group_cost(periodic: &[Vec<F>], g: &Group) -> usize {
    let table = g.table.map_or(0, |m| TABLE_FIXED + (m - 1) * TABLE_POWER);
    table
        + g.columns
            .iter()
            .map(|(i, method)| match method {
                Method::Constant(_) => 0,
                Method::Horner => horner_cost(trimmed(&periodic[*i]).len()),
                Method::Bsgs => bsgs_cost(trimmed(&periodic[*i]).len(), g.table.unwrap()),
                Method::Sparse(t) => sparse_cost(t.len()),
            })
            .sum::<usize>()
}

/// A column's index, trimmed interpolant and sparse terms.
type Candidate = (usize, Vec<F>, Vec<(usize, F)>);

fn plan_group(periodic: &[Vec<F>], log_period: usize, idx: &[usize], allow_sparse: bool) -> Group {
    let cols: Vec<Candidate> = idx
        .iter()
        .map(|&i| (i, trimmed(&periodic[i]), sparse_terms(&periodic[i])))
        .collect();
    let max_n = cols.iter().map(|(_, c, _)| c.len()).max().unwrap_or(1);
    let mut best: Option<(usize, Group)> = None;
    let mut m = 1;
    loop {
        let mut cost = 0;
        let mut uses_table = false;
        let columns: Vec<(usize, Method)> = cols
            .iter()
            .map(|(i, c, s)| {
                if c.len() == 1 {
                    return (*i, Method::Constant(c[0].as_canonical_u32()));
                }
                let b = bsgs_cost(c.len(), m);
                let h = horner_cost(c.len());
                if allow_sparse && sparse_cost(s.len()) < b.min(h) {
                    cost += sparse_cost(s.len());
                    (*i, Method::Sparse(s.clone()))
                } else if h <= b {
                    cost += h;
                    (*i, Method::Horner)
                } else {
                    cost += b;
                    uses_table = true;
                    (*i, Method::Bsgs)
                }
            })
            .collect();
        if uses_table {
            cost += TABLE_FIXED + (m - 1) * TABLE_POWER;
        }
        let g = Group {
            log_period,
            table: uses_table.then_some(m),
            columns,
        };
        if best.as_ref().is_none_or(|(c, _)| cost < *c) {
            best = Some((cost, g));
        }
        if m >= max_n {
            break;
        }
        m *= 2;
    }
    best.expect("at least one candidate").1
}

/// The statement binding `EF5[] memory per` to every used periodic column at zeta, and the private
/// `_periodic` function it calls (empty without periodic columns).
///
/// The evaluation lives in its own function because legacy solc allocates memory for a function's
/// struct locals on entry: in `_evalConstraints` that would precede the large-mode `_scratch` claim.
/// `KoalaBear5`/`BasePolyEval` are called explicitly so the block compiles under any `using` directive.
pub fn emit(periodic: &[Vec<F>], used: &[bool], log_trace_height: usize) -> (String, String) {
    if periodic.is_empty() {
        return ("        EF5[] memory per;\n".to_string(), String::new());
    }
    let mut code = String::new();
    let _ = writeln!(code);
    let _ = writeln!(
        code,
        "    /// @dev The periodic columns at zeta (unused ones stay zero)."
    );
    let _ = writeln!(
        code,
        "    function _periodic(ConstraintInputs memory io) private pure returns (EF5[] memory per) {{"
    );
    let _ = writeln!(code, "        per = new EF5[]({});", periodic.len());
    let groups = plan(periodic, used);
    let y = |g: &Group| format!("io.zetaPow2[{}]", log_trace_height - g.log_period);
    for g in &groups {
        for (i, m) in &g.columns {
            match m {
                Method::Constant(c) if *c != 0 => {
                    let _ = writeln!(code, "        per[{i}] = EF5.wrap({});", lit(*c));
                }
                Method::Horner => {
                    let packed: Vec<u8> = trimmed(&periodic[*i])
                        .iter()
                        .flat_map(|c| c.as_canonical_u32().to_be_bytes())
                        .collect();
                    let _ = writeln!(
                        code,
                        "        per[{i}] = BasePolyEval.horner({}, hex\"{}\");",
                        y(g),
                        hex(&packed)
                    );
                }
                _ => {}
            }
        }
        let Some(m) = g.table else { continue };
        let period = 1usize << g.log_period;
        let _ = writeln!(code, "        {{");
        let _ = writeln!(
            code,
            "            // Period {period} at zeta^(N / {period}): baby-step giant-step over {m} shared powers."
        );
        let _ = writeln!(
            code,
            "            BasePolyEval.Powers memory t = BasePolyEval.powers({}, {m});",
            y(g)
        );
        for (i, method) in &g.columns {
            if *method == Method::Bsgs {
                let packed: Vec<u8> = trimmed(&periodic[*i])
                    .iter()
                    .flat_map(|c| c.as_canonical_u32().to_be_bytes())
                    .collect();
                let _ = writeln!(
                    code,
                    "            per[{i}] = BasePolyEval.eval(t, hex\"{}\");",
                    hex(&packed)
                );
            }
        }
        let _ = writeln!(code, "        }}");
    }
    // Sparse columns: one batch inversion over every distinct `y - w^k`.
    let mut points: Vec<(usize, usize)> = Vec::new();
    let mut sparse: Vec<(usize, Vec<(usize, F)>)> = Vec::new();
    for g in &groups {
        for (i, m) in &g.columns {
            if let Method::Sparse(terms) = m {
                let mut packed = Vec::new();
                for &(k, e) in terms {
                    let at = match points.iter().position(|&q| q == (g.log_period, k)) {
                        Some(at) => at,
                        None => {
                            points.push((g.log_period, k));
                            points.len() - 1
                        }
                    };
                    packed.push((at, e));
                }
                sparse.push((*i, packed));
            }
        }
    }
    if !sparse.is_empty() {
        let _ = writeln!(code, "        {{");
        let _ = writeln!(
            code,
            "            // Sparse columns: (y^p - 1) * sum_k v_k w^k / (p (y - w^k)) over their nonzero rows."
        );
        let _ = writeln!(
            code,
            "            EF5[] memory inv = new EF5[]({});",
            points.len()
        );
        for (at, &(log_p, k)) in points.iter().enumerate() {
            let w = F::two_adic_generator(log_p).exp_u64(k as u64);
            let _ = writeln!(
                code,
                "            inv[{at}] = KoalaBear5.subBase(io.zetaPow2[{}], {});",
                log_trace_height - log_p,
                lit(w.as_canonical_u32())
            );
        }
        let _ = writeln!(code, "            KoalaBear5.batchInv(inv);");
        let _ = writeln!(
            code,
            "            EF5 zH = KoalaBear5.subBase(io.zetaPow2[{log_trace_height}], 1);"
        );
        for (i, terms) in &sparse {
            let packed: Vec<u8> = terms
                .iter()
                .flat_map(|&(at, e)| {
                    let mut b = (at as u16).to_be_bytes().to_vec();
                    b.extend_from_slice(&e.as_canonical_u32().to_be_bytes());
                    b
                })
                .collect();
            let _ = writeln!(
                code,
                "            per[{i}] = KoalaBear5.mul(BasePolyEval.sparse(inv, hex\"{}\"), zH);",
                hex(&packed)
            );
        }
        let _ = writeln!(code, "        }}");
    }
    let _ = writeln!(code, "    }}");
    // Coefficient strings run past forge fmt's line limit; leave them as generated.
    if code.lines().any(|l| l.len() > 120) {
        code = format!("\n    // forgefmt: disable-start{code}    // forgefmt: disable-end\n");
    }
    (
        "        EF5[] memory per = _periodic(io);\n".to_string(),
        code,
    )
}

/// Whether the emitted block calls `BasePolyEval`.
pub fn uses_library(periodic: &[Vec<F>], used: &[bool]) -> bool {
    plan(periodic, used).iter().any(|g| {
        g.columns
            .iter()
            .any(|(_, m)| !matches!(m, Method::Constant(_)))
    })
}

/// Rust mirror of the emitted evaluation of column `col` (for tests): `zeta_n = zeta^N`.
pub fn eval(col: &[F], method: &Method, table: Option<usize>, y: EF, zeta_n: EF) -> EF {
    match method {
        Method::Constant(c) => EF::from(F::from_u32(*c)),
        Method::Horner => trimmed(col)
            .iter()
            .rev()
            .fold(EF::ZERO, |acc, &ci| acc * y + ci),
        Method::Bsgs => {
            let c = trimmed(col);
            let m = table.expect("table");
            let ym = y.exp_u64(m as u64);
            c.chunks(m).rev().fold(EF::ZERO, |acc, block| {
                acc * ym
                    + block
                        .iter()
                        .enumerate()
                        .map(|(i, &ci)| y.exp_u64(i as u64) * ci)
                        .sum::<EF>()
            })
        }
        Method::Sparse(terms) => {
            let p = col.len();
            let w = F::two_adic_generator(p.trailing_zeros() as usize);
            terms
                .iter()
                .map(|&(k, e)| (y - EF::from(w.exp_u64(k as u64))).inverse() * e)
                .sum::<EF>()
                * (zeta_n - EF::ONE)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codegen::eval_periodic;
    use p3_field::BasedVectorSpace;
    use rand::rngs::StdRng as SmallRng;
    use rand::{RngExt, SeedableRng};

    fn rand_ef(rng: &mut SmallRng) -> EF {
        EF::from_basis_coefficients_fn(|_| F::from_u32(rng.random_range(0..F::ORDER_U32)))
    }

    /// Every method the planner picks reproduces Horner's rule over the interpolant.
    #[test]
    fn planned_methods_match_horner() {
        let mut rng = SmallRng::seed_from_u64(3);
        let log_n = 12;
        let mut cols: Vec<Vec<F>> = Vec::new();
        for log_p in [1usize, 2, 3, 6, 8] {
            let p = 1 << log_p;
            // dense, one-hot, two-hot, constant, zero
            cols.push(
                (0..p)
                    .map(|_| F::from_u32(rng.random_range(0..1 << 30)))
                    .collect(),
            );
            let mut one = vec![F::ZERO; p];
            one[p - 1] = F::ONE;
            cols.push(one);
            let mut two = vec![F::ZERO; p];
            two[1] = F::from_u32(5);
            two[p / 2] = F::from_u32(7);
            cols.push(two);
            cols.push(vec![F::from_u32(9); p]);
            cols.push(vec![F::ZERO; p]);
        }
        let used = vec![true; cols.len()];
        let groups = plan(&cols, &used);
        assert!(
            groups
                .iter()
                .flat_map(|g| &g.columns)
                .any(|(_, m)| matches!(m, Method::Sparse(_)))
        );
        assert!(
            groups
                .iter()
                .flat_map(|g| &g.columns)
                .any(|(_, m)| *m == Method::Bsgs)
        );
        assert!(
            groups
                .iter()
                .flat_map(|g| &g.columns)
                .any(|(_, m)| *m == Method::Horner)
        );
        for _ in 0..4 {
            let zeta = rand_ef(&mut rng);
            let zeta_n = zeta.exp_power_of_2(log_n);
            for g in &groups {
                let y = zeta.exp_power_of_2(log_n - g.log_period);
                for (i, m) in &g.columns {
                    let want = eval_periodic(&periodic_coefficients(&cols[*i]), y);
                    assert_eq!(
                        eval(&cols[*i], m, g.table, y, zeta_n),
                        want,
                        "column {i} {m:?}"
                    );
                }
            }
        }
        let sol = emit(&cols, &used, log_n).1;
        assert!(sol.contains("KoalaBear5.batchInv(inv);"));
        assert!(sol.contains("BasePolyEval.powers(io.zetaPow2[4]"));
    }

    #[test]
    fn unused_columns_are_not_evaluated() {
        let cols = vec![vec![F::ONE, F::TWO], vec![F::TWO, F::ONE]];
        let sol = emit(&cols, &[false, true], 3).1;
        assert!(!sol.contains("per[0]"));
        assert!(sol.contains("per[1]"));
    }
}
