#!/usr/bin/env python3
"""Periodic columns in monad-pq-stark's Solidity codegen, for AIRs with many of them.

    python3 -I patch_codegen.py PROVER_DIR

- A one-hot column of period N (a row selector) is evaluated in closed form,
  `L_i(zeta) = g^i (zeta^N - 1) / (N (zeta - g^i))`, one inversion, instead of Horner over N
  coefficients (N extension multiplications).
- Columns of a shorter period share the powers `y, y^2, ..` of `y = zeta^(N / period)`; each column
  is then a base-field combination of them (`mulBase` per nonzero coefficient, no extension
  multiplication).
The values are those of `periodic_coefficients` / `eval_periodic`, which the prover's own check of
the generated DAG keeps using.
"""
import sys

p = sys.argv[1] + "/src/bin/monad-pq-stark/codegen.rs"
s = open(p).read()
if "one-hot at row" in s:
    print("already patched")
    sys.exit(0)

start = s.index("    let mut periodic_code = String::new();\n    for (idx, col) in p.periodic.iter().enumerate() {")
end = s.index("    let mut fold = String::new();", start)
new = r'''    let mut periodic_code = String::new();
    let mut powers_done = std::collections::HashSet::new();
    for (idx, col) in p.periodic.iter().enumerate() {
        if !periodic_used[idx] {
            continue;
        }
        let n_rows = 1usize << p.log_trace_height;
        let ones: Vec<usize> = (0..col.len()).filter(|&i| col[i] != F::ZERO).collect();
        if col.len() == n_rows && n_rows > 1 && ones.len() == 1 && col[ones[0]] == F::ONE {
            let row = ones[0];
            let gi = F::two_adic_generator(p.log_trace_height).exp_u64(row as u64);
            let scale = gi * F::from_u32(n_rows as u32).inverse();
            let _ = writeln!(
                periodic_code,
                "        // Periodic column {idx}: one-hot at row {row} of N, g^i (zeta^N - 1) / (N (zeta - g^i))."
            );
            let _ = writeln!(
                periodic_code,
                "        EF5 per{idx} = io.zetaPow2[{}].subBase(1).mul(io.zetaPow2[0].subBase({}).inv()).mulBase({});",
                p.log_trace_height,
                lit(gi.as_canonical_u32()),
                lit(scale.as_canonical_u32())
            );
            continue;
        }
        let coeffs = periodic_coefficients(col);
        let log_period = col.len().trailing_zeros() as usize;
        if coeffs.len() > 1 && powers_done.insert(log_period) {
            let _ = writeln!(
                periodic_code,
                "        // Powers of zeta^(N / {}) shared by the period-{} columns.",
                col.len(),
                col.len()
            );
            let _ = writeln!(periodic_code, "        EF5 yp{log_period}_1 = io.zetaPow2[{}];", p.log_trace_height - log_period);
            for e in 2..coeffs.len() {
                let _ = writeln!(periodic_code, "        EF5 yp{log_period}_{e} = yp{log_period}_{}.mul(yp{log_period}_1);", e - 1);
            }
        }
        let _ = writeln!(periodic_code, "        // Periodic column {idx} (period {}).", col.len());
        let mut terms = vec![format!("EF5.wrap({})", lit(coeffs[0].as_canonical_u32()))];
        for (e, c) in coeffs.iter().enumerate().skip(1) {
            if *c != F::ZERO {
                terms.push(format!("yp{log_period}_{e}.mulBase({})", lit(c.as_canonical_u32())));
            }
        }
        let mut expr = terms[0].clone();
        for t in &terms[1..] {
            expr = format!("{expr}.add({t})");
        }
        let _ = writeln!(periodic_code, "        EF5 per{idx} = {expr};");
    }

'''
s = s[:start] + new + s[end:]
open(p, "w").write(s)
print("patched codegen: closed-form one-hot and shared-power periodic columns")
