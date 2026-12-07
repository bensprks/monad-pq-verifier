#!/usr/bin/env python3
"""Price a Flock verifier for the withdrawal on Monad from operation counts. An estimate.

  python3 price.py [--out results/estimate.json] [--markdown]

Inputs:
- results/flock_counts.json: gate counts and WHIR schedule of experiment 04's Flock circuits
  (flock_counts/, which builds them with experiment 04's own code).
- results/kernels.json: this experiment's measured multiplication kernels.
- experiments/02-field-kernels/results/kernels.json: GF(2^128) addition and the Keccak Merkle step.
- experiments/04-keccak-circuit/results/summary.json: the proof's size in bytes.

Operation counts follow Plonky3 0d80373's verifier, which experiment 04 runs:
- lincheck (flock/src/lincheck/verifier.rs:79-88): two tables of 2^(k-6) * 64 entries (`eq_inner`,
  `columns`), each 2^(k-6) multiplications for the equality table plus one per entry for the
  Lagrange product; then `walk_rows` (flock/src/circuit/mod.rs:258) calls
  `form += eq_inner[row] * (a + alpha * b)` once per committed row (2 multiplications, 2 additions)
  and adds two wire values per XOR gate.
- zerocheck (flock/src/zerocheck/verifier.rs): the skip round's interpolation over 64 points and
  3 multiplications per remaining round.
- the binary WHIR opening (whir/src/pcs/verifier/mod.rs, binary-pcs/src/whir/domain.rs): per query
  of round 0 a Merkle path and a 2^f-entry base-field row folded at f challenges (2^(f-1) mixed and
  2^(f-1) - 1 extension products); per final query the same over 2^f' extension entries; query
  points have base-field coordinates (one GF(2^64) squaring per coordinate); the constraint is one
  equality product per query and OOD point at the final point; one product per sumcheck round.
  The bit ring switch's closing weight and the transcript's own Keccak calls are not counted, so
  the opening's figure is a lower bound.

Every multiplication is priced at a measured kernel; additions at experiment 02's measured GF(2^128)
addition (one XOR with both operands on the stack), the cheapest any addition can be.
"""

from __future__ import annotations

import argparse
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
EXP02 = os.path.join(ROOT, "experiments", "02-field-kernels", "results", "kernels.json")
EXP04 = os.path.join(ROOT, "experiments", "04-keccak-circuit", "results", "summary.json")

SKIP = 6                 # flock/src/skip.rs: K_SKIP, SKIP_SIZE = 64
TX_BASE = 21_000
TARGET = 8_850_000       # docs/charter.md: whole withdrawal transaction
TX_CAP = 30_000_000      # experiment 01: Monad's per-transaction gas cap
KECCAK_BASE, KECCAK_WORD = 30, 6      # experiment 01: KECCAK256 30 + 6 per word
COPY_BASE, COPY_WORD = 3, 3           # experiment 01: CALLDATACOPY / CODECOPY 3 + 3 per word


def load(path):
    with open(path) as fh:
        return json.load(fh)


def best(kern, field, name):
    """(gas per op, config) of the cheaper compiler configuration."""
    cfgs = kern["fields"][field]
    return min((v["per_op_gas"][name], cfg) for cfg, v in cfgs.items())


def leaf_gas(nbytes):
    words = -(-nbytes // 32)
    return KECCAK_BASE + KECCAK_WORD * words + COPY_BASE + COPY_WORD * words


def lincheck_ops(c, tables=True):
    """Multiplications and additions of the lincheck's terminal identity."""
    g = c["gates_per_instance"]
    inner = c["k_log"] - SKIP
    rows = c["rows_per_instance"] - 1           # the constant's slot is not a gate
    xor = g.get("xor", g.get("xor_one_permutation_exp04_builder"))
    table = (2**inner - 1) + 2**(inner + SKIP)  # eq over the inner point, then times 64 Lagrange weights
    mults = 2 * rows + (2 * table if tables else 0)
    return {"rows": rows, "xor_gates": xor, "table_entries": 2**(inner + SKIP),
            "ext_mults": mults, "additions": xor + 2 * rows}


def zerocheck_ops(c):
    rounds = c["log_n"] - SKIP
    return {"ext_mults": 3 * 2**SKIP + 3 * rounds + 1}


def whir_ops(c):
    s = c["soundness"]["pcs"]
    r0 = s["rounds"][0]
    f0, q0 = r0["folding_factor"], r0["num_queries"]
    v0 = r0["num_variables"]
    depth0 = (r0["domain_size"] >> f0).bit_length() - 1
    f1 = s["folding_schedule"][1]
    q1 = s["terminal"]["num_queries"]
    final_vars = s["final_sumcheck_rounds"]
    # The folded domain after round 0: num_variables plus the next round's log inverse rate.
    depth1 = v0 + r0["log_inv_rate_next"] - f1
    sumcheck_rounds = f0 + f1 + final_vars
    ood = r0["ood_samples"]
    ext = (q0 * (2**(f0 - 1) - 1)          # round-0 row folds past the first layer
           + q1 * (2**f1 - 1)              # final-round row folds
           + (q0 + ood) * (v0 - 1 + 2)     # equality products at the final point, plus batching
           + 2 * sumcheck_rounds           # sumcheck round checks
           + (2**final_vars - 1) + 1)      # final polynomial at the final point, the last check
    mixed = (q0 * 2**(f0 - 1)              # round-0 first fold layer: base row times extension challenge
             + q1 * (2**final_vars - 1)    # final STIR check: the final polynomial at base-field points
             + q0 * (v0 - 1) + q1 * (final_vars - 1))   # query coordinates: GF(2^64) squarings, priced as mixed
    merkle = q0 * depth0 + q1 * depth1
    leaves = {"round0": (q0, 2**f0 * 8), "final": (q1, 2**f1 * 24)}
    return {"ext_mults": ext, "mixed_mults": mixed, "merkle_steps": merkle,
            "merkle_depths": [depth0, depth1], "queries": [q0, q1], "leaves": leaves}


def gas_total(ops, price):
    g = ops.get("ext_mults", 0) * price["ext"] + ops.get("mixed_mults", 0) * price["mixed"]
    g += ops.get("additions", 0) * price["add"]
    g += ops.get("merkle_steps", 0) * price["merkle2"]
    for n, b in ops.get("leaves", {}).values():
        g += n * leaf_gas(b)
    return g


def price_config(c, price, proof_bytes, exact_tables=True):
    lin = lincheck_ops(c, tables=exact_tables)
    zc = zerocheck_ops(c)
    pcs = whir_ops(c)
    parts = {"lincheck": gas_total(lin, price), "zerocheck": gas_total(zc, price), "pcs": gas_total(pcs, price)}
    execution = sum(parts.values())
    intrinsic = TX_BASE + 16 * proof_bytes          # every proof byte taken as nonzero
    floor = TX_BASE + 40 * proof_bytes
    total = max(floor, intrinsic + execution)
    return {"ops": {"lincheck": lin, "zerocheck": zc, "pcs": pcs}, "gas": parts,
            "execution_gas": execution, "transaction_gas": total}


def kernel_table(kern):
    """Markdown rows: gas per multiplication (cheaper configuration), setup both ways, break-even.

    Break-even is the number of multiplications after which a design with a one-time table beats
    the cheapest design of the same field that needs no setup (kron, or c4 whose table is rebuilt
    inside every multiplication)."""
    lines = ["| Field | Design | Gas per multiplication | Setup, generated | Setup, copied | Break-even (generated / copied) |",
             "|---|---|--:|--:|--:|--:|"]
    out = {}
    for field in ("gf128", "gf192", "tower192"):
        cfgs = kern["fields"][field]
        names = [n for n in next(iter(cfgs.values()))["per_op_gas"] if n != "reduce"]
        gas = {n: best(kern, field, n) for n in names}
        free = min(gas[n][0] for n in names if n in ("kron", "c4"))
        for n in names:
            g, cfg = gas[n]
            setup = cfgs[cfg]["setup_gas"].get(n, {})
            gen = setup.get("gen")
            copy = setup.get("codecopy", setup.get("extcodecopy"))
            how = "CODECOPY" if "codecopy" in setup else "EXTCODECOPY" if "extcodecopy" in setup else ""

            def be(s):
                if s is None:
                    return "–"
                return "never" if g >= free else f"{-(-s // (free - g)):,.0f}"
            out.setdefault(field, {})[n] = {"gas": g, "config": cfg, "setup_gen": gen, "setup_copy": copy,
                                            "copy_by": how or None}
            lines.append(f"| {field} | {n} | {g:,.1f} | {'–' if gen is None else f'{gen:,}'} | "
                         f"{'–' if copy is None else f'{copy:,} ({how})'} | "
                         f"{'–' if gen is None else be(gen) + ' / ' + be(copy)} |")
        if "reduce" in next(iter(cfgs.values()))["per_op_gas"]:
            g, cfg = best(kern, field, "reduce")
            out[field]["reduce"] = {"gas": g, "config": cfg}
            lines.append(f"| {field} | reduction alone | {g:,.1f} | – | – | – |")
    return lines, out


def threshold(fixed_gas, mults, budget):
    """Largest per-multiplication price that keeps the transaction within budget, or None."""
    room = budget - fixed_gas
    return None if room <= 0 else room / mults


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=os.path.join(HERE, "results", "estimate.json"))
    ap.add_argument("--markdown", action="store_true", help="print the README's tables")
    args = ap.parse_args(argv)
    counts = load(os.path.join(HERE, "results", "flock_counts.json"))["configurations"]
    kern = load(os.path.join(HERE, "results", "kernels.json"))
    e02 = load(EXP02)["fields"]
    e04 = {(r["id"], r["n"]): r for r in load(EXP04)}

    ext, ext_cfg = best(kern, "tower192", "kron")
    mixed, mixed_cfg = best(kern, "tower192", "mul_base")
    c8f, _ = best(kern, "gf192", "c8f")
    add = e02["gf2_128"]["per_op_gas"]["add"]
    merkle2 = e02["merkle"]["per_op_gas"]["merkle2"]
    measured = {"ext": ext, "mixed": mixed, "add": add, "merkle2": merkle2}
    prices = {
        "measured_tower": measured,
        # Every product at the cheapest GF(2^192) figure measured here, which holds only for a fixed
        # operand in the pentanomial basis: optimistic for Flock's tower field.
        "optimistic_c8f": {**measured, "ext": c8f, "mixed": c8f},
        "free_multiplication": {**measured, "ext": 0, "mixed": 0},
    }

    def chain(n, rate=3):
        return next(c for c in counts if c["variant"] == "chain" and c["n"] == n
                    and c["profile"] == 128 and c["log_inv_rate"] == rate)

    out = {"source_prices": {
        "ext_mult": {"gas": ext, "kernel": "tower192 kron", "config": ext_cfg},
        "mixed_mult": {"gas": mixed, "kernel": "tower192 mul_base", "config": mixed_cfg},
        "gf192_c8f": c8f,
        "addition": {"gas": add, "source": "experiments/02-field-kernels/results/kernels.json gf2_128 add"},
        "merkle2": {"gas": merkle2, "source": "experiments/02-field-kernels/results/kernels.json merkle merkle2"},
    }, "budgets": {"withdrawal_target": TARGET, "tx_cap": TX_CAP}, "configurations": {}}

    batch = next(c for c in counts if c["variant"] == "batch" and c["n"] == 20)
    rows = []
    # The chain is the withdrawal statement (C1-C5). The batch is upstream's layout of independent
    # permutations (C1 only), shown for scale; its XOR count is experiment 04's permutation's.
    for key, c, pid in [("chain-n20-r8", chain(20), "flock-chain-r8"), ("chain-n16-r8", chain(16), "flock-chain-r8"),
                        ("chain-n64-r8", chain(64), "flock-chain-r8"), ("batch-n20-r8", batch, "flock-batch-r8")]:
        rec = e04.get((pid, c["n"]))
        proof_bytes = rec["proof_bytes"][0] if rec else None
        entry = {"n": c["n"], "proof_bytes": proof_bytes, "as_built": {}, "lower_bound": {}}
        pb = proof_bytes or 0
        for label, pr in prices.items():
            entry["as_built"][label] = price_config(c, pr, pb, exact_tables=True)
            entry["lower_bound"][label] = price_config(c, pr, pb, exact_tables=False)
        # Precompile thresholds: everything but the products is fixed.
        ab = entry["as_built"]["free_multiplication"]
        lin = ab["ops"]["lincheck"]
        mults = (lin["ext_mults"] + ab["ops"]["zerocheck"]["ext_mults"]
                 + ab["ops"]["pcs"]["ext_mults"] + ab["ops"]["pcs"]["mixed_mults"])
        fixed = TX_BASE + 16 * pb + ab["execution_gas"]
        lb = entry["lower_bound"]["free_multiplication"]
        lb_mults = lb["ops"]["lincheck"]["ext_mults"]
        fixed_lb = TX_BASE + 16 * pb + lb["gas"]["lincheck"]
        entry["precompile_price_needed"] = {
            "as_built": {"mults": mults, "non_multiplication_gas": fixed,
                         "target": threshold(fixed, mults, TARGET), "tx_cap": threshold(fixed, mults, TX_CAP)},
            "lincheck_rows_only": {"mults": lb_mults, "non_multiplication_gas": fixed_lb,
                                   "target": threshold(fixed_lb, lb_mults, TARGET),
                                   "tx_cap": threshold(fixed_lb, lb_mults, TX_CAP)},
        }
        # The binary WHIR opening alone: what any binary-field system with this commitment pays.
        pcs_ops = ab["ops"]["pcs"]
        pcs_gas = {label: gas_total(pcs_ops, pr) for label, pr in prices.items()}
        pcs_mults = pcs_ops["ext_mults"] + pcs_ops["mixed_mults"]
        pcs_fixed = TX_BASE + 16 * pb + pcs_gas["free_multiplication"]
        entry["pcs_only"] = {"ops": pcs_ops, "execution_gas": pcs_gas,
                             "transaction_gas_measured": TX_BASE + 16 * pb + pcs_gas["measured_tower"],
                             "precompile_price_needed": {"mults": pcs_mults, "non_multiplication_gas": pcs_fixed,
                                                         "target": threshold(pcs_fixed, pcs_mults, TARGET)}}
        out["configurations"][key] = entry
        rows.append((key, entry))

    klines, out["kernels"] = kernel_table(kern)
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w") as fh:
        json.dump(out, fh, indent=1)
        fh.write("\n")

    if args.markdown:
        print("\n".join(klines))
        print()
        def m(v):
            return f"{v / 1e6:,.1f}M" if v < 1e9 else f"{v / 1e9:,.2f}B"
        print("| Configuration | Products | Additions | Execution gas (measured tower kernels) "
              "| Execution gas (every product at 835) | Execution gas (free products) |")
        print("|---|--:|--:|--:|--:|--:|")
        for key, e in rows:
            for mode in ("as_built", "lower_bound"):
                d = e[mode]
                ops = d["measured_tower"]["ops"]
                prod = (ops["lincheck"]["ext_mults"] + ops["zerocheck"]["ext_mults"]
                        + ops["pcs"]["ext_mults"] + ops["pcs"]["mixed_mults"])
                print(f"| {key} {mode} | {prod:,} | {ops['lincheck']['additions']:,} | "
                      f"{m(d['measured_tower']['execution_gas'])} | {m(d['optimistic_c8f']['execution_gas'])} | "
                      f"{m(d['free_multiplication']['execution_gas'])} |")
        print()
        for key, e in rows:
            print(key, json.dumps(e["precompile_price_needed"]), json.dumps(e["pcs_only"]["precompile_price_needed"]),
                  "pcs-only measured tx gas", e["pcs_only"]["transaction_gas_measured"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
