#!/usr/bin/env python3
"""Reduce the raw sweep to two summaries, and print the README's tables.

results/plonky3.json, Plonky3's protocol, one row per field, witness size, rate, profile and mask
setting (ell_zk 3 and 4 at every mask rate, and Plonky3's default ell_zk 16 at 1/32):
- measured: plain and hiding calldata (the fixed-width encoding of the workload: 32-byte root,
  then every field element and digest byte);
- Plonky3's own hiding analysis: the base case's list size, combination and spot-check rounds,
  and its classification of the earlier rounds.

results/paper.json, the protocol with one mask code, one row per schedule and mask rate:
- Theorem 10.2 of ePrint 2026/391 (`bounds.py`) on Plonky3's schedule as is and as retuned;
- an estimate of that protocol's calldata, by adjusting Plonky3's measured ell_zk 3 proof section
  by section (`paper_size`).

The tables add an upper bound on the calldata floor Monad charges at least, 21,000 + 10 per zero
byte + 40 per non-zero byte, pricing every byte as non-zero. `onchain.py` measures the floor on
Monad for the headline configurations.

KoalaBear^6 and P191 have no Plonky3 implementation. They are projected from the KoalaBear^8
and Goldilocks^3 rows: the same schedules and proofs, re-priced at their element widths and
analysed at their field sizes. Each projected row says so in `projected_from`.

    python3 -I scripts/analyse.py [--raw results/raw/sweep.jsonl] [--results results]
    python3 -I scripts/analyse.py --tables
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bounds  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Bytes per base-field element, per extension element, and the floor of log2 |EF| that the
# soundness terms use (Plonky3: EF::order().bits() - 1).
FIELDS = {
    "kb5": {"base": 4, "ext": 20, "field_bits": 154, "salt": 5},
    "kb8": {"base": 4, "ext": 32, "field_bits": 247, "salt": 5},
    "gl3": {"base": 8, "ext": 24, "field_bits": 191, "salt": 2},
}
# Projections: (source field, bytes per base element, per extension element, log2|F| floor,
# salt elements). KoalaBear^6 = KoalaBear[X]/(X^6 - X - 18), |F| = p^6 ~ 2^185.9 (experiment 02).
# P191 = 2^191 - 193*2^96 + 1 is a prime field (experiment 02): no extension, one 24-byte element
# per value, and one element of salt carries 191 bits.
PROJECTIONS = {
    "kb6": {"from": "kb8", "base": 4, "ext": 24, "field_bits": 185, "salt": 5},
    "p191": {"from": "gl3", "base": 24, "ext": 24, "field_bits": 190, "salt": 1},
}
ROOT = 32
FLOOR_BASE, FLOOR_ZERO, FLOOR_NONZERO = 21_000, 10, 40


def siblings(depth: int, queries: int) -> float:
    """Expected digests in a pruned Merkle multiproof: `queries` uniform leaves of 2^depth."""
    return sum(2**a * ((1 - 2.0**-a) ** queries - (1 - 2.0 ** (1 - a)) ** queries) for a in range(1, depth + 1))


def census_bytes(census: list[dict], w: dict) -> int:
    size = {"base": w["base"], "ext": w["ext"], "digest_bytes": 1}
    return sum(c["count"] * size[c["kind"]] for c in census)


def census_count(census: list[dict], path: str) -> int:
    return sum(c["count"] for c in census if c["path"] == path)


def reprice(census: list[dict], src: dict, dst: dict) -> list[dict]:
    """The same proof in another field: salts take dst's salt length, everything else one-for-one."""
    out = []
    for c in census:
        c = dict(c)
        if c["kind"] == "base" and c["path"].endswith(".proof"):  # Merkle salts
            c["count"] = c["count"] // src["salt"] * dst["salt"]
        out.append(c)
    return out


def trees(groups: list[tuple[int, int]], t: int, w: dict) -> float:
    """Bytes of t openings in each (domain, width) tree: siblings, salts and rows."""
    return sum(siblings(int(math.log2(d)), t) * 32 + t * w["salt"] * w["base"] + t * width * w["ext"] for d, width in groups)


def paper_size(row: dict, hiding: dict, measured: int, w: dict, tuned: dict) -> int:
    """Calldata of the one-mask-code protocol, from the measured hiding proof.

    Section by section, what the protocol of Theorem 10.2 sends instead of what Plonky3 sends:
    - sumcheck round polynomials of degree below the mask code's message length;
    - every mask's message at that length in the base case (randomness unchanged);
    - every mask oracle at the one mask code's domain, and the base case's fresh masks as one
      oracle rather than one per group (Construction 7.2 sends them as one oracle);
    - the retuned OOD answers and queries.
    Both Plonky3's and the paper's mask trees are modelled the same way (`trees`), so only the
    difference is added to the measurement.
    """
    zk = hiding["zk"]
    t = zk["mask_queries"]
    folds = row["schedule"]["folding_schedule"]
    rounds = row["schedule"]["rounds"]
    groups = [(g["shape"]["domain_size"], g["width"]) for g in zk["mask_groups"]]
    n_masks = sum(width for _, width in groups)
    msg, _, dom = (tuned["mask_code"][k] for k in ("message_len", "randomness_len", "domain_size"))
    census = hiding["census"]

    rounds_coeffs = census_count(census, "sumchecks.round_coefficients")
    delta = (sum(folds) * (msg - 1) - rounds_coeffs) * w["ext"]
    delta += (n_masks * msg - census_count(census, "base_case.blinded_masks.message")) * w["ext"]
    plonky3 = 2 * trees(groups, t, w) + 32 * len(groups)
    paper = trees([(dom, width) for _, width in groups], t, w) + trees([(dom, n_masks)], t, w) + 32
    delta += paper - plonky3
    for j, rd in enumerate(rounds):
        delta += (tuned["ood_samples"][j] - rd["ood_samples"]) * w["ext"]
        extra = tuned["queries"][j] - rd["num_queries"]
        if extra > 0:
            lanes = 1 << folds[j]
            depth = row["k"] - folds[0] + row["lir"] if j == 0 else rounds[j - 1]["num_variables"] - folds[j] + rounds[j - 1]["log_inv_rate"]
            per_row = lanes * (w["base"] if j == 0 else w["ext"]) + w["salt"] * w["base"]
            delta += extra * per_row + (siblings(depth, tuned["queries"][j]) - siblings(depth, rd["num_queries"])) * 32
    return round(measured + delta)


def floor_estimate(calldata: int) -> int:
    return FLOOR_BASE + FLOOR_NONZERO * calldata


def plonky3_records(row: dict) -> list[dict]:
    """Plonky3's protocol as measured, and its own report on the hiding base case."""
    out = []
    if not row.get("feasible"):
        return out
    w = FIELDS[row["field"]]
    plain = ROOT + census_bytes(row["plain"]["census"], w)
    for h in row["hiding"]:
        if not h.get("feasible"):
            continue
        hiding = ROOT + census_bytes(h["census"], w)
        assert hiding == ROOT + h["calldata_bytes"][0], "census must match the encoder"
        bc = h["base_case_report"]
        assert bc["field_order_log2_floor"] == w["field_bits"]
        groups = [(g["shape"]["domain_size"], g["width"]) for g in h["zk"]["mask_groups"]]
        size = {"base": w["base"], "ext": w["ext"], "digest_bytes": 1}
        out.append({
            "field": row["field"],
            "k": row["k"],
            "lir": row["lir"],
            "profile": row["profile"],
            "pow_budget": row["pow"],
            "ell_zk": h["ell_zk"],
            "mask_lir": h["mask_lir"],
            "mask_queries": h["zk"]["mask_queries"],
            "plain_calldata": plain,
            "hiding_calldata": hiding,
            # The base case's mask openings (old and fresh masks), measured and as `trees` models
            # them: the check on the model `paper_size` uses.
            "mask_openings_bytes": sum(c["count"] * size[c["kind"]] for c in h["census"] if c["path"].startswith("base_case.mask_openings.")),
            "mask_openings_model_bytes": round(2 * trees(groups, h["zk"]["mask_queries"], w)),
            "base_list_bits": r1(bc["gamma_round"]["product_list"]["log2_size"]),
            "base_combination_bits": r1(bc["gamma_round"]["combined"]["bits"]),
            "base_spot_checks_bits": r1(bc["query_round"]["before_pow"]["bits"]),
            "earlier_rounds": ",".join(sorted({r["hiding_reduction"]["classification"] for r in h["intermediate_reports"]})),
        })
    return out


def paper_records(row: dict, field: str, w: dict, projected_from: str | None) -> list[dict]:
    """Theorem 10.2 for the one-mask-code protocol on this row's schedule.

    That protocol has no ell_zk of Plonky3's kind, so each schedule and mask rate is analysed
    once, and Plonky3's ell_zk 3 proof of it is the base of the size estimate."""
    out = []
    if not row.get("feasible"):
        return out
    src = FIELDS[row["field"]]
    for h in row["hiding"]:
        if not h.get("feasible") or h["ell_zk"] != 3:
            continue
        census = reprice(h["census"], src, w) if projected_from else h["census"]
        base = ROOT + census_bytes(census, w)
        paper = bounds.paper_bound(row, h, w["field_bits"], row["profile"], row["pow"])
        code = paper["retuned"]["mask_code"]
        out.append({
            "field": field,
            "projected_from": projected_from,
            "k": row["k"],
            "lir": row["lir"],
            "profile": row["profile"],
            "mask_lir": h["mask_lir"],
            "mask_queries": h["zk"]["mask_queries"],
            "base_calldata": base,
            "scheduled_bits": r1(paper["scheduled"]["union_bound_bits"]),
            "scheduled_weakest": paper["scheduled"]["weakest_term"],
            "retuned_bits": r1(paper["retuned"]["union_bound_bits"]),
            "retuned_weakest": paper["retuned"]["weakest_term"],
            "retuned_max_pow_bits": paper["retuned"]["max_pow_bits"],
            "retuned_quantum_bits": r1(paper["retuned"]["quantum_bits"]),
            "retuned_ood_samples": paper["retuned"]["ood_samples"],
            "retuned_queries": paper["retuned"]["queries"],
            "mask_code": [code["message_len"], code["randomness_len"], code["domain_size"]],
            "estimated_calldata": paper_size(row, h, base, w, paper["retuned"]),
        })
    return out


def r1(x: float | None) -> float | None:
    return None if x is None else round(x, 1)


def write_summary(path: str, records: list[dict]) -> None:
    """One column list and one array per record, to keep the file small."""
    cols = list(records[0])
    with open(path, "w") as f:
        f.write('{"columns": ' + json.dumps(cols) + ',\n"rows": [\n')
        f.write(",\n".join(json.dumps([r[c] for c in cols], separators=(",", ":")) for r in records))
        f.write("\n]}\n")


def read_summary(path: str) -> list[dict]:
    with open(path) as f:
        data = json.load(f)
    return [dict(zip(data["columns"], row)) for row in data["rows"]]


NAMES = {"kb5": "KoalaBear⁵", "kb8": "KoalaBear⁸", "gl3": "Goldilocks³", "kb6": "KoalaBear⁶ †", "p191": "P191 †"}
ORDER = ["kb5", "kb6", "gl3", "p191", "kb8"]
MASK_RATES = [1, 2, 3, 4, 5, 6]
SIZES = (16, 18, 20, 22)


def kb(n: float) -> str:
    return f"{n / 1000:.0f} KB"


def header(first: list[str], cols: list[str]) -> None:
    print("| " + " | ".join(first + cols) + " |")
    print("|" + "---|" * len(first) + "---:|" * len(cols))


def tables(plonky3: list[dict], paper: list[dict]) -> None:
    """The README's tables, from results/plonky3.json and results/paper.json."""
    rates = [f"mask 1/{2**m}" for m in MASK_RATES]

    print("Calldata of Plonky3's hiding proof (ell_zk 3, smallest over initial rates) and of plain WHIR:\n")
    header(["Field", "Size", "Profile"], ["Plain"] + rates + ["Plonky3 default (16, 1/32)"])
    for f in ("kb5", "gl3", "kb8"):
        for k in SIZES:
            for p in (100, 128):
                rs = [r for r in plonky3 if (r["field"], r["k"], r["profile"]) == (f, k, p)]
                if not rs:
                    continue
                cells = []
                for ell, mr in [(3, m) for m in MASK_RATES] + [(16, 5)]:
                    c = [r["hiding_calldata"] for r in rs if r["ell_zk"] == ell and r["mask_lir"] == mr]
                    cells.append(kb(min(c)) if c else "—")
                plain = kb(min(r["plain_calldata"] for r in rs))
                print(f"| {NAMES[f]} | 2^{k} | {p} | {plain} | " + " | ".join(cells) + " |")

    print("\nPlonky3's base-case combination round, proven bits (range over sizes, rates and profiles; ell_zk 3):\n")
    header(["Field"], rates)
    for f in ("kb5", "gl3", "kb8"):
        cells = []
        for m in MASK_RATES:
            c = [r["base_combination_bits"] for r in plonky3 if r["field"] == f and r["ell_zk"] == 3 and r["mask_lir"] == m]
            lo, hi = (f"{min(c):.0f}", f"{max(c):.0f}") if c else ("—", "—")
            cells.append(lo if lo == hi else f"{lo}–{hi}")
        print(f"| {NAMES[f]} | " + " | ".join(cells) + " |")

    print("\nTheorem 10.2 with one mask code, retuned schedule: best union bound in bits (over sizes and rates):\n")
    header(["Field", "Profile"], rates)
    for f in ORDER:
        for p in (100, 128):
            cells = []
            for m in MASK_RATES:
                c = [r["retuned_bits"] for r in paper if r["field"] == f and r["profile"] == p and r["mask_lir"] == m]
                cells.append(f"{max(c):.1f}" if c else "—")
            print(f"| {NAMES[f]} | {p} | " + " | ".join(cells) + " |")

    print("\nSmallest one-mask-code proof reaching the profile under Theorem 10.2 (estimated calldata; floor gas at most):\n")
    header(["Field", "Profile"], [f"2^{k}" for k in SIZES])
    for f in ORDER:
        for p in (100, 128):
            cells = []
            for k in SIZES:
                c = [r for r in paper if (r["field"], r["k"], r["profile"]) == (f, k, p) and r["retuned_bits"] >= p]
                if not c:
                    cells.append("not reached")
                    continue
                b = min(c, key=lambda r: r["estimated_calldata"])
                gas = floor_estimate(b["estimated_calldata"])
                cells.append(f"{kb(b['estimated_calldata'])}, {gas / 1e6:.1f}M (rate 1/{2**b['lir']}, mask 1/{2**b['mask_lir']})")
            print(f"| {NAMES[f]} | {p} | " + " | ".join(cells) + " |")
    print("\n† Projected from the KoalaBear⁸ (KoalaBear⁶) and Goldilocks³ (P191) schedules and proofs.")


def kept(r: dict) -> bool:
    """plonky3.json keeps ell_zk 3 and 4 at every mask rate, and Plonky3's default (16, 1/32) for
    comparison. The raw sweep also has ell_zk 16 at every other mask rate."""
    return r["ell_zk"] in (3, 4) or (r["ell_zk"], r["mask_lir"]) == (16, 5)


def load(raw: str) -> list[dict]:
    with open(raw) as f:
        return [json.loads(line) for line in f if line.strip()]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--raw", default=os.path.join(HERE, "results", "raw", "sweep.jsonl"))
    ap.add_argument("--results", default=os.path.join(HERE, "results"))
    ap.add_argument("--tables", action="store_true", help="print the README tables from the summaries")
    a = ap.parse_args()
    p3_path = os.path.join(a.results, "plonky3.json")
    paper_path = os.path.join(a.results, "paper.json")
    if a.tables:
        tables(read_summary(p3_path), read_summary(paper_path))
        return 0
    plonky3, paper = [], []
    for row in load(a.raw):
        plonky3 += [r for r in plonky3_records(row) if kept(r)]
        paper += paper_records(row, row["field"], FIELDS[row["field"]], None)
        for name, p in PROJECTIONS.items():
            if p["from"] == row["field"]:
                paper += paper_records(row, name, p, row["field"])
    write_summary(p3_path, plonky3)
    write_summary(paper_path, paper)
    print(f"{len(plonky3)} records -> {p3_path}\n{len(paper)} records -> {paper_path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
