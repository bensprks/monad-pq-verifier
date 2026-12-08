#!/usr/bin/env python3
"""Print RESEARCH.md §14's tables from the model outputs (floor.jsonl, variants.jsonl, p2ref.jsonl,
k2p2.jsonl). Every figure is an estimate from model.py."""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name):
    path = os.path.join(HERE, name)
    return [json.loads(line) for line in open(path) if line.strip()] if os.path.exists(path) else []


def cell(r):
    return f"{r['proof_bytes'] / 1000:.1f} KB, {r['charged'] / 1e6:.2f}M"


def floor_tables():
    idx = {(r["layout"], r["log_height"], r["width"], r["target"]): r for r in load("floor.jsonl")
           if r["pick"] == "cheapest_gas"}
    for layout, title in (("lean", "LeanZK"), ("hiding", "`HidingFriPcs`")):
        print(f"| {title} | 100 columns | 150 columns | 200 columns | 300 columns | 441 columns |")
        print("|---|---:|---:|---:|---:|---:|")
        for h in (10, 11, 12, 13, 14, 15):
            cells = [f"{cell(idx[(layout, h, w, 100)])} / {cell(idx[(layout, h, w, 128)])}"
                     for w in (100, 150, 200, 300, 441)]
            print(f"| 2^{h} rows | " + " | ".join(cells) + " |")
        print()


def statement_table():
    rows = load("variants.jsonl") + load("k2p2.jsonl") + load("p2ref.jsonl")
    picks = {}
    for r in rows:
        if r["pick"] == "cheapest_gas":
            base, layout = r["name"].rsplit("/", 1)
            picks.setdefault(base, {})[(layout, r["target"])] = r
    print("| Statement | LeanZK 100 | LeanZK 128 | `HidingFriPcs` 100 | `HidingFriPcs` 128 |")
    print("|---|---:|---:|---:|---:|")
    for base, p in picks.items():
        cols = [cell(p[k]) if k in p else "–" for k in (("lean", 100), ("lean", 128), ("hiding", 100), ("hiding", 128))]
        print(f"| {base} | " + " | ".join(cols) + " |")
    print()
    print("| Statement | Layout | Bits | FRI (log blowup, max log arity, log final, grinding, queries) | Proof | Charged | Constraint exec | Prover (projected) |")
    print("|---|---|---:|---|---:|---:|---:|---:|")
    for base, p in picks.items():
        for (layout, t), r in sorted(p.items()):
            f = r["fri"]
            print(f"| {base} | {layout} | {t} | b{f['log_blowup']} a{f['max_log_arity']} f{f['log_final_poly_len']} "
                  f"{r['grind']} q{r['num_queries']} | {r['proof_bytes'] / 1000:.1f} KB | {r['charged'] / 1e6:.2f}M | "
                  f"{r['constraint_exec'] / 1e6:.2f}M | {r['prove_s']:.1f} s, {r['mem_mib']:.0f} MiB |")


if __name__ == "__main__":
    floor_tables()
    statement_table()
