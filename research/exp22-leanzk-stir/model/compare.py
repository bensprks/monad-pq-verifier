#!/usr/bin/env python3
"""STIR picks (stir_picks.jsonl) against experiment 20's FRI picks for the same LeanZK statement
(exp20/floor.jsonl, exp20/variants.jsonl, exp20/p2ref.jsonl; FRI query counts from p3-security via
experiment 20's qsolve). All figures are model estimates. Prints a markdown table."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def load(path):
    return [json.loads(line) for line in open(path) if line.strip()]


def fri_rows():
    rows = {}
    for r in load(os.path.join(HERE, "exp20", "floor.jsonl")):
        if r["layout"] == "lean":
            rows[(f"floor/W{r['width']}/2^{r['log_height']}", r["target"], r["pick"])] = r
    for r in load(os.path.join(HERE, "exp20", "variants.jsonl")) + load(os.path.join(HERE, "exp20", "p2ref.jsonl")):
        rows[(r["name"], r["target"], r["pick"])] = r
    return rows


def main(picks="stir_picks.jsonl", pick="cheapest_gas"):
    fri = fri_rows()
    alias = {"P2path/lean": "P2ref/lean"}
    print("| statement | bits | FRI (LeanZK) | STIR (LeanZK) | STIR, 2 OOD samples† | ΔB | Δgas |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    stir = {}
    for r in load(os.path.join(HERE, picks)):
        if r["pick"] == pick:
            stir[(r["name"], r["target"], r["pcs"])] = r
    names = sorted({k[0] for k in stir}, key=lambda n: list(dict.fromkeys(k[0] for k in stir)).index(n))
    for name in names:
        for t in (100, 128):
            f = fri.get((alias.get(name, name), t, pick))
            a = stir.get((name, t, "stir"))
            b = stir.get((name, t, "stir-ood2"))
            cell = lambda r: f"{r['proof_bytes']/1000:.1f} KB, {r['charged']/1e6:.2f}M" if r else "infeasible"  # noqa: E731
            d = ""
            if f and (a or b):
                x = a or b
                d = f"| {100*(x['proof_bytes']/f['proof_bytes']-1):+.0f}% | {100*(x['charged']/f['charged']-1):+.0f}% |"
            else:
                d = "| | |"
            print(f"| {name} | {t} | {cell(f) if f else 'n/a'} | {cell(a)} | {cell(b)} {d}")


if __name__ == "__main__":
    main(*sys.argv[1:])
