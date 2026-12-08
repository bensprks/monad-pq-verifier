#!/usr/bin/env python3
"""Experiment 13 tables (markdown on stdout) and the machine-readable summary for later FRI
re-sweeps (results/exp13.json), from the outputs of sweep.py, timing.py and onchain/estimate.py.

    report.py [results-dir]
"""

import json
import os
import statistics
import sys

RES = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
DESIGNS = ("logup-bus", "register-file", "wide")
EXT = 5


def jl(name):
    p = os.path.join(RES, name)
    if not os.path.exists(p):
        return []
    return [json.loads(line) for line in open(p) if line.strip()]


def js(name, default=None):
    p = os.path.join(RES, name)
    return json.load(open(p)) if os.path.exists(p) else default


def fri_label(f):
    return f"b{f['log_blowup']} a{2 ** f['max_log_arity']} f{f['log_final_poly_len']} q{f['num_queries']}"


def kb(n):
    return f"{n / 1000:.1f} KB"


def mgas(n):
    return f"{n / 1e6:.2f}M"


def main():
    static = {r["design"]: r for r in jl("shape.jsonl")}
    proved = {r["design"]: r for r in jl("shapes.jsonl")}
    checks = {r["design"]: r for r in jl("check.jsonl")}
    grid = jl("grid.jsonl")
    picks = js("picks.json", {})
    timing = {r["key"]: r for r in js("timing_summary.json", [])}
    lean = {r["key"]: r for r in jl("lean.jsonl")}
    onchain = {d["design"]: d for d in js("onchain_estimate.json", {"designs": []})["designs"]}
    verify = {r["key"]: r for r in jl("verify.jsonl")}
    decompose = jl("decompose.jsonl")

    out = {"designs": {}, "picks": picks, "matched": {}, "lean": list(lean.values()), "onchain": onchain}

    print("### AIRs (20 permutations)\n")
    print("| Design | Main columns | Aux columns | Rows (used / committed) | Main cells | Degree | Constraints |"
          " Quotient chunks | Rotations | Trees | Bus | Checks |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---|")
    for d in DESIGNS:
        s, p = static.get(d), proved.get(d)
        if not s or not p:
            continue
        sh = p["shape"]
        aux = (sh["lookup_columns"] + 1) * EXT if sh["lookup_columns"] else 0
        trees = 3 + (1 if aux else 0)
        bus = (f"{s['interactions_per_row']} interactions/row, {s['message_width']} fields"
               if s["interactions_per_row"] else "none")
        c = checks.get(d, {})
        ok = "pass" if c.get("pass") else "FAIL"
        print(f"| `{d}` | {s['main_width']} | {aux} | {s['rows_used']:,} / {2 ** s['log_height']:,} |"
              f" {s['main_cells'] / 1e6:.2f}M | {sh['degree']} | {sh['constraints']} | {sh['quotient_chunks']} | 2 |"
              f" {trees} | {bus} | {ok} |")
        out["designs"][d] = {"static": s, "shape": sh, "exporter_batches": p["exporter_batches"], "trees_hiding": trees,
                             "aux_base_columns": aux, "rotations": 2, "check": c}

    def timing_of(d, fri):
        return timing.get(f"{d}/b{fri['log_blowup']}/a{fri['max_log_arity']}/f{fri['log_final_poly_len']}"
                          f"/q{fri['num_queries']}/p{fri['query_pow_bits']}.{fri['side_pow_bits']}"
                          f".{fri['commit_pow_bits']}", {})

    def cells(d, r):
        t = timing_of(d, r["fri"])
        n, w, pr = t.get("native", {}), t.get("wasm", {}), t.get("projection", {})
        nat = f"{n['median_s']:.2f} s" if n.get("median_s") is not None else "–"
        if w.get("median_s") is not None:
            wa = f"{w['median_s']:.1f} s"
        elif w.get("errors"):
            wa = "fails (> 4 GiB)"
        else:
            wa = "–"
        br = f"{pr['avg_device_s']:.1f} s{' †' if pr['over_desktop_target'] else ''}" if pr else "–"
        mem = max(n.get("peak_memory_bytes", 0), w.get("peak_memory_bytes", 0)) or r["peak_rss_bytes"]
        f = r["fri"]
        v = verify.get(f"{d}/b{f['log_blowup']}/a{f['max_log_arity']}/f{f['log_final_poly_len']}/q{f['num_queries']}"
                       f"/p{f['query_pow_bits']}.{f['side_pow_bits']}.{f['commit_pow_bits']}")
        if v and v["pcs"].get("charged_gas_max"):
            gas = f"{mgas(v['pcs']['charged_gas_max'])}*"
        else:
            gas = mgas(r["pcs_charged_gas"]) + (" ‡" if r.get("over_tx_gas_cap") else "")
        return (f" {fri_label(r['fri'])} | {kb(r['stark_flat_bytes'])} | {kb(r['calldata_bytes'])} | {gas} |"
                f" {nat} | {wa} | {br} | {mem / 2**30:.2f} GiB |")

    head = ("| FRI | STARK proof | PCS calldata | PCS gas | Native 4-core | wasm32 1-thread | Browser (projected) |"
            " Peak memory |")
    for prof in ("100", "128"):
        for preset in ("g26", "g20"):
            if not any(picks.get(f"{d}/{prof}/{preset}") for d in DESIGNS):
                continue
            print(f"\n### {prof}-bit, grinding {preset}\n")
            print("| Design | Pick " + head)
            print("|---|---|---|---:|---:|---:|---:|---:|---:|---:|")
            for d in DESIGNS:
                p = picks.get(f"{d}/{prof}/{preset}")
                if not p:
                    continue
                shown = set()
                for which, label in (("cheapest_gas", "gas-cheapest"), ("cheapest_gas_wasm32", "gas-cheapest within wasm32"),
                                     ("smallest_proof", "smallest proof")):
                    r = p.get(which)
                    if not r or json.dumps(r["fri"], sort_keys=True) in shown:
                        continue
                    shown.add(json.dumps(r["fri"], sort_keys=True))
                    print(f"| `{d}` | {label} |" + cells(d, r))
            # The rate ladder: the gas-cheapest setting at each log blowup that fits wasm32 memory.
            print(f"\nGas-cheapest per rate within wasm32 memory, {prof}-bit {preset}:\n")
            print("| Design | Log blowup " + head)
            print("|---|---:|---|---:|---:|---:|---:|---:|---:|---:|")
            for d in ("logup-bus", "register-file"):
                p = picks.get(f"{d}/{prof}/{preset}", {})
                for b in range(3, 8):
                    r = p.get(f"cheapest_gas_b{b}")
                    if r:
                        print(f"| `{d}` | {b} |" + cells(d, r))

    # The LogUp bus against the register file at identical FRI settings, over the whole grid.
    by = {}
    for r in grid:
        k = (r["profile"], r["preset"], json.dumps(r["fri"], sort_keys=True))
        by.setdefault(k, {})[r["design"]] = r
    # (Size-sweep proving times are not compared: part of that sweep shared its cores with gas runs.)
    ratios = {"pcs_charged_gas": [], "calldata_bytes": [], "stark_flat_bytes": [], "peak_rss_bytes": []}
    for k, v in by.items():
        if "logup-bus" in v and "register-file" in v:
            for m in ratios:
                ratios[m].append(v["register-file"][m] / v["logup-bus"][m])
    if ratios["pcs_charged_gas"]:
        print("\n### Register file ÷ LogUp bus at identical FRI settings "
              f"({len(ratios['pcs_charged_gas'])} grid points)\n")
        print("| Metric | Median | Min | Max |")
        print("|---|---:|---:|---:|")
        for m, v in ratios.items():
            print(f"| {m} | {statistics.median(v):.3f} | {min(v):.3f} | {max(v):.3f} |")
            out["matched"][m] = {"median": statistics.median(v), "min": min(v), "max": max(v), "points": len(v)}

    if verify:
        print("\n\\* Maximum over 5 independent openings (`results/verify.jsonl`); otherwise one opening (seed 7)."
              " ‡ Over Monad's 30M per-transaction gas cap, measured without the cap.")
        print("\n### Picks re-proved with real grinding\n")
        print("| Pick | STARK verified | PCS gas, 5 openings (max) | Spread | Calldata mutations rejected |")
        print("|---|---|---:|---:|---:|")
        for r in sorted(verify.values(), key=lambda r: r["picked_as"]):
            p = r["pcs"]
            m = p.get("mutations")
            gas = mgas(p["charged_gas_max"]) if p.get("charged_gas_max") else "over 30M cap"
            spread = f"{p['gas_spread']:,}" if p.get("gas_spread") is not None else "–"
            rejected = "{rejected}/{tried}".format(**m) if m else "–"
            print(f"| `{r['picked_as']}` | {r['stark_verified']} | {gas} | {spread} | {rejected} |")
        out["verify"] = list(verify.values())

    if decompose:
        print("\n### Where the LogUp tree's cost goes (at `logup-bus`'s g26 gas-cheapest setting, max of 3 openings)\n")
        print("| Profile | Layout | Committed matrices (width, points) | PCS calldata | PCS gas |")
        print("|---|---|---|---:|---:|")
        for r in decompose:
            print(f"| {r['profile']} | {r['layout']} | `{r['exporter_batches']}` | {kb(r['calldata_bytes'])} |"
                  f" {mgas(r['pcs_charged_gas'])} |")
        out["decompose"] = decompose

    if lean:
        print("\n### LeanZK reference (shape proxy, g26, at each design's HidingFriPcs gas-cheapest FRI setting)\n")
        print("| Design | Profile | Rows committed | Queries | Quotient chunks | PCS calldata | PCS gas | vs HidingFriPcs |")
        print("|---|---|---:|---:|---:|---:|---:|---:|")
        for k, r in sorted(lean.items()):
            h = picks[k]["cheapest_gas"]
            print(f"| `{r['design']}` | {r['profile']} | {2 ** r['log_height']:,} | {r['fri']['num_queries']} |"
                  f" {r['layout']['chunks']} | {kb(r['calldata_bytes'])} | {mgas(r['pcs_charged_gas'])} |"
                  f" {100 * (r['pcs_charged_gas'] / h['pcs_charged_gas'] - 1):+.0f}% |")

    if onchain:
        print("\n### On-chain constraint evaluation (projection)\n")
        print("| Design | EF5 ops (mul / const mul / add) | Gas | Straight-line code | Table + interpreter |")
        print("|---|---:|---:|---:|---:|")
        for d in DESIGNS:
            o = onchain.get(d)
            if not o:
                continue
            ops, g, b = o["ops"], o["projected_gas"], o["projected_bytes"]
            print(f"| `{d}` | {ops['mul']:,} / {ops['mul_const']:,} / {ops['add']:,} | {mgas(g['low'])}–{mgas(g['high'])} |"
                  f" {b['straight_line'] / 1024:.0f} KiB | {b['table'] / 1024:.0f} KiB |")

    with open(os.path.join(RES, "exp13.json"), "w") as f:
        json.dump(out, f, indent=1)
    cols = ["design", "profile", "preset", "log_blowup", "max_log_arity", "log_final_poly_len", "num_queries",
            "query_pow_bits", "side_pow_bits", "commit_pow_bits", "proven_bits", "binding_term", "logup_bits",
            "stark_flat_bytes", "stark_proof_bytes", "calldata_bytes", "pcs_charged_gas", "pcs_execution_gas", "over_tx_gas_cap",
            "peak_rss_bytes"]
    with open(os.path.join(RES, "grid.csv"), "w") as f:
        f.write(",".join(cols) + "\n")
        for r in sorted(grid, key=lambda r: (r["design"], r["profile"], r["preset"], r["pcs_charged_gas"])):
            v = {**r, **r["fri"]}
            f.write(",".join("" if v.get(c) is None else
                             (f"{v[c]:.2f}" if isinstance(v[c], float) else str(v[c])) for c in cols) + "\n")


if __name__ == "__main__":
    main()
