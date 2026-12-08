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

    def gas_cell(d, r):
        f = r["fri"]
        v = verify.get(f"{d}/b{f['log_blowup']}/a{f['max_log_arity']}/f{f['log_final_poly_len']}/q{f['num_queries']}"
                       f"/p{f['query_pow_bits']}.{f['side_pow_bits']}.{f['commit_pow_bits']}")
        if v and v["pcs"].get("charged_gas_max"):
            return f"{mgas(v['pcs']['charged_gas_max'])}*"
        return mgas(r["pcs_charged_gas"]) + (" ‡" if r.get("over_tx_gas_cap") else "")

    def cells(d, r):
        t = timing_of(d, r["fri"])
        n, w, pr = t.get("native", {}), t.get("wasm", {}), t.get("projection", {})
        nat = f"{n['median_s']:.2f} s" if n.get("median_s") is not None else "–"
        if w.get("median_s") is not None:
            wa = f"{w['median_s']:.1f} s"
        elif w.get("errors") or r["peak_rss_bytes"] > 4 << 30:
            wa = "does not fit wasm32"
        else:
            wa = "–"
        br = f"{pr['avg_device_s']:.1f} s{' †' if pr['over_desktop_target'] else ''}" if pr else "–"
        mem = max(n.get("peak_memory_bytes", 0), w.get("peak_memory_bytes", 0)) or r["peak_rss_bytes"]
        return (f" {fri_label(r['fri'])} | {kb(r['stark_flat_bytes'])} | {kb(r['calldata_bytes'])} | {gas_cell(d, r)} |"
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

    # Cheapest timed setting per design and profile whose projected browser time meets the 10 s
    # desktop target (either grinding preset), and the matched timing comparison.
    tsum = js("timing_summary.json", [])
    gas_of = {}
    for r in grid:
        f = r["fri"]
        gas_of[f"{r['design']}/b{f['log_blowup']}/a{f['max_log_arity']}/f{f['log_final_poly_len']}/q{f['num_queries']}"
               f"/p{f['query_pow_bits']}.{f['side_pow_bits']}.{f['commit_pow_bits']}"] = r
    browser = {}
    for t in tsum:
        p = t.get("projection")
        g = gas_of.get(t["key"])
        if not p or not g or p["over_desktop_target"] or g.get("over_tx_gas_cap"):
            continue
        k = f"{t['design']}/{g['profile']}"
        if k not in browser or g["pcs_charged_gas"] < browser[k]["grid"]["pcs_charged_gas"]:
            browser[k] = {"grid": g, "timing": t}
    if browser:
        print("\n### Gas-cheapest setting projected within the 10 s desktop browser target\n")
        print("| Design | Profile | Grinding | FRI | STARK proof | PCS gas | Native 4-core | wasm32 1-thread |"
              " Browser (projected) | Peak memory |")
        print("|---|---|---|---|---:|---:|---:|---:|---:|---:|")
        for k, b in sorted(browser.items()):
            g, t = b["grid"], b["timing"]
            print(f"| `{t['design']}` | {g['profile']} | {g['preset']} | {fri_label(g['fri'])} | {kb(g['stark_flat_bytes'])} |"
                  f" {gas_cell(t['design'], g)} | {t['native']['median_s']:.2f} s | {t['wasm']['median_s']:.1f} s |"
                  f" {t['projection']['avg_device_s']:.1f} s | {t['wasm']['peak_memory_bytes'] / 2**30:.2f} GiB |")
        out["browser_picks"] = browser
    pairs = {}
    for t in tsum:
        if t["design"] in ("logup-bus", "register-file"):
            pairs.setdefault(json.dumps(t["fri"], sort_keys=True), {})[t["design"]] = t
    tr = {"native": [], "wasm": [], "memory": []}
    by_rate = {}
    for v in pairs.values():
        if len(v) == 2:
            b, r = v["logup-bus"], v["register-file"]
            br = by_rate.setdefault(b["fri"]["log_blowup"], {"wasm": [], "native_g20": [], "native_g26": [], "memory": []})
            if b["native"].get("median_s") and r["native"].get("median_s"):
                tr["native"].append(r["native"]["median_s"] / b["native"]["median_s"])
                br["native_g20" if b["fri"]["query_pow_bits"] == 20 else "native_g26"].append(tr["native"][-1])
            if b["wasm"].get("median_s") and r["wasm"].get("median_s"):
                tr["wasm"].append(r["wasm"]["median_s"] / b["wasm"]["median_s"])
                tr["memory"].append(r["wasm"]["peak_memory_bytes"] / b["wasm"]["peak_memory_bytes"])
                br["wasm"].append(tr["wasm"][-1])
                br["memory"].append(tr["memory"][-1])
    if tr["wasm"]:
        print(f"\n### Register file ÷ LogUp bus prover cost at identical FRI settings (timed)\n")
        print("| Metric | Settings | Median | Min | Max |")
        print("|---|---:|---:|---:|---:|")
        for m, label in (("native", "native 4-core time (real grinding)"), ("wasm", "wasm32 1-thread time"),
                         ("memory", "peak memory")):
            v = tr[m]
            print(f"| {label} | {len(v)} | {statistics.median(v):.3f} | {min(v):.3f} | {max(v):.3f} |")
            out["matched"][f"timing_{m}"] = {"median": statistics.median(v), "min": min(v), "max": max(v), "points": len(v)}

        def span(v):
            lo, hi = (f"{min(v):.2f}", f"{max(v):.2f}") if v else ("–", "–")
            return lo if lo == hi else f"{lo}–{hi}"
        print("\nBy log blowup (register file ÷ bus, medians of 3; `g26` native times include random grinding):\n")
        print("| Log blowup | wasm32 1-thread | Native 4-core, `g20` | Native 4-core, `g26` | Peak memory |")
        print("|---:|---:|---:|---:|---:|")
        for b in sorted(by_rate):
            v = by_rate[b]
            print(f"| {b} | {span(v['wasm'])} | {span(v['native_g20'])} | {span(v['native_g26'])} | {span(v['memory'])} |")
        out["matched"]["timing_by_log_blowup"] = by_rate

    # The log-blowup-6 picks timed once more, alone, after every other step had finished.
    again = [t for t in tsum if t.get("rerun")]
    if again:
        print("\n### Log-blowup-6 picks timed again, after every other step\n")
        print("First: the median of 3 above. Again: median of the re-runs (each listed), under the same lock.\n")
        print("| Design | FRI | Native 4-core: first / again | wasm32 1-thread: first / again (each) |"
              " Browser projected: first / again |")
        print("|---|---|---:|---:|---:|")
        for t in sorted(again, key=lambda t: (t["fri"]["query_pow_bits"], t["fri"]["num_queries"], t["design"])):
            a, p, q = t["rerun"], t["projection"], t["rerun"]["projection"]
            mark = lambda x: " †" if x["over_desktop_target"] else ""
            each = ", ".join(f"{e['s']:.1f}" for e in a["wasm"]["each"])
            print(f"| `{t['design']}` | {fri_label(t['fri'])} | {t['native']['median_s']:.2f} / {a['native']['median_s']:.2f} s |"
                  f" {t['wasm']['median_s']:.1f} / {a['wasm']['median_s']:.1f} s ({each}) |"
                  f" {p['avg_device_s']:.1f}{mark(p)} / {q['avg_device_s']:.1f}{mark(q)} s |")
        out["rerun"] = {t["key"]: t["rerun"] for t in again}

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
