#!/usr/bin/env python3
"""Print the README's tables from the sweep (results/sweep.json, written by `sweep.py collect`) and the
timing benchmark (results/timing.json, written by `timing.py summarize`, or bench.sh's raw directory).

  report.py tables [results/sweep.json] [results/timing.json] [--frontier results/frontier.json]
  report.py confirm results/sweep.json TIMING    configurations bench.sh times end to end
"""

from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
EXP = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import timing  # noqa: E402
from sweep import parse, write_rows  # noqa: E402
BROWSERS = ("wasm-chromium-8t", "wasm-chromium-1t")  # primary (an 8-core laptop), then single-threaded
TARGET_MS = 10_000.0  # the charter's browser target on an M3-class laptop, applied to the mean client time
STRETCH_MS = 5_000.0  # its stretch goal


def load(path):
    rows = json.load(open(path))
    return {r["name"]: r for r in rows}


def name(k, lir, ff=4, a=2, d=32, pw=20, p=100):
    return f"k{k}_lir{lir}_ff{ff}_a{a}_d{d}_pow{pw}_p{p}"


def m(x):
    return f"{x / 1e6:.2f}M"


def kb(x):
    return f"{x / 1000:.1f}"


def cell(r, what="gas"):
    if r is None:
        return "—"
    if what == "gas":
        return f"{m(r['charged_gas_max'])} ({kb(r['calldata_bytes_max'])} KB)"
    raise ValueError(what)


def grid(rows, title, fixed, ks=(16, 18, 20, 22), lirs=(2, 3, 4, 5), over=frozenset()):
    """Charged gas (calldata) over witness size and rate; † marks the configurations in `over`."""
    out = [f"**{title}**", "", "| k | " + " | ".join(f"rate 1/{2 ** l}" for l in lirs) + " |", "|---|" + "---:|" * len(lirs)]
    for k in ks:
        names = [name(k, l, **fixed) for l in lirs]
        out.append(f"| 2^{k} | " + " | ".join(cell(rows.get(n)) + (" †" if n in over else "") for n in names) + " |")
    return "\n".join(out)


def detail(rows, names, title):
    out = [f"**{title}**", "",
           "| Configuration | Queries per round | Calldata (KB, max) | Charged gas (max) | Execution gas (median) | Calldata floor | Gas spread | Runtime (B) | Mutations | x + p |",
           "|---|---|---:|---:|---:|---:|---:|---:|---|---|"]
    for n in names:
        r = rows.get(n)
        if r is None:
            out.append(f"| {n} | — | | | | | | | | |")
            continue
        rejected, tried = r["noncanonical"]
        x_p = f"{rejected}/{tried}" + ("" if tried == r["field_elements"] else f" of {r['field_elements']:,}")
        out.append(
            f"| `{n}` | {r['queries']} | {kb(r['calldata_bytes_max'])} | {r['charged_gas_max']:,} | {r['execution_gas_median']:,} | "
            f"{r['floor_gas_max']:,} | {r['receipt_gas_max'] - r['receipt_gas_min']:,} | {r['runtime_bytes']:,} | "
            f"{r['mutations'][0]}/{r['mutations'][1]} | {x_p} |")
    return "\n".join(out)


def frontier_rows(rows, k, prof):
    """Candidates for the frontier: folding factor 4, binary trees, 32-byte digests. Folding factor 3
    and arity 4 cost more gas at every measured point."""
    return [r for r in rows.values() if r["k"] == k and r["profile"] == prof and r["ff"] == 4 and r["arity"] == 2 and r["digest"] == 32]


def base_row(rows, r):
    return rows.get(name(r["k"], r["lir"], pw=16))


def confirm(rows, envs):
    """Per browser environment, witness size and profile: the cheapest configuration whose derived
    time is within half the stretch goal, and every cheaper one whose derived time is under the
    target. Timing these end to end puts the cheapest configuration within the target, and within
    the stretch goal, among the timed ones unless the derivation is off by a wide margin."""
    out = set()
    for env_name in BROWSERS:
        env = envs.get(env_name)
        if not env:
            continue
        for k in (16, 18, 20, 22):
            for prof in (100, 128):
                timed = [(timing.derived_ms(env, r, base_row(rows, r)), r) for r in frontier_rows(rows, k, prof)]
                timed = [(t, r) for t, r in timed if t is not None]
                safe = [r for t, r in timed if t <= STRETCH_MS / 2]
                limit = min(r["charged_gas_max"] for r in safe) if safe else float("inf")
                if safe:
                    out.add(min(safe, key=lambda r: r["charged_gas_max"])["name"])
                out.update(r["name"] for t, r in timed if t < TARGET_MS and r["charged_gas_max"] < limit)
    return sorted(out)


def over_target(rows, envs, pows):
    """The frontier's candidates (the shapes bench.sh times) whose mean client time in the primary
    browser environment is over the target."""
    env = envs.get(BROWSERS[0])
    if not env:
        return set()
    return {r["name"] for k in (16, 18, 20, 22) for prof in (100, 128)
            for t, r in client_times(rows, env, pows, k, prof) if t["mean"] > TARGET_MS}


def client_times(rows, env, pows, k, prof):
    """[(client time, row)] for the frontier's candidates in one environment, cheapest gas first."""
    out = []
    for r in frontier_rows(rows, k, prof):
        t = timing.client_ms(env, r, base_row(rows, r), pows)
        if t is not None:
            out.append((t, r))
    return sorted(out, key=lambda x: x[1]["charged_gas_max"])


def cheapest_within(timed, limit_ms):
    return next(((t, r) for t, r in timed if t["mean"] <= limit_ms), None)


def secs(t):
    """A client time: mean (95th percentile), and whether it is derived rather than timed."""
    return f"{t['mean'] / 1000:.2f} s ({t['p95'] / 1000:.1f} s){'' if t['basis'] == 'timed' else ' derived'}"


def frontier(rows, envs, pows):
    """One table per browser environment, and the picks: per witness size and profile, the cheapest
    configuration within the target in the primary environment."""
    out, picks = [], []
    for env_name in BROWSERS:
        env = envs.get(env_name)
        if not env:
            continue
        out += [f"**{env_name}**", "",
                f"| k | Profile | Cheapest within {TARGET_MS / 1000:.0f} s | Charged gas | Calldata | Client time, mean (p95) "
                f"| Cheapest within {STRETCH_MS / 1000:.0f} s | Charged gas | Client time, mean (p95) | Nearest cheaper misses |",
                "|---|---|---|---:|---:|---:|---|---:|---:|---|"]
        for k in (16, 18, 20, 22):
            for prof in (100, 128):
                timed = client_times(rows, env, pows, k, prof)
                target, stretch = cheapest_within(timed, TARGET_MS), cheapest_within(timed, STRETCH_MS)
                cells = [f"2^{k}", str(prof)]
                for i, pick in enumerate((target, stretch)):
                    if pick is None:
                        cells += ["none", "—"] + (["—"] if i == 0 else []) + ["—"]
                        continue
                    t, r = pick
                    cells += [f"`{r['name']}`", m(r["charged_gas_max"])] + ([f"{kb(r['calldata_bytes_max'])} KB"] if i == 0 else []) + [secs(t)]
                limit = target[1]["charged_gas_max"] if target else float("inf")
                over = sorted(((t, r) for t, r in timed if r["charged_gas_max"] < limit), key=lambda x: x[0]["mean"])
                cells.append(", ".join(f"`{r['name']}` {m(r['charged_gas_max'])}, {t['mean'] / 1000:.1f} s{'' if t['basis'] == 'timed' else ' derived'}"
                                       for t, r in over[:3]))
                out.append("| " + " | ".join(cells) + " |")
                if env_name == BROWSERS[0] and target:
                    t, r = target
                    picks.append({"k": k, "profile": prof, "env": env_name, "config": r["name"], "client_ms": round(t["mean"], 1),
                                  "client_time": t["basis"], "stretch": stretch[1]["name"] if stretch else None,
                                  "notes": pick_note(rows, envs, pows, k, prof, r, stretch),
                                  "prover": prover_entries(envs, r, base_row(rows, r), pows)})
        out.append("")
    return "\n".join(out), picks


def frontier_summary(rows, envs, pows):
    """The README's frontier: per witness size and profile, the cheapest configuration within the
    target and within the stretch goal in the primary environment, and within the target in the
    fallback. Every candidate has folding factor 4, binary trees and 32-byte digests."""
    t_s, s_s = f"{TARGET_MS / 1000:.0f} s", f"{STRETCH_MS / 1000:.0f} s"
    out = [f"| Size | Profile | Within {t_s}, 8 threads | Gas | Client time | Within {s_s}, 8 threads | Gas | Client time "
           f"| Within {t_s}, 1 thread | Gas | Client time |", "|---|---|---|---:|---:|---|---:|---:|---|---:|---:|"]
    for k in (16, 18, 20, 22):
        for prof in (100, 128):
            cells = [f"2^{k}", str(prof)]
            for env_name, limit in ((BROWSERS[0], TARGET_MS), (BROWSERS[0], STRETCH_MS), (BROWSERS[1], TARGET_MS)):
                env = envs.get(env_name)
                pick = cheapest_within(client_times(rows, env, pows, k, prof), limit) if env else None
                if pick is None:
                    cells += ["none", "—", "—"]
                    continue
                t, r = pick
                cells += [f"1/{2 ** r['lir']}, {r['pow']}-bit", m(r["charged_gas_max"]), secs(t)]
            out.append("| " + " | ".join(cells) + " |")
    return "\n".join(out)


def pick_note(rows, envs, pows, k, prof, r, stretch):
    """The pick's browser numbers, in words, for its result record."""
    t = timing.client_ms(envs[BROWSERS[0]], r, base_row(rows, r), pows)
    note = (f"The cheapest measured configuration whose mean client time in {BROWSERS[0]} is within the "
            f"{TARGET_MS / 1000:.0f} s target ({t['mean'] / 1000:.2f} s mean, {t['p95'] / 1000:.2f} s p95, "
            f"{'timed end to end' if t['basis'] == 'timed' else 'derived from the 16-bit-budget run'}).")
    if stretch is None:
        note += f" No configuration meets the {STRETCH_MS / 1000:.0f} s stretch goal there."
    elif stretch[1]["name"] != r["name"]:
        note += (f" Within the {STRETCH_MS / 1000:.0f} s stretch goal: {stretch[1]['name']} "
                 f"({stretch[1]['charged_gas_max']:,} charged gas, {stretch[0]['mean'] / 1000:.2f} s).")
    else:
        note += f" It also meets the {STRETCH_MS / 1000:.0f} s stretch goal."
    fallback = envs.get(BROWSERS[1])
    if fallback:
        f = cheapest_within(client_times(rows, fallback, pows, k, prof), TARGET_MS)
        note += (f" Single-threaded ({BROWSERS[1]}): " + (f"{f[1]['name']} ({f[1]['charged_gas_max']:,} charged gas, {f[0]['mean'] / 1000:.2f} s)."
                                                         if f else f"no configuration within {TARGET_MS / 1000:.0f} s."))
    return note


def prover_entries(envs, row, base, pows):
    """The configuration's client time in every environment, in the result-record format. Median and
    p95 are over proofs (grinding is random); the basis says whether the configuration was timed end
    to end there or derived from the 16-bit-budget run. WASM memory is the module's linear-memory
    high-water mark (the browser's own memory is extra)."""
    out = []
    for e in sorted(envs):
        t = timing.client_ms(envs[e], row, base, pows)
        if t is None:
            continue
        unit, dl = t["unit"], envs[e].get("download") or {}
        entry = {"env": e, "time_ms_median": round(t["median"], 1), "time_ms_p95": round(t["p95"], 1),
                 "time_ms_mean": round(t["mean"], 1), "grinding_ms_mean": round(t["grinding_ms"], 1),
                 "time_basis": "timed end to end" if t["basis"] == "timed" else "derived from the 16-bit-budget run",
                 "peak_rss_bytes": unit["memory_bytes"] if e.startswith("wasm-") else unit["peak_rss_bytes"],
                 "cold_download_bytes": dl.get("bytes"), "cold_download_gzip_bytes": dl.get("gzip_bytes"),
                 "includes_witness_generation": False}
        if t["basis"] == "timed":
            entry.update({"timed_proofs": unit["n"], "timed_ms_median": round(unit["median"], 1)})
        out.append(entry)
    return out


def model_check(rows, envs, pows):
    """Every configuration timed end to end against the model: each timed proof predicted as the
    16-bit-budget run's time less its grinding, plus this proof's own grinding at the measured rate.
    Also against the expected grinding instead of the proof's own, which is what a single proof can
    deviate from by a wide margin."""
    lines = ["| Environment | Configuration | Timed median | Predicted, own grinding | Gap | Predicted, expected grinding | Gap |",
             "|---|---|---:|---:|---:|---:|---:|"]
    summary = {}
    for e in sorted(envs):
        env = envs[e]
        for n, c in sorted(env.get("confirm", {}).items()):
            r = rows.get(n)
            if not c.get("feasible") or r is None or n not in pows:
                continue
            b = base_row(rows, r)
            fixed = timing.fixed_ms(env.get("base", {}).get((r["k"], r["lir"])), pows.get(b["name"]), b["grinding_bits"], env.get("rate"), exact=False)
            if fixed is None or any(s not in pows[n] for s in c["seeds"]):
                continue
            own = timing.stats([fixed + pows[n][s] / env["rate"] * 1e3 for s in c["seeds"]])["median"]
            expected = fixed + timing.hashes(r["grinding_bits"]) / env["rate"] * 1e3
            gap, gap_e = c["median"] / own - 1, c["median"] / expected - 1
            lines.append(f"| {e} | `{n}` | {c['median']:,.0f} ms | {own:,.0f} ms | {gap:+.0%} | {expected:,.0f} ms | {gap_e:+.0%} |")
            summary.setdefault(e, []).append((abs(gap), abs(gap_e), n))
    out = ["| Environment | Configurations timed | Largest gap, own grinding | Over 10% | Largest gap, expected grinding |",
           "|---|---:|---:|---|---:|"]
    for e, s in summary.items():
        flagged = [f"`{n}` ({g:.0%})" for g, _, n in sorted(s, reverse=True) if g > 0.10]
        out.append(f"| {e} | {len(s)} | {max(g for g, _, _ in s):.0%} | {', '.join(flagged) or 'none'} | {max(g for _, g, _ in s):.0%} |")
    return "\n".join(out), "\n".join(lines)


def prover_table(envs):
    order = lambda e: (("native", "wasm-node", "wasm-chromium").index(e.rsplit("-", 1)[0]), int(e.rsplit("-", 1)[1][:-1]))
    names = sorted(envs, key=order)
    out = ["| k | Rate | " + " | ".join(names) + " | WASM memory, 1 thread |", "|---|---|" + "---:|" * (len(names) + 1)]
    for k in (16, 18, 20, 22):
        for lir in (2, 3, 4, 5):
            cells = []
            for e in names:
                u = envs[e].get("base", {}).get((k, lir))
                cells.append(f"{u['median']:,.0f}" if u and u.get("feasible") else "—")
            mem = (envs.get("wasm-chromium-1t", {}).get("base", {}).get((k, lir)) or {}).get("memory_bytes")
            memory = f"{mem / 2 ** 20:,.0f} MiB" if mem else "—"
            out.append(f"| 2^{k} | 1/{2 ** lir} | " + " | ".join(cells) + f" | {memory} |")
    return "\n".join(out)


def grind_table(envs):
    out = ["| Environment | Hashes per second | " + " | ".join(f"{b} bits: mean (expected)" for b in (16, 20, 24, 28)) + " |",
           "|---|---:|" + "---:|" * 4]
    for e in sorted(envs):
        env = envs[e]
        if "grind" not in env:
            continue
        cells = []
        for b in (16, 20, 24, 28):
            g = env["grind"].get(b)
            cells.append(f"{g[1]:,.0f} ms ({2.0 ** b / env['rate'] * 1e3:,.0f}), n = {g[0]}" if g else "—")
        out.append(f"| {e} | {env['rate'] / 1e6:.1f}M | " + " | ".join(cells) + " |")
    return "\n".join(out)


def zk_table(records):
    out = ["| Extension | Size, rate | Plain proof | Hiding proof | Ratio | Plain prover | Hiding prover | Plonky3's hiding base case, proven bits |",
           "|---|---|---:|---:|---:|---:|---:|---:|"]
    zk = sorted((r for r in records if r["kind"] == "zk"), key=lambda r: (r["extension"] == "octic", parse(r["config"])["k"], parse(r["config"])["lir"]))
    for z in zk:
        c = parse(z["config"])
        size = f"2^{c['k']}, 1/{2 ** c['lir']}"
        bits = f"{z['base_case_bits']:.0f}"
        if "plain_proof_bytes" in z:
            p_b, z_b = z["plain_proof_bytes"], z["zk_proof_bytes"]
            out.append(f"| {z['extension']} | {size} | {p_b / 1000:.1f} KB | {z_b / 1000:.1f} KB | {z_b / p_b:.1f}× | "
                       f"{z['plain_prove_ms_median']:,.0f} ms | {z['zk_prove_ms_median']:,.0f} ms | {bits} |")
        else:
            out.append(f"| {z['extension']} | {size} | — | {z['zk_proof_bytes'] / 1000:.1f} KB | — | — | {z['zk_prove_ms_median']:,.0f} ms | {bits} |")
    return "\n".join(out)


def run_line(records):
    """The machine and its load before and after the benchmark."""
    run = next((r for r in records if r["kind"] == "run"), None)
    if not run or not run.get("host"):
        return ""
    h = run["host"]
    load = lambda phase: (run.get(phase) or {}).get("uptime", "?").split("load averages:")[-1].strip()
    return (f"Timed on {h['cpu']} ({h['cpus']} cores, {h['memory_bytes'] / 2 ** 30:.0f} GiB), {run['reps']} repetitions after "
            f"{run['warmup']} warm-up per unit. Load averages (1, 5, 15 min) before: {load('start')}; after: {load('end')}.")


def tables(rows, timing_path, frontier_out):
    records = timing.rows(timing_path) if os.path.exists(timing_path) else []
    envs, pows = timing.envs(records), timing.pow_hashes(records)
    over = over_target(rows, envs, pows)
    print(f"{len(rows)} configurations, {sum(r['proofs'] for r in rows.values())} proofs\n")
    if over:
        print(f"† misses the {TARGET_MS / 1000:.0f} s target in {BROWSERS[0]} (mean client time). Folding factor 3, "
              "arity 4 and 20-byte digests were not timed.\n")
    print(grid(rows, "100-bit profile, folding 4, binary Merkle, 32-byte digests, 20-bit grinding budget: Monad charged gas (calldata)", {}, over=over))
    print()
    for pw in (16, 24, 28):
        print(grid(rows, f"Same, {pw}-bit grinding budget", {"pw": pw}, over=over))
        print()
    print(grid(rows, "Folding factor 3 (100-bit, 20-bit grinding)", {"ff": 3}))
    print()
    print(grid(rows, "Merkle arity 4 (100-bit, 20-bit grinding)", {"a": 4}, lirs=(2, 4)))
    print()
    print(grid(rows, "20-byte digests, reference only (100-bit configuration, 80-bit binding)", {"d": 20}, lirs=(2, 4)))
    print()
    for pw in (16, 20, 24, 28):
        print(grid(rows, f"128-bit profile, {pw}-bit grinding budget", {"pw": pw, "p": 128}, over=over))
        print()
    names = sorted(rows, key=lambda n: (rows[n]["profile"], rows[n]["k"], rows[n]["lir"], rows[n]["ff"], rows[n]["arity"], rows[n]["digest"], rows[n]["pow"]))
    print(detail(rows, names, "Every configuration"))
    bad = [n for n, r in rows.items() if r["mutations"][0] != r["mutations"][1] or r["noncanonical"][0] != r["noncanonical"][1] or r["proofs"] < 20]
    print(f"\nConfigurations failing a check or with fewer than 20 proofs: {bad or 'none'}")
    if not records:
        return
    print(f"\n{run_line(records)}")
    print("\n**Prover, median ms per proof at a 16-bit grinding budget (witness generation excluded)**\n")
    print(prover_table(envs))
    print("\n**Grinding**\n")
    print(grind_table(envs))
    print("\n**Model check**\n")
    summary, detail_table = model_check(rows, envs, pows)
    print(summary)
    print()
    print(detail_table)
    print("\n**Frontier**\n")
    print(frontier_summary(rows, envs, pows))
    print()
    table, picks = frontier(rows, envs, pows)
    print(table)
    print("\n**Zero knowledge**\n")
    print(zk_table(records))
    if frontier_out:
        write_rows(frontier_out, picks)


def main(argv):
    args = argv[1:]
    cmd = args.pop(0) if args and args[0] in ("tables", "confirm") else "tables"
    frontier_out = None
    if "--frontier" in args:
        i = args.index("--frontier")
        frontier_out = args[i + 1]
        del args[i:i + 2]
    sweep = args[0] if args else os.path.join(EXP, "results", "sweep.json")
    timing_path = args[1] if len(args) > 1 else os.path.join(EXP, "results", "timing.json")
    rows = load(sweep)
    if cmd == "confirm":
        print("\n".join(confirm(rows, timing.envs(timing.rows(timing_path)))))
    else:
        tables(rows, timing_path, frontier_out)


if __name__ == "__main__":
    main(sys.argv)
