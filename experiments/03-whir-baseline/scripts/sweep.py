#!/usr/bin/env python3
"""Experiment 03 sweep: derive, prove, encode, compile and measure WHIR opening configurations.

  sweep.py configs OUT.json            every grid point's proven configuration (no proving)
  sweep.py run WORK NAME [NAME ...]    full pipeline for named configurations
  sweep.py table WORK OUT.json         one summary row per finished configuration
  sweep.py collect WORK RESULTS        RESULTS/sweep.json (the summary rows, with each proof's
                                       seed), RESULTS/sample/ (one proof and its verifier, for
                                       CI), and each configuration's raw output (harness report,
                                       configuration, calldata sections, encoder report) in
                                       RESULTS/raw/sweep/NAME/, which git ignores

A configuration name is the prover's label, e.g. k16_lir2_ff4_a2_d32_pow16_p100. For each one,
`run` makes WORK/NAME/ and:
  1. proves 20 openings from independent OS randomness, each checked by Plonky3's verifier,
     with the verifier's sponge trace (prover binary: $WHIR_OPEN, default prover/target/release);
  2. encodes them as calldata with scripts/whir.py, which re-verifies every proof in Python and
     checks each sponge step against Plonky3's trace;
  3. generates and compiles the Yul verifier for that configuration (scripts/gen_verifier.py);
  4. measures it on local Monad with harness/measure_onchain.py: all 20 proofs, 32 mutations and
     the non-canonical check (x + p) on the first proof's field elements. One configuration per
     verifier code path is checked on every element (see full_check); the others on a seeded
     sample that covers every section of the proof, round by round (see noncanonical_sample).
Steps whose output exists are skipped, so an interrupted sweep resumes.
"""

from __future__ import annotations

import json
import math
import os
import random
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
EXP = os.path.dirname(HERE)
ROOT = os.path.dirname(os.path.dirname(EXP))
BIN = os.environ.get("WHIR_OPEN", os.path.join(EXP, "prover", "target", "release", "whir-open"))
NPROOFS = int(os.environ.get("NPROOFS", "20"))
MUTATIONS = int(os.environ.get("MUTATIONS", "32"))
CONFIG_LIST = os.path.join(EXP, "sweep_configs.txt")
SAMPLE_CONFIG = "k16_lir2_ff4_a2_d32_pow20_p100"  # committed as results/sample/ for the tests
SAMPLE = 256  # field elements, at least, in a sampled non-canonical check
MIN_PER_SECTION = 8  # and at least this many from every section, or all of a smaller one

LABEL = re.compile(r"k(\d+)_lir(\d+)_ff(\d+)_a(\d+)_d(\d+)_pow(\d+)_p(\d+)")


def parse(name: str) -> dict:
    m = LABEL.fullmatch(name)
    if not m:
        raise SystemExit(f"bad configuration name {name}")
    k, lir, ff, a, d, pow_, prof = map(int, m.groups())
    return {"k": k, "lir": lir, "ff": ff, "arity": a, "digest": d, "pow": pow_, "profile": prof}


def name_of(c: dict) -> str:
    return f"k{c['k']}_lir{c['lir']}_ff{c['ff']}_a{c['arity']}_d{c['digest']}_pow{c['pow']}_p{c['profile']}"


def args_of(c: dict) -> list[str]:
    return ["--k", str(c["k"]), "--lir", str(c["lir"]), "--ff", str(c["ff"]), "--arity", str(c["arity"]),
            "--digest", str(c["digest"]), "--pow", str(c["pow"]), "--profile", str(c["profile"])]


def config(c: dict) -> dict:
    out = subprocess.run([BIN, "config", *args_of(c)], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def grid():
    for profile in (100, 128):
        for k in (16, 18, 20, 22):
            for lir in (2, 3, 4, 5):
                for ff in (3, 4):
                    for pow_ in (16, 20, 24, 28):
                        yield {"k": k, "lir": lir, "ff": ff, "arity": 2, "digest": 32, "pow": pow_, "profile": profile}


def write_rows(path: str, rows: list[dict]):
    """A JSON list with one record per line, so diffs and size stay readable."""
    with open(path, "w") as f:
        f.write("[\n" + ",\n".join(json.dumps(r) for r in rows) + "\n]\n")


def cmd_configs(out_path: str):
    rows = []
    for c in grid():
        r = config(c)
        row = {"name": name_of(c), **c, "feasible": r["feasible"]}
        if r["feasible"]:
            s, sch = r["security"], r["schedule"]
            row.update({
                "union_bound_bits": round(s["union_bound_bits"], 3),
                "weakest_term_bits": round(s["weakest_term_bits"], 3),
                "queries": [x["num_queries"] for x in sch["rounds"]] + [sch["final"]["num_queries"]],
                "folding_pow_bits": [sch["starting_folding_pow_bits"]] + [x["folding_pow_bits"] for x in sch["rounds"]],
                "query_pow_bits": [x["pow_bits"] for x in sch["rounds"]] + [sch["final"]["pow_bits"]],
                "ood": [sch["commitment_ood_samples"]] + [x["ood_samples"] for x in sch["rounds"]],
            })
        else:
            row["error"] = r.get("error")
        rows.append(row)
        print(json.dumps(row), flush=True)
    write_rows(out_path, rows)


def sh(cmd, **kw):
    t = time.time()
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed:\n{p.stdout[-3000:]}\n{p.stderr[-3000:]}")
    return p, time.time() - t


def run_one(work: str, name: str):
    c = parse(name)
    d = os.path.join(work, name)
    os.makedirs(d, exist_ok=True)
    log = {}
    if not os.path.exists(os.path.join(d, f"proof_{NPROOFS - 1:03}.json")):
        p, dt = sh([BIN, "prove", *args_of(c), "--n", str(NPROOFS), "--out", d])
        with open(os.path.join(d, "prove.log"), "w") as f:
            f.write(p.stderr)
        log["prove_s"] = dt
    if not os.path.exists(os.path.join(d, "seeds.json")):
        p, dt = sh([sys.executable, os.path.join(HERE, "whir.py"), "encode", d])
        with open(os.path.join(d, "encode.json"), "w") as f:
            f.write(p.stdout)
        log["encode_s"] = dt
    if not os.path.exists(os.path.join(d, "verifier.initcode.hex")):
        _, dt = sh([sys.executable, os.path.join(HERE, "gen_verifier.py"), d, "--build"])
        log["build_s"] = dt
    if not os.path.exists(os.path.join(d, "onchain.json")):
        hexes = sorted(x for x in os.listdir(d) if x.startswith("proof_") and x.endswith(".hex"))
        layout = os.path.join(d, "layout.json")
        if not full_check(name):
            with open(layout) as f:
                sample = noncanonical_sample(json.load(f), name)
            layout = os.path.join(d, "layout.sample.json")
            with open(layout, "w") as f:
                json.dump(sample, f)
        cmd = [sys.executable, os.path.join(ROOT, "harness", "measure_onchain.py"),
               "--contract", os.path.join(d, "verifier.initcode.hex"), "--network", "monad",
               "--mutations", str(MUTATIONS), "--field-layout", layout,
               "--out", os.path.join(d, "onchain.json")]
        for x in hexes:
            cmd += ["--calldata", os.path.join(d, x)]
        _, dt = sh(cmd)
        log["measure_s"] = dt
    print(json.dumps({"name": name, **log, **summary(d)}), flush=True)


def code_path(c: dict) -> tuple:
    """What shapes the verifier's decoding and range checks: the width of an opened row (folding
    factor), Merkle arity, digest length, and the profile (only 128-bit schedules put proof-of-work
    witnesses in the sumcheck rounds)."""
    return c["ff"], c["arity"], c["digest"], c["profile"]


def full_check(name: str) -> bool:
    """Whether a configuration's non-canonical check covers every field element: true for one
    configuration per code path, the one with the smallest witness, rate and grinding budget among
    the sweep's configurations (sweep_configs.txt) on that path."""
    with open(CONFIG_LIST) as f:
        names = f.read().split() + [name]
    path = code_path(parse(name))
    rank = lambda n: (parse(n)["k"], parse(n)["lir"], parse(n)["pow"])
    return name == min((n for n in names if code_path(parse(n)) == path), key=rank)


def noncanonical_sample(layout: list, name: str) -> list:
    """A seeded sample of the layout's field elements covering every section of the proof, round by
    round (whir.py labels each element, e.g. "rows/2"). Each section contributes in proportion to its
    size, at least MIN_PER_SECTION elements or all of a smaller section, and SAMPLE in all at least.
    Within a section the elements are evenly spaced from a random start, so the first and last queries
    are both represented; harness/measure_onchain.py's --noncanonical-limit would take only the first."""
    sections: dict[str, list] = {}
    for e in layout:
        sections.setdefault(e["section"], []).append(e)
    rng = random.Random(name)
    out = []
    for items in sections.values():
        m = min(len(items), max(MIN_PER_SECTION, math.ceil(SAMPLE * len(items) / len(layout))))
        step = len(items) / m
        start = rng.random() * step
        out += [items[int(start + i * step)] for i in range(m)]
    return sorted(out, key=lambda e: e["offset"])


def grinding(schedule: dict) -> list[int]:
    """Bits of every proof-of-work instance the prover solves, in transcript order: one per sumcheck
    round with folding PoW, one per query phase."""
    g = [schedule["starting_folding_pow_bits"]] * schedule["folding_schedule"][0]
    for i, r in enumerate(schedule["rounds"]):
        g.append(r["pow_bits"])
        g += [r["folding_pow_bits"]] * schedule["folding_schedule"][i + 1]
    g.append(schedule["final"]["pow_bits"])
    g += [schedule["final_folding_pow_bits"]] * schedule["final_sumcheck_rounds"]
    return [b for b in g if b > 0]


def summary(d: str) -> dict:
    """The numbers a sweep table needs from one finished configuration directory."""
    cfg = json.load(open(os.path.join(d, "config.json")))
    oc = json.load(open(os.path.join(d, "onchain.json")))["results"][0]
    proofs = oc["proofs"]
    gas = [p["verification"]["gas_used"] for p in proofs]
    execg = [p["verification"]["execution_gas"] for p in proofs]
    floor = [p["calldata"]["floor_gas"] for p in proofs]
    nbytes = [p["calldata"]["bytes"] for p in proofs]
    sec = json.load(open(os.path.join(d, "sections.json")))
    nc = oc.get("noncanonical") or {}
    mu = oc.get("mutations") or {}
    s = cfg["security"]
    return {
        "proofs": len(proofs),
        "calldata_bytes_min": min(nbytes), "calldata_bytes_max": max(nbytes),
        "receipt_gas_min": min(gas), "receipt_gas_median": sorted(gas)[len(gas) // 2], "receipt_gas_max": max(gas),
        "charged_gas_max": oc["gas_spread"]["charged_gas_max"],
        "execution_gas_median": sorted(execg)[len(execg) // 2],
        "floor_gas_max": max(floor),
        "floor_binds_any": any(p["verification"]["floor_binds"] for p in proofs),
        "runtime_bytes": oc["deployment"]["runtime_bytes"], "deployment_gas": oc["deployment"]["gas_used"],
        "mutations": [mu.get("rejected"), mu.get("tried")], "noncanonical": [nc.get("rejected"), nc.get("tried")],
        # Every field element of the first proof: all sections but the Merkle roots and siblings.
        "field_elements": sum(v for k, v in sec.items() if k not in ("root", "siblings")) // 4,
        "union_bound_bits": round(s["union_bound_bits"], 3), "weakest_term_bits": round(s["weakest_term_bits"], 3),
        "security_level_requested": cfg["security_level_requested"],
        "queries": [x["num_queries"] for x in cfg["schedule"]["rounds"]] + [cfg["schedule"]["final"]["num_queries"]],
        "grinding_bits": grinding(cfg["schedule"]),
        "grinding_hashes_log2": round(math.log2(sum(2.0 ** b for b in grinding(cfg["schedule"]))), 3) if grinding(cfg["schedule"]) else 0.0,
    }


def cmd_run(work: str, names: list[str]):
    for n in names:
        try:
            run_one(work, n)
        except Exception as e:  # keep going; the failure is recorded
            with open(os.path.join(work, n, "FAILED"), "w") as f:
                f.write(str(e))
            print(json.dumps({"name": n, "failed": str(e)[:2000]}), flush=True)


def proof_seeds(d: str) -> list[int]:
    """Each proof's RNG seed, from the prover's log: `whir-open prove --seed S --n 1` with the
    configuration's flags reproduces that proof exactly. The log's timings are not used: the sweep's
    proofs are generated in parallel, and prover time is measured by bench.sh."""
    seeds = {}
    for line in open(os.path.join(d, "prove.log")):
        m = re.match(r"proof (\d+): seed (\d+),", line)
        if m:
            seeds[int(m.group(1))] = int(m.group(2))
    return [seeds[i] for i in sorted(seeds)]


def cmd_table(work: str, out_path: str):
    rows = []
    for n in sorted(os.listdir(work)):
        d = os.path.join(work, n)
        if LABEL.fullmatch(n) and os.path.exists(os.path.join(d, "onchain.json")):
            rows.append({"name": n, **parse(n), **summary(d), "proof_seeds": proof_seeds(d)})
    write_rows(out_path, rows)
    print(f"{len(rows)} configurations -> {out_path}")


RAW = ("onchain.json", "config.json", "sections.json", "encode.json")
SAMPLE = ("config.json", "seeds.json", "proof_000.hex", "verifier.yul", "verifier.initcode.hex")


def cmd_collect(work: str, results: str):
    import shutil
    for n in sorted(os.listdir(work)):
        d = os.path.join(work, n)
        if LABEL.fullmatch(n) and os.path.exists(os.path.join(d, "onchain.json")):
            os.makedirs(os.path.join(results, "raw", "sweep", n), exist_ok=True)
            for f in RAW:
                shutil.copy(os.path.join(d, f), os.path.join(results, "raw", "sweep", n, f))
    sample = os.path.join(results, "sample", SAMPLE_CONFIG)
    os.makedirs(sample, exist_ok=True)
    for f in SAMPLE:
        shutil.copy(os.path.join(work, SAMPLE_CONFIG, f), os.path.join(sample, f))
    cmd_table(work, os.path.join(results, "sweep.json"))


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "configs":
        cmd_configs(sys.argv[2])
    elif cmd == "run":
        cmd_run(sys.argv[2], sys.argv[3:])
    elif cmd == "table":
        cmd_table(sys.argv[2], sys.argv[3])
    elif cmd == "collect":
        cmd_collect(sys.argv[2], sys.argv[3])
    else:
        raise SystemExit(__doc__)
