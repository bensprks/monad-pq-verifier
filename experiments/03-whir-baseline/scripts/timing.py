#!/usr/bin/env python3
"""Summarise and read the timing benchmark.

bench.sh writes two files per unit to results/raw/timing/, which git ignores: UNIT.times.json, the
per-repetition times measured inside the process, and UNIT.json, harness/measure_prover.py's report
on the process (wall time, peak RSS, provenance). Its pow part also writes the proofs the benchmark
times, for their proof-of-work witnesses. `summarize` condenses all of it into results/timing.json,
one record per line, which the README's timing tables are built from.

Grinding is the one random cost in a proof. Plonky3 searches candidates in order and keeps the
smallest that passes, so a proof whose witnesses are w_1, w_2, ... hashed sum(w_i + 1) candidates
(a parallel search at most one chunk per worker more), and the benchmark proves the same seeds in
every environment. A proof's time less its own grinding at the environment's hash rate is the
deterministic part; a configuration's time is that plus the distribution of its grinding.

  timing.py summarize results/raw/timing results/timing.json
"""

from __future__ import annotations

import functools
import glob
import json
import math
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from sweep import proof_seeds, write_rows  # noqa: E402

ENV = re.compile(r"((?:native|wasm-node|wasm-chromium)-\d+t)_(.+)")


def _json(path):
    with open(path) as f:
        return json.load(f)


def stats(values: list[float]) -> dict:
    v = sorted(values)
    return {"n": len(v), "median": v[len(v) // 2] if len(v) % 2 else (v[len(v) // 2 - 1] + v[len(v) // 2]) / 2,
            "p95": v[min(len(v), max(1, math.ceil(0.95 * len(v) - 1e-9))) - 1], "min": v[0], "max": v[-1]}


def _ms(values):
    return [round(x, 3) for x in values]


def _report(times_path: str) -> dict:
    """harness/measure_prover.py's report on the process that wrote times_path."""
    path = times_path[: -len(".times.json")] + ".json"
    return _json(path)["prover"] if os.path.exists(path) else {}


def _grind(path: str, env: str) -> dict:
    t = _json(path)
    g = t["grind"][0] if "grind" in t else t  # WASM runner, or native whir-open
    ms = g["grind_ms"]
    return {"kind": "grind", "env": env, "bits": g["bits"], **{k: round(v, 3) for k, v in stats(ms).items()},
            "mean": round(sum(ms) / len(ms), 3), "total_ms": round(sum(ms), 3),
            # The WASM runners search fixed sponge states and count every candidate hashed.
            "candidates_hashed": g.get("candidates_hashed")}


def _prove(path: str, kind: str, env: str, warmup: int) -> dict:
    """One prove unit: per-proof times (warm-up dropped) and their witness seeds, WASM module memory,
    process peak RSS."""
    t = _json(path)
    p = t["prove"][0] if "prove" in t else t  # WASM runner (warm-up already separate), or native
    row = {"kind": kind, "env": env, "config": p["label"], "feasible": p.get("feasible", True)}
    if row["feasible"]:
        if "prove" in t:  # the WASM runner proves seed 1 as its warm-up, then seeds 2, 3, ...
            ms, first = p["prove_ms"], 2
        else:  # whir-open bench --seed 1 proves seeds 1, 2, ..., and the first `warmup` are dropped
            ms, first = (p["prove_ms"][warmup:], 1 + warmup) if len(p["prove_ms"]) > warmup else (p["prove_ms"], 1)
        row.update({"prove_ms": _ms(ms), "seeds": list(range(first, first + len(ms))),
                    **{k: round(v, 3) for k, v in stats(ms).items()},
                    "memory_bytes": p.get("memory_bytes"), "peak_rss_bytes": _report(path).get("peak_rss_bytes")})
    return row


def zk_base_case_bits(report: str) -> float:
    """Plonky3's proven round-by-round bits for the hiding base case, from its debug report."""
    m = re.search(r"round_by_round: HidingErrorBound \{ bits: (?:Some\(([-\d.e]+)\)|None)", report)
    return max(0.0, float(m.group(1))) if m and m.group(1) else 0.0


def _zk(path: str) -> dict:
    z = _json(path)
    row = {"kind": "zk", "config": z["label"], "extension": "octic" if "octic" in os.path.basename(path) else "quintic",
           "zk_proof_bytes": z["zk_proof_bytes_postcard"], "zk_prove_ms": _ms(z["zk_prove_ms"]),
           "zk_prove_ms_median": round(z["zk_prove_ms_median"], 3),
           "base_case_bits": zk_base_case_bits(z["zk_base_case_report_debug"]),
           "peak_rss_bytes": _report(path).get("peak_rss_bytes")}
    if "plain_proof_bytes_postcard" in z:
        row.update({"plain_proof_bytes": z["plain_proof_bytes_postcard"], "plain_prove_ms": _ms(z["plain_prove_ms"]),
                    "plain_prove_ms_median": round(z["plain_prove_ms_median"], 3)})
    return row


def witnesses(proof) -> list[int]:
    """Every proof-of-work witness in a proof as `whir-open prove` exports it."""
    out = []
    if isinstance(proof, dict):
        for key, v in proof.items():
            if key.endswith("pow_witness"):
                out.append(v)
            elif key.endswith("pow_witnesses"):
                out.extend(v)
            else:
                out.extend(witnesses(v))
    elif isinstance(proof, list):
        for v in proof:
            out.extend(witnesses(v))
    return out


def _pow(directory: str) -> dict:
    """The candidates each timed proof hashed while grinding: one more than each witness."""
    seeds = proof_seeds(directory)
    return {"kind": "pow", "config": os.path.basename(directory), "seeds": seeds,
            "hashes": [sum(w + 1 for w in witnesses(_json(os.path.join(directory, f"proof_{i:03}.json")))) for i in range(len(seeds))]}


def summarize(raw: str) -> list[dict]:
    """One record per unit, plus the run's settings, machine and toolchain, each WASM build's download
    size and the timed proofs' grinding. Nothing machine-local (paths, user names) is kept."""
    run_path = os.path.join(raw, "run.json")
    run = _json(run_path) if os.path.exists(run_path) else {}
    warmup = run.get("warmup", 1)
    rows = []
    reports = sorted(glob.glob(os.path.join(raw, "*", "*.json")))
    prov = next((_json(p)["provenance"] for p in reports if not p.endswith(".times.json")), {})
    rows.append({"kind": "run", **run, "host": prov.get("host"), "tools": prov.get("tools"),
                 "git_commit": prov.get("git_commit"), "git_dirty": prov.get("git_dirty")})
    downloads = {}
    for directory in sorted(glob.glob(os.path.join(raw, "pow", "*", ""))):
        rows.append(_pow(directory.rstrip(os.sep)))
    for path in sorted(glob.glob(os.path.join(raw, "*", "*.times.json"))):
        part, unit = os.path.basename(os.path.dirname(path)), os.path.basename(path)[: -len(".times.json")]
        if part == "zk":
            rows.append(_zk(path))
            continue
        env = ENV.fullmatch(unit).group(1)
        rows.append(_grind(path, env) if part == "grind" else _prove(path, part, env, warmup))
        dl = _json(path).get("download")
        if dl and env not in downloads:  # the WASM runner lists every file a browser fetches
            downloads[env] = {"kind": "download", "env": env, "bytes": dl["bytes"], "gzip_bytes": dl["gzip9_bytes"]}
    return rows + [downloads[e] for e in sorted(downloads)]


def rows(path: str) -> list[dict]:
    """The summary records, from results/timing.json or straight from a raw directory."""
    return summarize(path) if os.path.isdir(path) else _json(path)


def pow_hashes(records: list[dict]) -> dict:
    """configuration -> {seed: candidates hashed while grinding}"""
    return {r["config"]: dict(zip(r["seeds"], r["hashes"])) for r in records if r["kind"] == "pow"}


def envs(records: list[dict]) -> dict:
    """env -> {"grind": {bits: (instances, mean ms)}, "rate": hashes per second,
    "base": {(k, lir): record}, "confirm": {name: record}, "download": record}"""
    out: dict[str, dict] = {}
    counted: dict[str, list] = {}
    for r in records:
        if r["kind"] == "grind":
            out.setdefault(r["env"], {}).setdefault("grind", {})[r["bits"]] = (r["n"], r["mean"])
            if r["candidates_hashed"] and r["bits"] >= 20:
                counted.setdefault(r["env"], []).append((r["candidates_hashed"], r["total_ms"]))
        elif r["kind"] == "base":
            k, lir = map(int, re.match(r"k(\d+)_lir(\d+)_", r["config"]).groups())
            out.setdefault(r["env"], {}).setdefault("base", {})[(k, lir)] = r
        elif r["kind"] == "confirm":
            out.setdefault(r["env"], {}).setdefault("confirm", {})[r["config"]] = r
        elif r["kind"] == "download":
            out.setdefault(r["env"], {})["download"] = r
    for env, e in out.items():
        g = e.get("grind", {})
        if env in counted:
            # Hashes counted: the rate is exact over every instance of 20 bits or more.
            e["rate"] = sum(h for h, _ in counted[env]) / (sum(ms for _, ms in counted[env]) / 1e3)
        elif g:
            # Not counted: a b-bit instance costs 2^b hashes on average, and the 20-bit instances
            # are many and long enough that per-instance overhead is negligible.
            b = 20 if 20 in g else max(g)
            e["rate"] = 2.0 ** b / (g[b][1] / 1e3)
    return out


def hashes(grinding_bits: list[int]) -> float:
    return sum(2.0 ** b for b in grinding_bits)


@functools.lru_cache(maxsize=None)
def _grinding_draws(grinding_bits: tuple) -> list[float]:
    """20,000 draws, sorted, of the candidates one proof hashes while grinding. A b-bit search needs
    a geometrically distributed number of candidates with mean 2^b: exponential, to within 2^-b."""
    rng = random.Random(1)
    return sorted(sum(rng.expovariate(1.0) * 2.0 ** b for b in grinding_bits) for _ in range(20000))


def grinding_hashes_quantile(grinding_bits: list[int], q: float) -> float:
    draws = _grinding_draws(tuple(grinding_bits))
    return draws[int(q * (len(draws) - 1))]


def derived_ms(env: dict, row: dict, base_row: dict | None) -> float | None:
    """A configuration's time from the median of the same witness size and rate at a 16-bit budget,
    with that run's expected grinding swapped for this configuration's at the environment's hash
    rate. bench.sh uses it to choose the configurations to time end to end."""
    base = env.get("base", {}).get((row["k"], row["lir"]))
    if not base or not base.get("feasible") or not env.get("rate") or base_row is None:
        return None
    return base["median"] + (hashes(row["grinding_bits"]) - hashes(base_row["grinding_bits"])) / env["rate"] * 1e3


def fixed_ms(unit: dict | None, pow_by_seed: dict | None, grinding_bits: list[int], rate: float, exact: bool) -> float | None:
    """The deterministic part of a prove unit's time: the median over its timed proofs of each one's
    time less its own grinding at the measured rate (bench.sh's pow part records the proofs'
    witnesses). Unless `exact`, a unit without them falls back to its median less its expected
    grinding, which is close only when grinding is a small part of the time."""
    if not unit or not unit.get("feasible") or not rate:
        return None
    if pow_by_seed and all(s in pow_by_seed for s in unit.get("seeds", [None])):
        return stats([t - pow_by_seed[s] / rate * 1e3 for s, t in zip(unit["seeds"], unit["prove_ms"])])["median"]
    return None if exact else unit["median"] - hashes(grinding_bits) / rate * 1e3


def client_ms(env: dict, row: dict, base_row: dict | None, pows: dict) -> dict | None:
    """One proof's client time for a configuration in an environment: the median and 95th
    percentile over proofs, and the mean. The deterministic part comes from the configuration's own
    timed proofs where the benchmark confirmed it ("timed"), else from the same witness size and rate
    at a 16-bit budget ("derived", which assumes the rest of the prover costs the same); grinding adds
    the configuration's own distribution at the environment's measured hash rate."""
    rate = env.get("rate")
    unit = env.get("confirm", {}).get(row["name"])
    fixed, basis = fixed_ms(unit, pows.get(row["name"]), row["grinding_bits"], rate, exact=True), "timed"
    if fixed is None and base_row is not None:
        unit = env.get("base", {}).get((row["k"], row["lir"]))
        fixed, basis = fixed_ms(unit, pows.get(base_row["name"]), base_row["grinding_bits"], rate, exact=False), "derived"
    if fixed is None:
        return None
    g = row["grinding_bits"]
    return {"median": fixed + grinding_hashes_quantile(g, 0.5) / rate * 1e3,
            "p95": fixed + grinding_hashes_quantile(g, 0.95) / rate * 1e3,
            "mean": fixed + hashes(g) / rate * 1e3, "grinding_ms": hashes(g) / rate * 1e3,
            "basis": basis, "unit": unit}


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] != "summarize":
        raise SystemExit(__doc__)
    write_rows(sys.argv[3], summarize(sys.argv[2]))
