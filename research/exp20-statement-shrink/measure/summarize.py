#!/usr/bin/env python3
"""Join Experiment 20's measurements with the model's predictions.

    python3 -I summarize.py <results-dir> > measured.json

Reads from <results-dir>:
  bench_k.json                 Keccak shape stand-ins (`WideAir`, 441 columns, degree 4) on anvil --network monad
  bench_p2r.json               Poseidon2PathAir, generator's straight-line evaluator (runtime over 128 KiB;
                               measured on anvil with the code-size limit lifted)
  bench_inl_*.json             Poseidon2PathAir, deployable table-driven evaluator (vm_p2.py --inline)
  bench_p2v.json, bench_p2c.json   the same with one Yul function call per operation (vm_p2.py)
  bench_p2v_solidity_interp.json   the same interpreter written in Solidity
  bench_dup.json               control: every operation run executed twice (vm_p2.py --dup)
  bench_pow_*.json             Poseidon2PathAir at 128 bits with heavier grinding (query PoW 26/28), deployable evaluator
  bench_wide_*.json            cost stand-ins for query PoW 30/32 (needs a two-element PoW witness): the same FRI
                               shape with query PoW 24 (keys ending in S); the PoW check costs the same at any bit count
  bench_l0_*.json              Poseidon2PathL0Air (the withdrawal's L0 branch for batched deposits), deployable evaluator
  depgas.json                  tree inserts (Keccak-256 4-ary depth 16; Poseidon2 binary depth 32)
  depgas_batch.json            batched deposits: L0 append, B-leaf compaction, snapshot check (B = 32, 64)
  grindrate.jsonl              native Keccak-256 grinding rate on the timing cores (exp15 grind)
  native-timing.jsonl          exp15 streaming prover, native, 4 cores
  browser/*.json               the same prover in headless Chromium, 4 threads (wasm32 + simd128)
  jobs_model.json, model_hiding_picks.json   the cost model's predictions for the same jobs

Keccak rows are measured on `WideAir`; their full-statement figures add experiment 13's constraint
evaluation (measured op counts x measured op gas, 4.03M) and are labelled `estimated_from_measured`.
Prover times are medians over all successful runs of a (job, seed, FRI configuration).
"""

import glob
import json
import os
import statistics
import sys

KECCAK_CONSTRAINT_GAS = 4_029_754  # register-file AIR: measured op counts x measured op gas
TOKENS_PER_BYTE = 3.979


def charged(exec_gas, calldata):
    t = TOKENS_PER_BYTE * calldata
    return 21_000 + max(4 * t + exec_gas, 10 * t)


def load(d, name):
    p = os.path.join(d, name)
    return json.load(open(p)) if os.path.exists(p) else []


def gas_row(r):
    sp = r["split_first_proof"]
    return {
        "air": r["air"], "contract": r["contract"], "proof_bytes": r["proof_bytes"],
        "calldata_bytes_max": r["calldata_bytes_max"], "charged_gas_max": r["charged_gas_max"],
        "execution_gas_max": r["execution_gas_max"], "gas_spread_pct": r["gas_spread_pct"],
        "pcs_execution_gas": sp["pcs_only_execution_gas"],
        "stark_side_execution_gas": sp["derived_stark_side_execution_gas"],
        "runtime_bytes": r["deployment"]["runtime_bytes"],
        "exceeds_code_limit": r["deployment"]["exceeds_code_limit"],
        "proofs_measured": r["proofs_measured"], "rejection": r["rejection"],
    }


def fri_key(job):
    f = job["fri"]
    return f"b{f['log_blowup']}q{f['num_queries']}a{f['max_log_arity']}f{f['log_final_poly_len']}g{f['pow_bits']}"


def job_base(name):
    head, _, tail = name.rpartition("/")
    return head if tail.startswith("s") and tail[1:].isdigit() else name


def main():
    d = sys.argv[1]
    model = load(d, "model_hiding_picks.json") or {}
    out = {
        "labels": {
            "measured": "anvil --network monad (gas_limit billing) / native / headless Chromium on the measurement machine",
            "estimated_from_measured": "measured stand-in plus estimated constraint evaluation",
            "lower_bound_not_deployable": "runtime exceeds the 128 KiB code limit; measured with the limit lifted",
        },
        "keccak_standins": {}, "poseidon2_path": {}, "prover": {}, "deposit": load(d, "depgas.json") or None,
    }
    for r in load(d, "bench_k.json"):
        name = r["contract"].replace("StarkVerifier", "")
        row = gas_row(r)
        row["statement_charged_estimated_from_measured"] = round(
            charged(r["execution_gas_max"] + KECCAK_CONSTRAINT_GAS, r["calldata_bytes_max"]))
        m = model.get(name)
        if m:
            row["model"] = m
            row["model_over_measured"] = {
                "proof_bytes": round(m["proof_bytes"] / r["proof_bytes"], 3),
                "charged_statement": round(m["charged"] / row["statement_charged_estimated_from_measured"], 3),
            }
        out["keccak_standins"][name] = row

    variants = [
        ("straight_line", "bench_p2r.json", "R"),
        ("yul_vm_calls", "bench_p2v.json", "V"),
        ("yul_vm_calls", "bench_p2c.json", "V"),
        ("solidity_interpreter", "bench_p2v_solidity_interp.json", "V"),
        ("control_double_pass", "bench_dup.json", "D"),
    ] + [("deployable_inline_vm", os.path.basename(f), "I")
         for pat in ("bench_inl_*.json", "bench_pow_*.json", "bench_wide_*.json") for f in sorted(glob.glob(os.path.join(d, pat)))]
    for kind, fname, suffix in variants:
        for r in load(d, fname):
            base = r["contract"].replace("StarkVerifier", "")
            base = base[: -len(suffix)] if base.endswith(suffix) else base
            entry = out["poseidon2_path"].setdefault(base, {"fri": r["config"], "evaluators": {}})
            entry["evaluators"][kind] = gas_row(r)
            if kind == "straight_line" and base in model:
                entry["model"] = model[base]
    for entry in out["poseidon2_path"].values():
        ev = entry["evaluators"]
        if "straight_line" in ev and "deployable_inline_vm" in ev:
            entry["deployable_minus_straight_line_charged"] = (
                ev["deployable_inline_vm"]["charged_gas_max"] - ev["straight_line"]["charged_gas_max"])
        if "model" in entry and "straight_line" in ev:
            entry["model_over_measured_straight_line"] = {
                "proof_bytes": round(entry["model"]["proof_bytes"] / ev["straight_line"]["proof_bytes"], 3),
                "charged": round(entry["model"]["charged"] / ev["straight_line"]["charged_gas_max"], 3),
            }

    out["poseidon2_path_l0_branch"] = {}
    for f in sorted(glob.glob(os.path.join(d, "bench_l0_*.json"))):
        for r in load(d, os.path.basename(f)):
            name = r["contract"].replace("StarkVerifier", "")[:-1]
            row = gas_row(r)
            row["fri"] = r["config"]
            base = out["poseidon2_path"].get(name.replace("P2L0", "P2", 1), {}).get("evaluators", {}).get(
                "deployable_inline_vm")
            if base:
                row["minus_without_l0_branch"] = {k: row[k] - base[k] for k in (
                    "proof_bytes", "calldata_bytes_max", "charged_gas_max", "execution_gas_max",
                    "pcs_execution_gas", "stark_side_execution_gas")}
            out["poseidon2_path_l0_branch"][name] = row
    out["deposit_batched"] = load(d, "depgas_batch.json") or None
    gp = os.path.join(d, "grindrate.jsonl")
    out["grind_rate_native"] = [
        {k: g[k] for k in ("job", "threads", "hashes", "total_ms", "hashes_per_s")}
        for g in (json.loads(x) for x in open(gp) if x.strip())] if os.path.exists(gp) else None

    jm = load(d, "jobs_model.json") or {}
    prover = {}

    def slot(j):
        key = f"{job_base(j['name'])}|seed{j['seed']}|{fri_key(j)}"
        return prover.setdefault(key, {"job": job_base(j["name"]), "layout": j["layout"], "shape": j["shape"],
                                       "fri": j["fri"], "seed": j["seed"], "native": [], "native_failed": 0,
                                       "chromium": [], "chromium_failed": 0})

    for line in open(os.path.join(d, "native-timing.jsonl")):
        rec = json.loads(line)
        p = slot(rec["job"])
        if rec.get("ok"):
            p["native"].append({"prove_ms": rec["prove_ms"], "peak_rss_bytes": rec["peak_rss_bytes"],
                                "proof_bytes": rec["proof_bytes"]})
        else:
            p["native_failed"] += 1
    for f in sorted(glob.glob(os.path.join(d, "browser", "*.json"))):
        for item in json.load(open(f)).get("results", []):
            p = slot(item["job"])
            if item["ok"]:
                p["chromium"].append({"prove_ms": item["proveMs"], "peak_memory_bytes": item["peakMemoryBytes"],
                                      "proof_bytes": item["proofBytes"]})
            else:
                p["chromium_failed"] += 1
    for key, p in sorted(prover.items()):
        nat, br = p.pop("native"), p.pop("chromium")
        p["native_runs"], p["chromium_runs"] = len(nat), len(br)
        p["native_ms_median"] = statistics.median(x["prove_ms"] for x in nat) if nat else None
        p["native_peak_rss_mib"] = round(max(x["peak_rss_bytes"] for x in nat) / 2**20, 1) if nat else None
        p["chromium_ms_median"] = statistics.median(x["prove_ms"] for x in br) if br else None
        p["chromium_peak_memory_mib"] = round(max(x["peak_memory_bytes"] for x in br) / 2**20, 1) if br else None
        p["proof_bytes"] = (nat or br)[0]["proof_bytes"] if (nat or br) else None
        p["chromium_within_10s"] = p["chromium_ms_median"] <= 10_000 if br else None
        if p["job"] in jm:
            p["model"] = jm[p["job"]]
        out["prover"][key] = p
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
