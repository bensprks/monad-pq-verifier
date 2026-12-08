#!/usr/bin/env python3
"""Measure HidingFriVerifier on local Monad (`anvil --network monad`) for exporter-generated openings.

    python3 -I gasbench.py --repo <repo> --exporter <monad-pq-prover> --configs <configs.json>
                           --out <dir> [--seeds 1..N] [--only NAME] [--mutations 32]

`configs.json` is a list of {"name", "args": [exporter flags], "seeds": N}. Each config gets one
deployment of the repo's compiled verifier and `seeds` independent proofs (exporter `--seed`
1..N). Reports charged gas (`gas_limit` billing), spread across proofs, random calldata
mutations and little-endian `x + p` re-encodings of every field element in the first proof.
Writes `<out>/<name>.json` (measurement) and appends to `<out>/results.jsonl`.
"""

import argparse
import json
import os
import random
import subprocess
import sys


def load_repo_modules(repo):
    sys.path.insert(0, os.path.join(repo, "scripts"))
    import bench_fixtures as bf  # noqa: E402
    import monad_bench as mb  # noqa: E402
    return bf, mb


def export(exporter, args, seed, outdir):
    fx_path = os.path.join(outdir, "fixture.json")
    if not os.path.exists(fx_path):
        cmd = [exporter] + [str(a) for a in args] + ["--seed", str(seed), "--out-dir", outdir]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode:
            sys.exit(f"exporter failed: {' '.join(cmd)}\n{r.stderr[-3000:]}")
    fx = json.load(open(fx_path))
    layout = json.load(open(os.path.join(outdir, "layout.json")))
    return fx, layout


def calldata_offsets(fx):
    """Byte offsets of claims and proof payloads inside the ABI-encoded calldata."""
    n_com = len(fx["commitments"])
    claims_len = len(bytes.fromhex(fx["claims"][2:]))
    off_coms = 4 + 128
    off_claims = off_coms + 32 + 32 * n_com
    claims_payload = off_claims + 32
    off_proof = claims_payload + claims_len + (-claims_len % 32)
    return claims_payload, off_proof + 32


def le_noncanonical(calldata, proof_base, layout, limit, rng):
    picks = layout if limit is None or len(layout) <= limit else rng.sample(layout, limit)
    for f in picks:
        off = proof_base + f["offset"]
        x = int.from_bytes(calldata[off:off + 4], "little")
        y = x + int(f["modulus"])
        if y >= 1 << 32:
            continue
        out = bytearray(calldata)
        out[off:off + 4] = y.to_bytes(4, "little")
        yield bytes(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--exporter", required=True)
    ap.add_argument("--configs", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--fixtures", help="fixture cache dir (default <out>/fixtures)")
    ap.add_argument("--only", default=None)
    ap.add_argument("--mutations", type=int, default=32)
    ap.add_argument("--noncanonical", type=int, default=64, help="max x+p re-encodings per config (-1: all)")
    ap.add_argument("--seeds", type=int, default=None, help="override per-config seed count")
    ap.add_argument("--label", default="")
    a = ap.parse_args()

    bf, mb = load_repo_modules(a.repo)
    art = json.load(open(os.path.join(a.repo, "out", "HidingFriVerifier.sol", "HidingFriVerifier.json")))
    bytecode = bytes.fromhex(art["bytecode"]["object"][2:])
    selector = bytes.fromhex(subprocess.check_output(
        ["cast", "sig", "verifyOpening(bytes32,bytes32[],bytes,bytes)"], text=True).strip()[2:])
    fxroot = a.fixtures or os.path.join(a.out, "fixtures")
    os.makedirs(a.out, exist_ok=True)
    configs = json.load(open(a.configs))
    for c in configs:
        if a.only and a.only not in c["name"]:
            continue
        nseeds = a.seeds or c.get("seeds", 1)
        fixtures = []
        for s in range(1, nseeds + 1):
            fixtures.append(export(a.exporter, c["args"], s, os.path.join(fxroot, c["name"], f"seed{s}")))
        cfg = fixtures[0][0]["config"]
        initcode = bytecode + bf.encode_constructor(art, cfg)
        calls = [bf.encode_verify_opening(selector, fx) for fx, _ in fixtures]
        rep = mb.measure(initcode, calls, mutations=a.mutations)

        # Structured x+p re-encodings of every proof field element (little-endian lanes).
        fx0, layout0 = fixtures[0]
        _, proof_base = calldata_offsets(fx0)
        rng = random.Random(0)
        variants = list(le_noncanonical(calls[0], proof_base, layout0,
                                        None if a.noncanonical < 0 else a.noncanonical, rng))
        with mb.local_monad() as node:
            addr = node.deploy(initcode)["contract_address"]
            nc_rej = sum(1 for v in variants if not node.call_ok(addr, v))
        rep["noncanonical"] = {"tried": len(variants), "rejected": nc_rej}

        rec = {
            "name": c["name"], "label": a.label, "args": c["args"], "config": cfg,
            "proof_bytes": fx0["proof_bytes"], "claims_bytes": fx0["claims_bytes"],
            "proof_bytes_max": max(fx["proof_bytes"] for fx, _ in fixtures),
            "monad": rep,
        }
        json.dump(rec, open(os.path.join(a.out, f"{c['name']}.json"), "w"), indent=1)
        with open(os.path.join(a.out, "results.jsonl"), "a") as fh:
            fh.write(json.dumps(rec) + "\n")
        spread = rep["gas_spread"] / rep["gas_used_max"] * 100
        print(f"{c['name']:44s} proof {fx0['proof_bytes']:7,d} B  calldata {rep['bytes_max']:7,d} B  "
              f"charged_max {rep['charged_gas_max']:>11,}  exec_max {rep['execution_gas_max'] or 0:>11,}  "
              f"spread {spread:4.2f}% (n={nseeds})  mut {rep['mutations']['rejected']}/{rep['mutations']['tried']}  "
              f"x+p {nc_rej}/{len(variants)}  runtime {rep['deployment']['runtime_bytes']:,} B  "
              f"deploy {rep['deployment']['gas_used']:,}", flush=True)


if __name__ == "__main__":
    main()
