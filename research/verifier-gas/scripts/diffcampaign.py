#!/usr/bin/env python3
"""Differential campaign: original vs optimized HidingFriVerifier on `anvil --network monad`.

    python3 -I diffcampaign.py --base <repo@main, built> --opt <repo, built> --configs <configs.json>
                               --fixtures <dir> --out <file.jsonl> [--mutations 64] [--only NAME]

For every exporter fixture under `<fixtures>/<name>/seed<k>/`, deploys both verifiers with the same
constructor config, checks both accept the honest opening, then applies random mutations to the
calldata (single-byte XOR anywhere past the selector, little-endian `x + p` and random 4-byte
rewrites of proof field elements from `layout.json`) and checks both verifiers make the same
accept/reject decision. Appends one JSON line per fixture.
"""

import argparse
import glob
import json
import os
import random
import subprocess
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--opt", required=True)
    ap.add_argument("--configs", required=True)
    ap.add_argument("--fixtures", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--mutations", type=int, default=64)
    ap.add_argument("--only", default=None)
    a = ap.parse_args()

    sys.path.insert(0, os.path.join(a.opt, "scripts"))
    import bench_fixtures as bf  # noqa: E402
    import monad_bench as mb  # noqa: E402
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from gasbench import calldata_offsets  # noqa: E402

    def art(repo):
        return json.load(open(os.path.join(repo, "out", "HidingFriVerifier.sol", "HidingFriVerifier.json")))

    arts = {"base": art(a.base), "opt": art(a.opt)}
    selector = bytes.fromhex(subprocess.check_output(
        ["cast", "sig", "verifyOpening(bytes32,bytes32[],bytes,bytes)"], text=True).strip()[2:])
    names = [c["name"] for c in json.load(open(a.configs))]
    out = open(a.out, "a")
    total_disagree = 0
    with mb.local_monad() as node:
        for name in names:
            if a.only and a.only not in name:
                continue
            for fxdir in sorted(glob.glob(os.path.join(a.fixtures, name, "seed*"))):
                fx = json.load(open(os.path.join(fxdir, "fixture.json")))
                layout = json.load(open(os.path.join(fxdir, "layout.json")))
                addr = {}
                for k, ar in arts.items():
                    code = bytes.fromhex(ar["bytecode"]["object"][2:]) + bf.encode_constructor(ar, fx["config"])
                    addr[k] = node.deploy(code)["contract_address"]
                data = bf.encode_verify_opening(selector, fx)
                honest = {k: node.call_ok(addr[k], data) for k in addr}
                _, proof_base = calldata_offsets(fx)
                rng = random.Random(fxdir)
                tried = agree = accepted = 0
                kinds = {"byte": 0, "addp": 0, "rewrite": 0}
                for m in range(a.mutations):
                    buf = bytearray(data)
                    kind = ("byte", "addp", "rewrite")[m % 3]
                    if kind == "byte":
                        pos = rng.randrange(4, len(buf))
                        buf[pos] ^= rng.randrange(1, 256)
                    else:
                        f = rng.choice(layout)
                        off = proof_base + f["offset"]
                        x = int.from_bytes(buf[off:off + 4], "little")
                        if kind == "addp":
                            y = x + int(f["modulus"])
                            if y >= 1 << 32:
                                continue
                        else:
                            y = rng.randrange(0, 1 << 32) if rng.random() < 0.5 else rng.randrange(0, int(f["modulus"]))
                        buf[off:off + 4] = y.to_bytes(4, "little")
                    r = {k: node.call_ok(addr[k], bytes(buf)) for k in addr}
                    tried += 1
                    kinds[kind] += 1
                    agree += r["base"] == r["opt"]
                    accepted += r["opt"]
                total_disagree += tried - agree
                rec = {"name": name, "fixture": os.path.relpath(fxdir, a.fixtures), "honest": honest,
                       "mutations": tried, "kinds": kinds, "agree": agree, "accepted_mutants": accepted}
                out.write(json.dumps(rec) + "\n")
                out.flush()
                print(f"{name:46s} {os.path.basename(fxdir):7s} honest base={honest['base']} opt={honest['opt']}  "
                      f"agree {agree}/{tried}  accepted mutants {accepted}", flush=True)
    print(f"TOTAL disagreements: {total_disagree}")
    return 1 if total_disagree else 0


if __name__ == "__main__":
    sys.exit(main())
