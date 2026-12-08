#!/usr/bin/env python3
"""Per-section execution-gas attribution from a profiling build of HidingFriVerifier.

    python3 -I profile.py --repo <instrumented repo, built> --buckets <buckets.json>
                          --configs <configs.json> --fixtures <dir> --out <file.jsonl> [--seeds N]

The profiling build ends `verifyOpening` with `return(0x400000, 0x800)`: 64 words, word `k` =
gas charged to bucket `k` (see `buckets.json`). Each opening is replayed with `eth_call` on
`anvil --network monad`, so bucket gas uses Monad's opcode and memory pricing. Checkpoints
add a few gas each and move all memory expansion to the first checkpoint (the profile area
sits at 4 MiB), so totals exceed the uninstrumented execution gas by a small amount.
"""

import argparse
import json
import os
import subprocess
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--buckets", required=True)
    ap.add_argument("--configs", required=True)
    ap.add_argument("--fixtures", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--seeds", type=int, default=1)
    ap.add_argument("--only", default=None)
    ap.add_argument("--label", default="")
    a = ap.parse_args()

    sys.path.insert(0, os.path.join(a.repo, "scripts"))
    import bench_fixtures as bf  # noqa: E402
    import monad_bench as mb  # noqa: E402

    names = json.load(open(a.buckets))
    art = json.load(open(os.path.join(a.repo, "out", "HidingFriVerifier.sol", "HidingFriVerifier.json")))
    bytecode = bytes.fromhex(art["bytecode"]["object"][2:])
    selector = bytes.fromhex(subprocess.check_output(
        ["cast", "sig", "verifyOpening(bytes32,bytes32[],bytes,bytes)"], text=True).strip()[2:])
    out = open(a.out, "a")
    with mb.local_monad() as node:
        for c in json.load(open(a.configs)):
            if a.only and a.only not in c["name"]:
                continue
            for s in range(1, a.seeds + 1):
                fx_path = os.path.join(a.fixtures, c["name"], f"seed{s}", "fixture.json")
                if not os.path.exists(fx_path):
                    continue
                fx = json.load(open(fx_path))
                addr = node.deploy(bytecode + bf.encode_constructor(art, fx["config"]))["contract_address"]
                data = bf.encode_verify_opening(selector, fx)
                ret = node.rpc("eth_call", {"from": node.sender, "to": addr, "data": "0x" + data.hex()}, "latest")
                raw = bytes.fromhex(ret[2:])
                words = [int.from_bytes(raw[32 * k:32 * k + 32], "big") for k in range(64)]
                buckets = {names[str(k)]: words[k] for k in range(64) if str(k) in names}
                stray = {k: words[k] for k in range(64) if str(k) not in names and words[k]}
                rec = {"name": c["name"], "seed": s, "label": a.label, "config": fx["config"],
                       "proof_bytes": fx["proof_bytes"], "buckets": buckets, "stray": stray,
                       "total": sum(words[k] for k in range(64) if k < 60)}
                out.write(json.dumps(rec) + "\n")
                out.flush()
                top = sorted(buckets.items(), key=lambda kv: -kv[1])[:6]
                print(f"{c['name']:44s} s{s} total {rec['total']:>10,}  " +
                      "  ".join(f"{k}={v / rec['total'] * 100:.1f}%" for k, v in top), flush=True)


if __name__ == "__main__":
    main()
