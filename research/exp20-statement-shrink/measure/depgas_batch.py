#!/usr/bin/env python3
"""Batched-deposit gas on local Monad (`anvil --network monad`, gas_limit billing).

    python3 -I depgas_batch.py <repo> <depgas-project> <out.json>

For L0Pool32 and L0Pool64 (gen_batch.py), fresh (`start = 0`) and long-lived (`start` large,
storage pre-populated): 2 epochs of B deposits each, both compactions, and the withdrawal-side
snapshot check for k = 1 and k = B entries. Records charged gas, and execution gas where the
EIP-7623 floor does not bind.
"""

import json
import os
import random
import statistics
import subprocess
import sys

sys.path.insert(0, os.path.join(sys.argv[1], "scripts"))
import monad_bench as mb  # noqa: E402

PROJ = sys.argv[2]
OUT = sys.argv[3]
P = 0x7F000001


def sel(sig):
    return bytes.fromhex(subprocess.check_output(["cast", "sig", sig], text=True).strip()[2:])


def word(n):
    return n.to_bytes(32, "big")


def stats_of(tx, data):
    st = mb.calldata_stats(data)
    floor = tx["gas_used"] == st["floor_gas"]
    return {"charged": tx["charged_gas"], "gas_used": tx["gas_used"], "calldata_bytes": st["bytes"],
            "floor_binds": floor, "execution": None if floor else tx["gas_used"] - st["standard_intrinsic_gas"],
            "standard_intrinsic": st["standard_intrinsic_gas"]}


def main():
    rng = random.Random(20)
    res = {}
    with mb.local_monad() as node:
        for B in (32, 64):
            for label, start in (("fresh", 0), ("long_lived", 0x2F5A_0000 >> (B.bit_length() - 1))):
                code = mb.read_initcode(os.path.join(PROJ, "out", "Batch.sol", f"L0Pool{B}.json")) + word(start)
                dep = node.deploy(code)
                addr = dep["contract_address"]
                deposits, compactions, snaps = [], [], {}
                for ep in range(2):
                    entries = []
                    for _ in range(B):
                        note = sum(rng.randrange(P) << (32 * i) for i in range(8))
                        meta = (rng.randrange(P) << 224) | (rng.randrange(P) << 192)
                        entries.append((note, meta))
                        data = sel("deposit(uint256,uint256)") + word(note) + word(meta)
                        deposits.append(stats_of(node.transact(addr, data), data))
                    e = start + ep
                    if ep == 0:
                        for k in (1, B):
                            data = (sel("checkSnapshot(uint256,uint256[2][])") + word(e) + word(64) + word(k)
                                    + b"".join(word(n) + word(m) for n, m in entries[:k]))
                            ok = node.rpc("eth_call", {"from": node.sender, "to": addr, "data": "0x" + data.hex()}, "latest")
                            assert int(ok, 16) == 1, "snapshot check failed"
                            snaps[k] = stats_of(node.transact(addr, data), data)
                    data = sel(f"compact(uint256[2][{B}])") + b"".join(word(n) + word(m) for n, m in entries)
                    compactions.append(stats_of(node.transact(addr, data), data))
                ch = [x["charged"] for x in deposits]
                comp = [x["charged"] for x in compactions]
                row = {
                    "B": B, "runtime_bytes": dep["runtime_bytes"],
                    "deposit_charged_median": statistics.median(ch), "deposit_charged_min": min(ch),
                    "deposit_charged_max": max(ch), "deposit_charged_mean": statistics.mean(ch),
                    "deposit_execution_median": statistics.median(x["execution"] for x in deposits if x["execution"] is not None),
                    "compactions": compactions,
                    "compaction_charged_mean": statistics.mean(comp),
                    "compaction_per_deposit": statistics.mean(comp) / B,
                    "deposit_plus_compaction_share": statistics.mean(ch) + statistics.mean(comp) / B,
                    "snapshot_check": snaps,
                }
                res[f"L0Pool{B}/{label}"] = row
                print(B, label, {k: v for k, v in row.items() if k not in ("compactions", "snapshot_check")},
                      [c["charged"] for c in compactions], {k: (v["charged"], v["execution"]) for k, v in snaps.items()},
                      flush=True)
    json.dump(res, open(OUT, "w"), indent=1)


if __name__ == "__main__":
    main()
