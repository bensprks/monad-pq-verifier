#!/usr/bin/env python3
"""Deposit-side tree cost on local Monad (`anvil --network monad`, gas_limit billing).

    python3 -I depgas.py <repo> <depgas-project> <out.json>

Deploys `P2Tree` (Poseidon2-KoalaBear-16, binary, depth 32) and `Keccak4Tree` (Keccak-256, 4-ary,
depth 16), each fresh (`start = 0`) and long-lived (`start` large, storage pre-populated), sends
64 inserts to each and records charged gas per insert. `P2Bench` gives gas per compression.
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


def sel(sig):
    return bytes.fromhex(subprocess.check_output(["cast", "sig", sig], text=True).strip()[2:])


def word(n):
    return n.to_bytes(32, "big")


def initcode(name, *args):
    code = mb.read_initcode(os.path.join(PROJ, "out", "Trees.sol", f"{name}.json"))
    return code + b"".join(word(a) for a in args)


def main():
    rng = random.Random(20)
    res = {"inserts": {}, "compress": {}}
    with mb.local_monad() as node:
        for name, sig, digest_bits in (("P2Tree", "insert(uint256)", 248), ("Keccak4Tree", "insert(bytes32)", 256)):
            for label, start in (("fresh", 0), ("long_lived", 0x2F5A_0000)):
                dep = node.deploy(initcode(name, start))
                addr = dep["contract_address"]
                gas = []
                for _ in range(64):
                    leaf = rng.getrandbits(digest_bits)
                    if name == "P2Tree":  # 8 canonical KoalaBear elements, 32-bit lanes
                        leaf = sum((rng.randrange(0x7F000001) << (32 * i)) for i in range(8))
                    r = node.transact(addr, sel(sig) + word(leaf))
                    gas.append(r["charged_gas"])
                res["inserts"][f"{name}/{label}"] = {
                    "runtime_bytes": dep["runtime_bytes"], "n": len(gas),
                    "charged_median": statistics.median(gas), "charged_min": min(gas), "charged_max": max(gas),
                    "charged_mean": statistics.mean(gas),
                }
                print(name, label, res["inserts"][f"{name}/{label}"], flush=True)
        dep = node.deploy(mb.read_initcode(os.path.join(PROJ, "out", "Trees.sol", "P2Bench.json")))
        addr = dep["contract_address"]
        est = {}
        for n in (0, 1, 32, 64):
            data = sel("run(uint256,uint256)") + word(n) + word(12345)
            est[n] = int(node.rpc("eth_estimateGas", {"from": node.sender, "to": addr, "data": "0x" + data.hex()}), 16)
        res["compress"] = {"estimate_by_n": est, "per_compression": (est[64] - est[0]) / 64,
                           "per_compression_32": (est[32] - est[0]) / 32}
        print("compress", res["compress"], flush=True)
    json.dump(res, open(OUT, "w"), indent=1)


if __name__ == "__main__":
    main()
