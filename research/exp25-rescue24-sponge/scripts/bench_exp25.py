#!/usr/bin/env python3
"""Real Monad gas benchmarks (`anvil --network monad`, gas_limit billing) for Experiment 25:
Athena RESCUE(p, 24, 8) true capacity-8 sponge (`Rescue24HintedSwar`).

Measures:
  1. Single compression (`compressHinted`) & chained compressions (`run(n, ...)` for n = 0, 1, 32, 64)
  2. Depth-32 single tree insert (`fresh` and `long_lived`, 16 inserts each)
  3. Batched L0 -> L1 compaction (`B = 32` and `B = 64`, `fresh` and `long_lived`, 2 epochs each)
  4. Runtime bytecode sizes (all checked < 128 KiB Monad limit)
"""

import json
import os
import random
import statistics
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
REPO_ROOT = os.path.abspath(os.path.join(ROOT, "..", ".."))
sys.path.insert(0, os.path.join(REPO_ROOT, "scripts"))
sys.path.insert(0, HERE)
import monad_bench as mb  # noqa: E402
from gen_contracts import DOMAIN_LEAF, DOMAIN_NODE, P, compress24, compute_zeros, pack8  # noqa: E402

PROJ = os.path.join(ROOT, "contracts")
OUT = os.path.join(ROOT, "results", "bench_monad_exp25_deposit.json")


def sel(sig):
    return bytes.fromhex(subprocess.check_output(["cast", "sig", sig], text=True).strip()[2:])


def word(n):
    return n.to_bytes(32, "big")


def abi_bytes(b):
    pad = (32 - (len(b) % 32)) % 32
    return word(len(b)) + b + (b"\x00" * pad)


def stats_of(tx, data):
    st = mb.calldata_stats(data)
    floor = tx["gas_used"] == st["floor_gas"]
    return {
        "charged": tx["charged_gas"],
        "gas_used": tx["gas_used"],
        "calldata_bytes": st["bytes"],
        "floor_gas": st["floor_gas"],
        "floor_binds": floor,
        "execution": None if floor else tx["gas_used"] - st["standard_intrinsic_gas"],
        "standard_intrinsic": st["standard_intrinsic_gas"],
    }


def make_run_calldata(n, x0):
    x = x0
    hints = bytearray()
    for i in range(n):
        x, h = compress24(x, x ^ i, DOMAIN_NODE)
        hints += h
    data = sel("run(uint256,uint256,bytes)") + word(n) + word(x0) + word(96) + abi_bytes(bytes(hints))
    return data, x


def bench_compress(node, rng):
    l0 = pack8([rng.randrange(P) for _ in range(8)])
    r0 = pack8([rng.randrange(P) for _ in range(8)])
    want0, h0 = compress24(l0, r0, DOMAIN_NODE)

    dep = node.deploy(mb.read_initcode(os.path.join(PROJ, "out", "Rescue24Trees.sol", "Rescue24SwarBench.json")))
    addr = dep["contract_address"]
    cd_single = (
        sel("compressHinted(uint256,uint256,uint256,bytes)")
        + word(l0)
        + word(r0)
        + word(DOMAIN_NODE)
        + word(128)
        + abi_bytes(h0)
    )
    ret = int(node.rpc("eth_call", {"from": node.sender, "to": addr, "data": "0x" + cd_single.hex()}, "latest"), 16)
    assert ret == want0, "Rescue24SwarBench single compress mismatch"
    tx_single = stats_of(node.transact(addr, cd_single), cd_single)

    by_n = {}
    for n in (0, 1, 32, 64):
        cd, want = make_run_calldata(n, 12345)
        got = int(node.rpc("eth_call", {"from": node.sender, "to": addr, "data": "0x" + cd.hex()}, "latest"), 16)
        assert got == want, f"Rescue24SwarBench run({n}) mismatch"
        by_n[str(n)] = stats_of(node.transact(addr, cd), cd)

    per_comp_charged_64 = (by_n["64"]["charged"] - by_n["0"]["charged"]) / 64.0
    per_comp_exec_64 = (by_n["64"]["execution"] - by_n["1"]["execution"]) / 63.0
    per_comp_charged_32 = (by_n["32"]["charged"] - by_n["0"]["charged"]) / 32.0
    per_comp_exec_32 = (by_n["32"]["execution"] - by_n["1"]["execution"]) / 31.0

    out = {
        "Rescue24SwarBench": {
            "runtime_bytes": dep["runtime_bytes"],
            "single": tx_single,
            "run_by_n": by_n,
            "per_compression_charged_64": per_comp_charged_64,
            "per_compression_exec_64": per_comp_exec_64,
            "per_compression_charged_32": per_comp_charged_32,
            "per_compression_exec_32": per_comp_exec_32,
        }
    }
    print(
        f"[compress] Rescue24SwarBench: runtime={dep['runtime_bytes']}B, "
        f"single_charged={tx_single['charged']}, single_exec={tx_single['execution']}, "
        f"per_comp_charged(64)={per_comp_charged_64:.1f}, per_comp_exec(64)={per_comp_exec_64:.1f}",
        flush=True,
    )
    return out


def bench_trees(node, rng, zs):
    out = {}
    for label, start in (("fresh", 0), ("long_lived", 0x2F5A_0000)):
        code = mb.read_initcode(os.path.join(PROJ, "out", "Rescue24Trees.sol", "Rescue24SwarTree.json")) + word(start)
        dep = node.deploy(code)
        addr = dep["contract_address"]
        filled = []
        for lvl in range(32):
            v = int(
                node.rpc(
                    "eth_call",
                    {"from": node.sender, "to": addr, "data": "0x" + (sel("filled(uint256)") + word(lvl)).hex()},
                    "latest",
                ),
                16,
            )
            filled.append(v)

        txs = []
        size = start
        for _ in range(16):
            leaf = pack8([rng.randrange(P) for _ in range(8)])
            idx = size
            size += 1
            cur = leaf
            hints = bytearray()
            for lvl in range(32):
                if idx & 1 == 0:
                    filled[lvl] = cur
                    l, r = cur, zs[lvl]
                else:
                    l, r = filled[lvl], cur
                cur, h = compress24(l, r, DOMAIN_NODE)
                hints += h
                idx >>= 1
            cd = sel("insert(uint256,bytes)") + word(leaf) + word(64) + abi_bytes(bytes(hints))
            txs.append(stats_of(node.transact(addr, cd), cd))

        ch = [x["charged"] for x in txs]
        ex = [x["execution"] for x in txs if x["execution"] is not None]
        out[f"Rescue24SwarTree/{label}"] = {
            "runtime_bytes": dep["runtime_bytes"],
            "n": len(txs),
            "calldata_bytes": txs[0]["calldata_bytes"],
            "floor_binds_any": any(x["floor_binds"] for x in txs),
            "charged_median": statistics.median(ch),
            "charged_min": min(ch),
            "charged_max": max(ch),
            "charged_mean": statistics.mean(ch),
            "exec_median": statistics.median(ex) if ex else None,
            "exec_mean": statistics.mean(ex) if ex else None,
        }
        print(
            f"[tree] Rescue24SwarTree/{label}: runtime={dep['runtime_bytes']}B, "
            f"charged_med={statistics.median(ch):.0f}, exec_med={statistics.median(ex):.0f}, "
            f"cd={txs[0]['calldata_bytes']}B",
            flush=True,
        )
    return out


def bench_batch(node, rng, zs):
    out = {}
    for B in (32, 64):
        logb = B.bit_length() - 1
        cname = f"Rescue24SwarPool{B}"
        for label, start in (("fresh", 0), ("long_lived", 0x2F5A_0000 >> logb)):
            code = mb.read_initcode(os.path.join(PROJ, "out", "Rescue24Batch.sol", f"{cname}.json")) + word(start)
            dep = node.deploy(code)
            addr = dep["contract_address"]

            filled = []
            for lvl in range(32):
                v = int(
                    node.rpc(
                        "eth_call",
                        {"from": node.sender, "to": addr, "data": "0x" + (sel("filled(uint256)") + word(lvl)).hex()},
                        "latest",
                    ),
                    16,
                )
                filled.append(v)

            deposits, compactions = [], []
            for ep in range(2):
                entries = []
                for _ in range(B):
                    note = pack8([rng.randrange(P) for _ in range(8)])
                    meta = (rng.randrange(P) << 224) | (rng.randrange(P) << 192)
                    entries.append((note, meta))
                    cd = sel("deposit(uint256,uint256)") + word(note) + word(meta)
                    deposits.append(stats_of(node.transact(addr, cd), cd))

                hints = bytearray()
                lvl = []
                for n, m in entries:
                    d, h = compress24(n, m, DOMAIN_LEAF)
                    lvl.append(d)
                    hints += h
                while len(lvl) > 1:
                    nxt = []
                    for j in range(len(lvl) // 2):
                        d, h = compress24(lvl[2 * j], lvl[2 * j + 1], DOMAIN_NODE)
                        nxt.append(d)
                        hints += h
                    lvl = nxt
                cur = lvl[0]
                idx = start + ep
                for level in range(logb, 32):
                    if idx & 1 == 0:
                        filled[level] = cur
                        l, r = cur, zs[level]
                    else:
                        l, r = filled[level], cur
                    cur, h = compress24(l, r, DOMAIN_NODE)
                    hints += h
                    idx >>= 1

                entries_enc = b"".join(word(n) + word(m) for n, m in entries)
                cd_comp = (
                    sel(f"compact(uint256[2][{B}],bytes)")
                    + entries_enc
                    + word(B * 64 + 32)
                    + abi_bytes(bytes(hints))
                )
                compactions.append(stats_of(node.transact(addr, cd_comp), cd_comp))

            ch = [x["charged"] for x in deposits]
            comp_ch = [x["charged"] for x in compactions]
            comp_ex = [x["execution"] for x in compactions if x["execution"] is not None]
            row = {
                "B": B,
                "runtime_bytes": dep["runtime_bytes"],
                "deposit_charged_median": statistics.median(ch),
                "deposit_charged_mean": statistics.mean(ch),
                "deposit_execution_median": statistics.median(x["execution"] for x in deposits if x["execution"] is not None),
                "compactions": compactions,
                "compaction_charged_mean": statistics.mean(comp_ch),
                "compaction_exec_mean": statistics.mean(comp_ex) if comp_ex else None,
                "compaction_per_deposit": statistics.mean(comp_ch) / B,
                "deposit_plus_compaction_share": statistics.mean(ch) + statistics.mean(comp_ch) / B,
            }
            out[f"{cname}/{label}"] = row
            print(
                f"[batch] {cname}/{label}: runtime={dep['runtime_bytes']}B, "
                f"dep_med={row['deposit_charged_median']:.0f}, "
                f"comp_mean={row['compaction_charged_mean']:.0f} (exec={row['compaction_exec_mean']:.0f}, "
                f"cd={compactions[0]['calldata_bytes']}B, floor={compactions[0]['floor_binds']}), "
                f"amortized={row['deposit_plus_compaction_share']:.0f}",
                flush=True,
            )
    return out


def main():
    rng = random.Random(25)
    zs = compute_zeros()
    with mb.local_monad() as node:
        res = {
            "compress": bench_compress(node, rng),
            "trees": bench_trees(node, rng, zs),
            "batch": bench_batch(node, rng, zs),
        }
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w") as f:
        json.dump(res, f, indent=2)
    print(f"Wrote {OUT}")


if __name__ == "__main__":
    main()
