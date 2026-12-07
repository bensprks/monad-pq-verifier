#!/usr/bin/env python3
"""Measure the Monad costs a verifier depends on, and compare them with
Ethereum (Osaka) and with what the Monad client source says they should be.

  python3 probe.py [--out results/probe.json]

Needs Foundry 1.9.0 (anvil, cast, forge) and the compiled Probe contract
(`forge build` in this folder).
"""

from __future__ import annotations

import argparse
import json
import os
import random
import subprocess
import time
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "harness"))

import evm  # noqa: E402
from provenance import provenance  # noqa: E402

ARTIFACT = os.path.join(HERE, "out", "Probe.sol", "Probe.json")
KIB, MIB = 1024, 1024 * 1024
# Solidity has written the free-memory pointer at 0x40, so memory starts at 3 words.
START_WORDS = 3
MSTORE8 = 3


def mem_cost(network: str, words: int) -> int:
    if network == "monad":
        return words // 2  # MIP-3
    return 3 * words + words * words // 512


def expected_memory(network: str, end: int) -> int:
    words = -(-end // 32)
    return MSTORE8 + mem_cost(network, words) - mem_cost(network, START_WORDS)


def cast_calldata(sig: str, *args) -> bytes:
    out = subprocess.run(["cast", "calldata", sig, *map(str, args)], check=True, capture_output=True, text=True)
    return bytes.fromhex(out.stdout.strip()[2:])


def decode(types: str, data: str) -> list:
    out = subprocess.run(["cast", "abi-decode", f"f(){types}", data], check=True, capture_output=True, text=True)
    vals = []
    for line in out.stdout.strip().splitlines():
        tok = line.split()[0]
        vals.append(tok == "true" if tok in ("true", "false") else int(tok, 0))
    return vals


class Prober:
    def __init__(self, node: evm.Node):
        self.node = node
        with open(ARTIFACT) as f:
            initcode = bytes.fromhex(json.load(f)["bytecode"]["object"][2:])
        self.addr = node.deploy(initcode)["contract_address"]

    def call(self, sig: str, out_types: str, *args, gas: int = 29_000_000):
        data = cast_calldata(sig, *args)
        try:
            raw = self.node.rpc("eth_call", {"from": self.node.sender, "to": self.addr, "data": "0x" + data.hex(), "gas": hex(gas)}, "latest")
        except evm.RpcError as e:
            return {"error": str(e)[:200]}
        return decode(out_types, raw)


def precompile_inputs() -> dict:
    g1 = (1).to_bytes(32, "big") + (2).to_bytes(32, "big")
    rsa_len = 256
    modexp = (
        rsa_len.to_bytes(32, "big") + (3).to_bytes(32, "big") + rsa_len.to_bytes(32, "big")
        + b"\x5a" * rsa_len + (65537).to_bytes(3, "big") + b"\xff" * rsa_len
    )
    blake = (12).to_bytes(4, "big") + bytes(64 + 128 + 16) + b"\x00"
    return {
        "ecrecover (0x01)": ("0x0000000000000000000000000000000000000001", bytes(128)),
        "sha256, 64 B (0x02)": ("0x0000000000000000000000000000000000000002", bytes(range(64))),
        "modexp, RSA-2048 e=65537 (0x05)": ("0x0000000000000000000000000000000000000005", modexp),
        "ecAdd (0x06)": ("0x0000000000000000000000000000000000000006", g1 + g1),
        "ecMul (0x07)": ("0x0000000000000000000000000000000000000007", g1 + (2).to_bytes(32, "big")),
        "ecPairing, 0 pairs (0x08)": ("0x0000000000000000000000000000000000000008", b""),
        "ecPairing, 2 pairs (0x08)": ("0x0000000000000000000000000000000000000008", bytes(384)),
        "blake2f, 12 rounds (0x09)": ("0x0000000000000000000000000000000000000009", blake),
        "p256verify (0x0100)": ("0x0000000000000000000000000000000000000100", bytes(range(160))),
    }


def run_network(network: str) -> dict:
    out: dict = {"network": network}
    with evm.local_node(network) as node:
        out["node"] = node.info()
        p = Prober(node)
        out["overhead"] = p.call("overhead()", "(uint256)")[0]

        mem = []
        for end in [1 * KIB, 64 * KIB, 512 * KIB, 1 * MIB, 4 * MIB, 8 * MIB - 4 * KIB, 8 * MIB, 8 * MIB + 32]:
            got = p.call("memoryTo(uint256)", "(uint256)", end)
            exp = expected_memory(network, end)
            got = got if isinstance(got, dict) else got[0]
            mem.append({"end_bytes": end, "measured": got, "expected": exp,
                        "residual": None if isinstance(got, dict) else got - exp})
        out["memory"] = mem

        out["keccak"] = []
        for n in [32, 64, 128, 136, 1024, 4096]:
            got, exp = p.call("keccak(uint256)", "(uint256)", n)[0], 30 + 6 * (-(-n // 32))
            out["keccak"].append({"bytes": n, "measured": got, "expected": exp, "residual": got - exp})
        m, a = p.call("modArith(uint256,uint256,uint256)", "(uint256,uint256)", 2**255 + 7, 2**254 + 3, 2**256 - 189)
        out["modarith"] = {"mulmod": m, "addmod": a, "expected": 8}
        out["copies"] = [
            dict(zip(["bytes", "mcopy", "codecopy"], [n, *p.call("copies(uint256)", "(uint256,uint256)", n)]),
                 expected=3 + 3 * (n // 32))
            for n in [1024, 32 * KIB]
        ]

        ok, ident = p.call("callCost(address,bytes)", "(bool,uint256)", "0x0000000000000000000000000000000000000004", "0x")
        call_overhead = ident - 15
        pre = []
        for name, (addr, data) in precompile_inputs().items():
            res = p.call("callCost(address,bytes)", "(bool,uint256)", addr, "0x" + data.hex())
            if isinstance(res, dict):
                pre.append({"precompile": name, "error": res["error"]})
            else:
                pre.append({"precompile": name, "ok": res[0], "gas": res[1] - call_overhead})
        out["precompiles"] = {"call_overhead": call_overhead, "results": pre}

        cold, warm = p.call("accountAccess(address)", "(uint256,uint256)", "0x00000000000000000000000000000000c01dc0de")
        out["account_access"] = {"cold": cold, "warm": warm}

        # The Probe's `slots` array starts at storage key 0; keys 0..127 share a MIP-8 page.
        out["sload"] = []
        for a, b, label in [(0, 1, "same page"), (0, 128, "next page"), (5, 6, "same page, mid-page")]:
            first, second, again = p.call("sloads(uint256,uint256)", "(uint256,uint256,uint256)", a, b)
            out["sload"].append({"a": a, "b": b, "relation": label, "first": first, "second": second, "again": again})
        out["fresh_sstore"] = []
        for a, b, label in [(10, 11, "same page"), (10, 300, "different page")]:
            first, second = p.call("freshStores(uint256,uint256)", "(uint256,uint256)", a, b)
            out["fresh_sstore"].append({"a": a, "b": b, "relation": label, "first": first, "second": second})
    return out


def limits() -> dict:
    """Code-size, initcode and transaction gas caps, on Monad only."""
    res = {}

    def deploy_ok(node, initcode):
        """'deployed (N bytes, G gas)', or why it failed. Polls for the receipt."""
        tx = {"from": node.sender, "data": "0x" + initcode.hex(), "gas": hex(29_900_000)}
        try:
            h = node.rpc("eth_sendTransaction", tx)
        except evm.RpcError as e:
            return f"rejected: {str(e)[:120]}"
        for _ in range(600):
            rcpt = node.rpc("eth_getTransactionReceipt", h)
            if rcpt:
                break
            time.sleep(0.05)
        else:
            return "no receipt"
        if int(rcpt["status"], 16) != 1:
            return f"reverted after {int(rcpt['gasUsed'], 16):,} gas"
        size = (len(node.rpc("eth_getCode", rcpt["contractAddress"], "latest")) - 2) // 2
        return f"deployed ({size:,} B runtime, {int(rcpt['gasUsed'], 16):,} gas)"

    with evm.local_node("monad") as node:
        for size in (24_577, 128 * KIB, 128 * KIB + 1):
            # PUSH3 size, PUSH0, RETURN: deploys `size` zero bytes.
            init = bytes([0x62]) + size.to_bytes(3, "big") + bytes([0x5F, 0xF3])
            res[f"runtime {size:,} B"] = deploy_ok(node, init)
        for size in (256 * KIB, 256 * KIB + 1):
            # PUSH1 1, PUSH0, RETURN, then padding: deploys 1 byte from initcode of `size` bytes.
            init = bytes([0x60, 0x01, 0x5F, 0xF3]) + bytes(size - 4)
            res[f"initcode {size:,} B"] = deploy_ok(node, init)
    with evm.local_node("monad") as node:
        # A realistic deployment: the runtime is carried in the initcode as
        # nonzero bytes and copied out (PUSH3 n, PUSH1 14, PUSH0, CODECOPY,
        # PUSH3 n, PUSH0, RETURN), so the transaction pays calldata for it too.
        rng = random.Random(7)
        for size in (96 * KIB, 112 * KIB, 120 * KIB, 124 * KIB, 128 * KIB):
            n = size.to_bytes(3, "big")
            prologue = bytes([0x62, *n, 0x60, 14, 0x5F, 0x39, 0x62, *n, 0x5F, 0xF3])
            runtime = bytes(rng.randrange(1, 256) for _ in range(size))
            res[f"realistic runtime {size:,} B (nonzero, in initcode)"] = deploy_ok(node, prologue + runtime)
    with evm.local_node("monad", ("--gas-limit", "200000000")) as node:
        for gas in (30_000_000, 30_000_001):
            try:
                node.rpc("eth_sendTransaction", {"from": node.sender, "to": node.sender, "gas": hex(gas)})
                res[f"tx gas limit {gas:,} (block limit 200M)"] = True
            except evm.RpcError as e:
                res[f"tx gas limit {gas:,} (block limit 200M)"] = f"rejected: {str(e)[:120]}"
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=os.path.join(HERE, "results", "probe.json"))
    args = ap.parse_args(argv)
    report = {"provenance": provenance(), "networks": [run_network(n) for n in ("monad", "ethereum")], "monad_limits": limits()}
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w") as f:
        json.dump(report, f, indent=2)
        f.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
