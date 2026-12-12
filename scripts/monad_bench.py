#!/usr/bin/env python3
"""Benchmark any verifier contract on a disposable local Monad node (`anvil --network monad`).

Zero external dependencies (Python standard library + Foundry 1.9.0).

Examples:
  # Verify Monad fee-model accounting (EIP-7623 floor, gas_limit billing, spread, x+p checks):
  python3 scripts/monad_bench.py --selftest

  # Measure a compiled verifier against 20 proofs:
  python3 scripts/monad_bench.py --contract out/Verifier.sol/Verifier.json \
      --calldata-dir proofs/ --mutations 32 --field-layout proofs/layout.json
"""

from __future__ import annotations

import argparse
import contextlib
import glob
import json
import os
import random
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Iterator, Optional

MONAD_TX_GAS_CAP = 30_000_000
MONAD_CODE_SIZE_LIMIT = 128 * 1024
TX_BASE_GAS = 21_000


class RpcError(RuntimeError):
    pass


def calldata_stats(data: bytes) -> dict:
    zero = data.count(0)
    nonzero = len(data) - zero
    tokens = zero + 4 * nonzero
    return {
        "bytes": len(data),
        "zero_bytes": zero,
        "nonzero_bytes": nonzero,
        "standard_intrinsic_gas": TX_BASE_GAS + 4 * tokens,
        "floor_gas": TX_BASE_GAS + 10 * tokens,
    }


def runtime_to_initcode(runtime: bytes) -> bytes:
    """Wrap raw runtime bytecode in a minimal CODECOPY+RETURN initcode prologue."""
    n = len(runtime)
    if n > 0xFFFFFF:
        raise ValueError("runtime too large")
    # PUSH3 n, PUSH1 14, PUSH0, CODECOPY, PUSH3 n, PUSH0, RETURN
    prologue = bytes([
        0x62, (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF,
        0x60, 14, 0x5F, 0x39,
        0x62, (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF,
        0x5F, 0xF3,
    ])
    assert len(prologue) == 14
    return prologue + runtime


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Node:
    def __init__(self, url: str):
        self.url = url
        self._id = 0
        self.sender = self.rpc("eth_accounts")[0]

    def rpc(self, method: str, *params):
        self._id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self._id, "method": method, "params": list(params)}).encode()
        req = urllib.request.Request(self.url, body, {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=600) as resp:
            reply = json.load(resp)
        if "error" in reply:
            raise RpcError(json.dumps(reply["error"]))
        return reply["result"]

    def balance(self) -> int:
        return int(self.rpc("eth_getBalance", self.sender, "latest"), 16)

    def _send(self, tx: dict, headroom_pct: float = 0.0) -> dict:
        estimate = int(self.rpc("eth_estimateGas", tx), 16)
        limit = estimate + (estimate * int(headroom_pct * 100)) // 10_000
        before = self.balance()
        tx_hash = self.rpc("eth_sendTransaction", {**tx, "gas": hex(limit)})
        receipt = None
        for _ in range(600):
            receipt = self.rpc("eth_getTransactionReceipt", tx_hash)
            if receipt:
                break
            time.sleep(0.05)
        if not receipt:
            raise RuntimeError(f"no receipt for {tx_hash}")
        after = self.balance()
        price = int(receipt["effectiveGasPrice"], 16)
        fee = before - after - int(tx.get("value", "0x0"), 16)
        return {
            "status": int(receipt["status"], 16),
            "gas_estimate": estimate,
            "gas_limit": limit,
            "gas_used": int(receipt["gasUsed"], 16),
            "charged_gas": fee // price if price else None,
            "contract_address": receipt.get("contractAddress"),
        }

    def deploy(self, initcode: bytes) -> dict:
        res = self._send({"from": self.sender, "data": "0x" + initcode.hex()})
        if res["status"] != 1 or not res["contract_address"]:
            raise RuntimeError(f"deployment failed: {res}")
        code = self.rpc("eth_getCode", res["contract_address"], "latest")
        res["runtime_bytes"] = (len(code) - 2) // 2
        return res

    def call_ok(self, to: str, data: bytes) -> bool:
        try:
            self.rpc("eth_call", {"from": self.sender, "to": to, "data": "0x" + data.hex()}, "latest")
            return True
        except RpcError as exc:
            err = json.loads(str(exc))
            data = err.get("data", "")
            if (err.get("code") != 3 or not err.get("message", "").startswith("execution reverted")
                    or not isinstance(data, str) or data.lower().startswith("0x4e487b71")):
                raise
            return False

    def transact(self, to: str, data: bytes, headroom_pct: float = 0.0) -> dict:
        res = self._send({"from": self.sender, "to": to, "data": "0x" + data.hex()}, headroom_pct)
        if res["status"] != 1:
            raise RuntimeError(f"transaction reverted: {res}")
        return res


@contextlib.contextmanager
def local_monad(*extra_args: str) -> Iterator[Node]:
    port = _free_port()
    cmd = ["anvil", "--silent", "--port", str(port), "--network", "monad", "--enable-tx-gas-limit", *extra_args]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    url = f"http://127.0.0.1:{port}"
    try:
        deadline = time.time() + 20
        while True:
            if proc.poll() is not None:
                raise RuntimeError(f"anvil exited: {proc.stderr.read().decode()[-2000:]}")
            try:
                node = Node(url)
                break
            except (urllib.error.URLError, ConnectionError, RpcError):
                if time.time() > deadline:
                    raise RuntimeError("anvil did not start within 20s")
                time.sleep(0.1)
        yield node
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


def random_mutations(data: bytes, count: int, skip_prefix: int = 0, seed: int = 0) -> Iterator[bytes]:
    rng = random.Random(seed)
    if len(data) <= skip_prefix:
        return
    for _ in range(count):
        i = rng.randrange(skip_prefix, len(data))
        b = bytearray(data)
        b[i] ^= rng.randrange(1, 256)
        yield bytes(b)


def noncanonical_mutations(data: bytes, layout: list, limit: Optional[int] = None) -> Iterator[bytes]:
    """Re-encode each listed field element as `x + modulus` to catch missing `x < p` checks."""
    produced = 0
    for f in layout:
        off, size, mod = f["offset"], f["size"], f["modulus"]
        if isinstance(mod, str):
            mod = int(mod, 0)
        endian = f.get("endian", "big")
        if size <= 0 or off < 0 or off + size > len(data) or mod <= 1:
            raise ValueError(f"invalid field layout: {f}")
        x = int.from_bytes(data[off:off + size], endian)
        if x >= mod:
            raise ValueError(f"noncanonical source element at {off}")
        y = x + mod
        if y >= 1 << (8 * size):
            continue
        out = bytearray(data)
        out[off:off + size] = y.to_bytes(size, endian)
        yield bytes(out)
        produced += 1
        if limit is not None and produced >= limit:
            return


def measure(
    initcode: bytes,
    proofs: list[bytes],
    *,
    headroom_pct: float = 0.0,
    mutations: int = 0,
    proof_offset: int = 0,
    field_layout: Optional[list] = None,
    noncanonical_limit: Optional[int] = None,
) -> dict:
    with local_monad() as node:
        dep = node.deploy(initcode)
        addr = dep["contract_address"]
        for i, data in enumerate(proofs):
            if not node.call_ok(addr, data):
                raise RuntimeError(f"valid proof {i} rejected")

        first = proofs[0]
        if mutations < 0 or proof_offset < 0 or (mutations and proof_offset >= len(first)):
            raise ValueError("invalid mutation range")
        mut_rej = sum(1 for m in random_mutations(first, mutations, proof_offset) if not node.call_ok(addr, m))
        nc = None
        if field_layout is not None:
            variants = list(noncanonical_mutations(first, field_layout, noncanonical_limit))
            if not variants or (noncanonical_limit is not None and noncanonical_limit <= 0):
                raise ValueError("empty noncanonical mutation campaign")
            nc = {"tried": len(variants), "rejected": sum(1 for v in variants if not node.call_ok(addr, v))}

        runs = []
        for data in proofs:
            tx = node.transact(addr, data, headroom_pct)
            stats = calldata_stats(data)
            floor_binds = tx["gas_used"] == stats["floor_gas"]
            runs.append({
                "bytes": stats["bytes"],
                "floor_gas": stats["floor_gas"],
                "gas_used": tx["gas_used"],
                "charged_gas": tx["charged_gas"],
                "floor_binds": floor_binds,
                "execution_gas": None if floor_binds else tx["gas_used"] - stats["standard_intrinsic_gas"],
            })

        used = sorted(r["gas_used"] for r in runs)
        mid = len(used) // 2
        return {
            "deployment": {
                "gas_used": dep["gas_used"],
                "runtime_bytes": dep["runtime_bytes"],
                "exceeds_code_limit": dep["runtime_bytes"] > MONAD_CODE_SIZE_LIMIT,
            },
            "proofs_measured": len(runs),
            "bytes_max": max(r["bytes"] for r in runs),
            "gas_used_min": used[0],
            "gas_used_median": used[mid] if len(used) % 2 else (used[mid - 1] + used[mid]) // 2,
            "gas_used_max": used[-1],
            "gas_spread": used[-1] - used[0],
            "charged_gas_max": max(r["charged_gas"] for r in runs),
            "execution_gas_max": max((r["execution_gas"] for r in runs if r["execution_gas"] is not None), default=None),
            "exceeds_tx_gas_cap": max(r["charged_gas"] for r in runs) > MONAD_TX_GAS_CAP,
            "mutations": {"tried": mutations, "rejected": mut_rej},
            "noncanonical": nc,
        }


def selftest() -> int:
    p = 0x7f000001
    for order in ("little", "big"):
        layout = [dict(offset=1, size=4, modulus=p, endian=order)]
        assert list(noncanonical_mutations(b"x"+(7).to_bytes(4, order), layout)) == [b"x"+(7+p).to_bytes(4, order)]

    rng = random.Random(1)
    sink = runtime_to_initcode(bytes([0x00]))
    data_100k = bytes(rng.randrange(1, 256) for _ in range(100 * 1024))
    r_floor = measure(sink, [data_100k])
    expected_floor = calldata_stats(data_100k)["floor_gas"]
    assert r_floor["gas_used_max"] == expected_floor, f"floor mismatch: {r_floor}"

    # Fixed loop of 10,000 iterations: 3 + 26 * 10,000 = 260,003 execution gas.
    n = 10_000
    loop = runtime_to_initcode(bytes([0x61, n >> 8, n & 0xFF, 0x5B, 0x60, 1, 0x90, 0x03, 0x80, 0x60, 3, 0x57, 0x00]))
    r_exec = measure(loop, [b""])
    assert r_exec["execution_gas_max"] == 3 + 26 * n, f"exec mismatch: {r_exec}"

    # With 10% headroom, Monad charges the full gas_limit (not gas_used).
    r_head = measure(loop, [b""], headroom_pct=10.0)
    assert r_head["charged_gas_max"] > r_head["gas_used_max"], f"Monad must charge gas_limit: {r_head}"

    print(
        f"PASS  monad selftest: 100 KiB floor={r_floor['gas_used_max']:,}, "
        f"loop exec={r_exec['execution_gas_max']:,}, "
        f"10% headroom charged={r_head['charged_gas_max']:,} (used={r_head['gas_used_max']:,})"
    )
    return 0


def read_hex(path: str) -> bytes:
    with open(path) as f:
        s = "".join(f.read().split())
    return bytes.fromhex(s[2:] if s.startswith("0x") else s)


def read_initcode(path: str) -> bytes:
    if path.endswith(".json"):
        with open(path) as f:
            code = json.load(f)["bytecode"]["object"]
        return bytes.fromhex(code[2:] if code.startswith("0x") else code)
    return read_hex(path)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--selftest", action="store_true", help="verify Monad fee-model accounting on local anvil")
    p.add_argument("--contract", help="Forge artifact JSON or raw initcode hex file")
    p.add_argument("--calldata", action="append", help="proof calldata hex file (repeatable)")
    p.add_argument("--calldata-dir", help="directory of *.hex proof files")
    p.add_argument("--headroom-pct", type=float, default=0.0)
    p.add_argument("--mutations", type=int, default=32)
    p.add_argument("--proof-offset", type=int, default=0, help="skip ABI prefix for byte flips")
    p.add_argument("--field-layout", help="JSON list of {offset (absolute), size, modulus, endian (little or big)} for non-canonical x+p checks")
    p.add_argument("--noncanonical-limit", type=int, default=None)
    args = p.parse_args(argv)

    if args.selftest:
        return selftest()
    if not args.contract:
        p.error("--contract is required unless --selftest is set")

    initcode = read_initcode(args.contract)
    if args.calldata:
        proofs = [read_hex(path) for path in args.calldata]
    elif args.calldata_dir:
        paths = sorted(glob.glob(os.path.join(args.calldata_dir, "*.hex")))
        if not paths:
            raise SystemExit(f"no *.hex files in {args.calldata_dir}")
        proofs = [read_hex(path) for path in paths]
    else:
        p.error("provide --calldata or --calldata-dir")

    layout = json.load(open(args.field_layout)) if args.field_layout else None
    report = measure(
        initcode,
        proofs,
        headroom_pct=args.headroom_pct,
        mutations=args.mutations,
        field_layout=layout,
        proof_offset=args.proof_offset,
        noncanonical_limit=args.noncanonical_limit,
    )
    print(json.dumps(report, indent=2))
    return int(any(v and v["tried"] != v["rejected"] for v in (report["mutations"], report["noncanonical"])))


if __name__ == "__main__":
    raise SystemExit(main())
