"""Measure what a verifier costs on a local chain.

Starts a disposable anvil node per network, deploys a contract, submits the
proof as a real transaction and records what the sender actually pays.

Only the Python standard library is used, so the harness runs anywhere
Foundry does.
"""

from __future__ import annotations

import contextlib
import json
import random
import socket
import subprocess
import time
import urllib.error
import urllib.request
from typing import Iterator, Optional

# How each network is started. Monad enforces its per-transaction gas cap;
# Ethereum is measured without its code-size or transaction caps so an
# oversized verifier still yields a number, and the caps are reported as flags.
NETWORKS = {
    "monad": {
        "anvil_args": ["--network", "monad", "--enable-tx-gas-limit"],
        "tx_gas_cap": 30_000_000,
        "code_size_limit": 128 * 1024,
    },
    "ethereum": {
        "anvil_args": ["--hardfork", "osaka", "--disable-code-size-limit"],
        "tx_gas_cap": 2**24,  # EIP-7825
        "code_size_limit": 24_576,  # EIP-170
    },
}

TX_BASE_GAS = 21_000


class RpcError(RuntimeError):
    pass


def calldata_stats(data: bytes) -> dict:
    """Byte counts and the two intrinsic calldata charges of EIP-7623."""
    zero = data.count(0)
    nonzero = len(data) - zero
    tokens = zero + 4 * nonzero
    return {
        "bytes": len(data),
        "zero_bytes": zero,
        "nonzero_bytes": nonzero,
        "tokens": tokens,
        # 4 gas per zero byte, 16 per nonzero byte, on top of 21,000.
        "standard_intrinsic_gas": TX_BASE_GAS + 4 * tokens,
        # EIP-7623 floor: 10 gas per token, i.e. 10 per zero and 40 per nonzero byte.
        "floor_gas": TX_BASE_GAS + 10 * tokens,
    }


def runtime_to_initcode(runtime: bytes) -> bytes:
    """Initcode that deploys `runtime` verbatim (CODECOPY + RETURN)."""
    n = len(runtime)
    if n > 0xFFFF:
        raise ValueError("runtime longer than 65,535 bytes needs a PUSH3 prologue")
    # PUSH2 n, PUSH2 off, PUSH1 0, CODECOPY, PUSH2 n, PUSH1 0, RETURN
    prologue_len = 3 + 3 + 2 + 1 + 3 + 2 + 1
    prologue = bytes(
        [0x61, n >> 8, n & 0xFF, 0x61, 0, prologue_len, 0x60, 0, 0x39, 0x61, n >> 8, n & 0xFF, 0x60, 0, 0xF3]
    )
    assert len(prologue) == prologue_len
    return prologue + runtime


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Node:
    """A JSON-RPC client bound to one local anvil node."""

    def __init__(self, url: str, network: str):
        self.url = url
        self.network = network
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

    def info(self) -> dict:
        info = self.rpc("anvil_nodeInfo")
        return {"hardfork": info.get("hardFork"), "network": info.get("network"), "environment": info.get("environment")}

    def balance(self, who: Optional[str] = None) -> int:
        return int(self.rpc("eth_getBalance", who or self.sender, "latest"), 16)

    def _send(self, tx: dict, headroom_pct: float) -> dict:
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
            "tx_hash": tx_hash,
            "status": int(receipt["status"], 16),
            "gas_estimate": estimate,
            "gas_limit": limit,
            "gas_used": int(receipt["gasUsed"], 16),
            "effective_gas_price_wei": price,
            "fee_wei": fee,
            # What the sender was charged, in gas: equals gas_used on Ethereum,
            # gas_limit on a chain that charges the limit (Monad).
            "charged_gas": fee // price if price else None,
            "contract_address": receipt.get("contractAddress"),
        }

    def deploy(self, initcode: bytes, headroom_pct: float = 0.0) -> dict:
        result = self._send({"from": self.sender, "data": "0x" + initcode.hex()}, headroom_pct)
        if result["status"] != 1 or not result["contract_address"]:
            raise RuntimeError(f"deployment failed: {result}")
        code = self.rpc("eth_getCode", result["contract_address"], "latest")
        result["runtime_bytes"] = (len(code) - 2) // 2
        return result

    def call_ok(self, to: str, data: bytes) -> bool:
        try:
            self.rpc("eth_call", {"from": self.sender, "to": to, "data": "0x" + data.hex()}, "latest")
            return True
        except RpcError:
            return False

    def transact(self, to: str, data: bytes, headroom_pct: float = 0.0) -> dict:
        result = self._send({"from": self.sender, "to": to, "data": "0x" + data.hex()}, headroom_pct)
        if result["status"] != 1:
            raise RuntimeError(f"transaction reverted: {result}")
        return result


@contextlib.contextmanager
def local_node(network: str, extra_args: tuple = ()) -> Iterator[Node]:
    """Start a disposable anvil node for `network` and stop it afterwards."""
    if network not in NETWORKS:
        raise ValueError(f"unknown network {network!r}; choose from {sorted(NETWORKS)}")
    port = _free_port()
    cmd = ["anvil", "--silent", "--port", str(port), *NETWORKS[network]["anvil_args"], *extra_args]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    url = f"http://127.0.0.1:{port}"
    try:
        deadline = time.time() + 20
        while True:
            if proc.poll() is not None:
                raise RuntimeError(f"anvil exited during startup: {proc.stderr.read().decode()[-2000:]}")
            try:
                node = Node(url, network)
                break
            except (urllib.error.URLError, ConnectionError, RpcError):
                if time.time() > deadline:
                    raise RuntimeError("anvil did not start within 20 s")
                time.sleep(0.1)
        yield node
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


def mutations(data: bytes, count: int, skip_prefix: int = 4, seed: int = 0) -> Iterator[bytes]:
    """Copies of `data`, each with one random byte after the selector changed."""
    rng = random.Random(seed)
    if len(data) <= skip_prefix:
        return
    for _ in range(count):
        i = rng.randrange(skip_prefix, len(data))
        flipped = bytearray(data)
        flipped[i] ^= rng.randrange(1, 256)
        yield bytes(flipped)


def noncanonical_mutations(data: bytes, layout: list, limit: Optional[int] = None) -> Iterator[bytes]:
    """Copies of `data` with one field element replaced by a non-canonical encoding.

    `layout` lists where field elements sit in the calldata, as dicts with
    `offset` and `size` (bytes, big-endian) and `modulus`. Each copy adds the
    modulus to one element, which leaves its value mod p unchanged. A verifier
    that does arithmetic with MULMOD/ADDMOD but forgets the range check `x < p`
    accepts the copy, letting a prover change the transcript without changing
    the field values. Elements where x + p does not fit in `size` bytes are skipped.
    """
    produced = 0
    for f in layout:
        off, size, mod = f["offset"], f["size"], f["modulus"]
        if isinstance(mod, str):
            mod = int(mod, 0)
        x = int.from_bytes(data[off:off + size], "big")
        y = x + mod
        if y >= 1 << (8 * size):
            continue
        out = bytearray(data)
        out[off:off + size] = y.to_bytes(size, "big")
        yield bytes(out)
        produced += 1
        if limit is not None and produced >= limit:
            return


def _verification(tx: dict, stats: dict, cfg: dict, headroom_pct: float) -> dict:
    floor_binds = tx["gas_used"] == stats["floor_gas"]
    return {
        **{k: tx[k] for k in ("gas_estimate", "gas_limit", "gas_used", "charged_gas", "fee_wei", "effective_gas_price_wei")},
        "headroom_pct": headroom_pct,
        "floor_binds": floor_binds,
        # Gas spent executing the contract. Unknown when the EIP-7623
        # floor binds, because the floor then replaces execution gas.
        "execution_gas": None if floor_binds else tx["gas_used"] - stats["standard_intrinsic_gas"],
        "exceeds_tx_gas_cap": tx["gas_limit"] > cfg["tx_gas_cap"],
    }


def measure(
    network: str,
    initcode: bytes,
    calldata,
    *,
    headroom_pct: float = 0.0,
    mutation_count: int = 0,
    field_layout: Optional[list] = None,
    noncanonical_limit: Optional[int] = None,
    expect_success: bool = True,
) -> dict:
    """Deploy `initcode`, submit each proof to it and report the costs.

    `calldata` is one proof (bytes) or a list of proofs for the same circuit.
    With several, `gas_spread` reports how much receipt and charged gas vary;
    Monad charges the gas limit, so a wallet must cover the maximum.

    Rejection checks run against the first proof: `mutation_count` random
    one-byte changes, and, with `field_layout`, one non-canonical encoding per
    listed field element (see noncanonical_mutations).
    """
    cfg = NETWORKS[network]
    proofs = [calldata] if isinstance(calldata, (bytes, bytearray)) else list(calldata)
    if not proofs:
        raise ValueError("no calldata to measure")
    with local_node(network) as node:
        deployment = node.deploy(initcode)
        address = deployment["contract_address"]
        if expect_success:
            for i, data in enumerate(proofs):
                if not node.call_ok(address, data):
                    raise RuntimeError(f"proof {i} (unmodified) is rejected by the contract")
        first = proofs[0]
        rejected = sum(1 for m in mutations(first, mutation_count) if not node.call_ok(address, m))
        noncanonical = None
        if field_layout:
            variants = list(noncanonical_mutations(first, field_layout, noncanonical_limit))
            noncanonical = {
                "tried": len(variants),
                "rejected": sum(1 for v in variants if not node.call_ok(address, v)),
            }
        results = []
        for data in proofs:
            tx = node.transact(address, data, headroom_pct)
            stats = calldata_stats(data)
            results.append({"calldata": stats, "verification": _verification(tx, stats, cfg, headroom_pct)})
        used = sorted(r["verification"]["gas_used"] for r in results)
        charged = [r["verification"]["charged_gas"] for r in results]
        mid = len(used) // 2
        return {
            "network": network,
            "node": node.info(),
            "deployment": {
                "gas_used": deployment["gas_used"],
                "initcode_bytes": len(initcode),
                "runtime_bytes": deployment["runtime_bytes"],
                "exceeds_code_size_limit": deployment["runtime_bytes"] > cfg["code_size_limit"],
            },
            # The first proof, for single-proof use.
            "calldata": results[0]["calldata"],
            "verification": results[0]["verification"],
            "proofs": results,
            "gas_spread": {
                "proofs": len(used),
                "gas_used_min": used[0],
                "gas_used_median": used[mid] if len(used) % 2 else (used[mid - 1] + used[mid]) // 2,
                "gas_used_max": used[-1],
                "spread": used[-1] - used[0],
                "charged_gas_max": max(charged),
            },
            "mutations": {"tried": mutation_count, "rejected": rejected},
            "noncanonical": noncanonical,
        }
