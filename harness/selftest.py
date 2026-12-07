#!/usr/bin/env python3
"""Check the harness against answers known in advance, on local Monad and Ethereum.

  python3 harness/selftest.py [--network monad|ethereum|both] [--json]

Checks:
  floor       a contract that does nothing pays exactly the EIP-7623 calldata floor
  execution   a loop of known cost reports exactly that execution gas
  charging    with 10% headroom, Monad charges the gas limit and Ethereum the gas used
  mutations   a hash-commitment contract rejects every mutated input and a no-op
              contract rejects none, so the mutation check can tell them apart
  spread      a contract whose cost depends on its input reports exactly the
              expected gas spread across proofs; a fixed-cost one reports none
  canonical   a field check without `x < p` accepts x + p, and one with it rejects
              it, so the non-canonical check catches a missing range check
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import evm  # noqa: E402

SINK = bytes([0x00])  # STOP

LOOP_N = 10_000
# PUSH2 N; JUMPDEST; PUSH1 1; SWAP1; SUB; DUP1; PUSH1 3; JUMPI; STOP
LOOP = bytes([0x61, LOOP_N >> 8, LOOP_N & 0xFF, 0x5B, 0x60, 0x01, 0x90, 0x03, 0x80, 0x60, 0x03, 0x57, 0x00])
LOOP_EXEC_GAS = 3 + 26 * LOOP_N  # PUSH2, then JUMPDEST+PUSH1+SWAP1+SUB+DUP1+PUSH1+JUMPI per iteration
# The same loop, with the iteration count read from calldata word 0.
LOOP_FROM_CALLDATA = bytes([0x5F, 0x35, 0x5B, 0x60, 0x01, 0x90, 0x03, 0x80, 0x60, 0x02, 0x57, 0x00])

BN254_FR = 21888242871839275222246405745257275088548364400416034343698204186575808495617


def _with_jump(body: bytes, accept_tail: bytes = bytes([0x5B, 0x00])) -> bytes:
    """body leaves a condition on the stack; jump to STOP if true, else REVERT."""
    dest = len(body) + 2 + 1 + 3  # PUSH1 dest, JUMPI, PUSH0 PUSH0 REVERT
    return body + bytes([0x60, dest, 0x57, 0x5F, 0x5F, 0xFD]) + accept_tail


def field_check(p: int, expected: int, range_check: bool) -> bytes:
    """Accepts calldata word w iff w mod p == expected (and, with range_check, w < p)."""
    push_p = bytes([0x7F]) + p.to_bytes(32, "big")
    body = b""
    if range_check:
        body += push_p + bytes([0x5F, 0x35, 0x10])  # w < p
    body += push_p + bytes([0x5F, 0x5F, 0x35, 0x08])  # ADDMOD(w, 0, p)
    body += bytes([0x7F]) + expected.to_bytes(32, "big") + bytes([0x14])  # == expected
    if range_check:
        body += bytes([0x16])  # AND
    return _with_jump(body)


def commitment_contract(expected_hash: bytes) -> bytes:
    """Accepts calldata iff keccak256(calldata) == expected_hash, else reverts."""
    assert len(expected_hash) == 32
    return (
        bytes([0x36, 0x5F, 0x5F, 0x37])  # CALLDATASIZE PUSH0 PUSH0 CALLDATACOPY
        + bytes([0x36, 0x5F, 0x20])  # CALLDATASIZE PUSH0 KECCAK256
        + bytes([0x7F]) + expected_hash  # PUSH32 expected
        + bytes([0x14, 0x60, 0x2F, 0x57])  # EQ PUSH1 47 JUMPI
        + bytes([0x5F, 0x5F, 0xFD])  # PUSH0 PUSH0 REVERT
        + bytes([0x5B, 0x00])  # JUMPDEST STOP
    )


def keccak_via_node(node: evm.Node, data: bytes) -> bytes:
    return bytes.fromhex(node.rpc("web3_sha3", "0x" + data.hex())[2:])


def run(network: str) -> list:
    checks = []

    def check(name, ok, detail):
        checks.append({"network": network, "check": name, "ok": bool(ok), "detail": detail})

    rng = random.Random(1)
    for label, data in [
        ("1 KiB nonzero", bytes(rng.randrange(1, 256) for _ in range(1024))),
        ("100 KiB nonzero", bytes(rng.randrange(1, 256) for _ in range(100 * 1024))),
        ("10 KiB zero", bytes(10 * 1024)),
    ]:
        m = evm.measure(network, evm.runtime_to_initcode(SINK), data)
        v, c = m["verification"], m["calldata"]
        check(f"floor: {label}", v["gas_used"] == c["floor_gas"],
              f"gas_used={v['gas_used']:,} floor={c['floor_gas']:,} standard={c['standard_intrinsic_gas']:,}")

    m = evm.measure(network, evm.runtime_to_initcode(LOOP), b"")
    v = m["verification"]
    check("execution: known loop", v["execution_gas"] == LOOP_EXEC_GAS,
          f"execution_gas={v['execution_gas']} expected={LOOP_EXEC_GAS}")

    m = evm.measure(network, evm.runtime_to_initcode(LOOP), b"", headroom_pct=10.0)
    v = m["verification"]
    expected = v["gas_limit"] if network == "monad" else v["gas_used"]
    check("charging: 10% headroom", v["charged_gas"] == expected,
          f"charged={v['charged_gas']:,} gas_used={v['gas_used']:,} gas_limit={v['gas_limit']:,}")

    data = bytes(rng.randrange(0, 256) for _ in range(4096))
    with evm.local_node(network) as node:
        digest = keccak_via_node(node, data)
    m = evm.measure(network, evm.runtime_to_initcode(commitment_contract(digest)), data, mutation_count=32)
    check("mutations: commitment contract rejects all", m["mutations"]["rejected"] == 32, str(m["mutations"]))
    m = evm.measure(network, evm.runtime_to_initcode(SINK), data, mutation_count=8)
    check("mutations: no-op contract rejects none", m["mutations"]["rejected"] == 0, str(m["mutations"]))

    counts = [100, 150, 200]  # one nonzero calldata byte each, so calldata gas is equal
    proofs = [n.to_bytes(32, "big") for n in counts]
    m = evm.measure(network, evm.runtime_to_initcode(LOOP_FROM_CALLDATA), proofs)
    expected_spread = 26 * (max(counts) - min(counts))
    check("spread: input-dependent loop", m["gas_spread"]["spread"] == expected_spread,
          f"spread={m['gas_spread']['spread']} expected={expected_spread} max={m['gas_spread']['gas_used_max']:,}")
    fixed = [bytes([0xAA]) * 64, bytes([0xBB]) * 64, bytes([0xCC]) * 64]
    m = evm.measure(network, evm.runtime_to_initcode(LOOP), fixed)
    check("spread: fixed-cost contract", m["gas_spread"]["spread"] == 0, str(m["gas_spread"]))

    w = 123456789
    layout = [{"offset": 0, "size": 32, "modulus": BN254_FR}]
    m = evm.measure(network, evm.runtime_to_initcode(field_check(BN254_FR, w, False)), w.to_bytes(32, "big"),
                    field_layout=layout)
    check("canonical: no range check accepts x + p", m["noncanonical"] == {"tried": 1, "rejected": 0}, str(m["noncanonical"]))
    m = evm.measure(network, evm.runtime_to_initcode(field_check(BN254_FR, w, True)), w.to_bytes(32, "big"),
                    field_layout=layout)
    check("canonical: range check rejects x + p", m["noncanonical"] == {"tried": 1, "rejected": 1}, str(m["noncanonical"]))
    return checks


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--network", choices=[*evm.NETWORKS, "both"], default="both")
    p.add_argument("--json", action="store_true", help="print the checks as JSON")
    args = p.parse_args(argv)
    networks = list(evm.NETWORKS) if args.network == "both" else [args.network]
    checks = [c for n in networks for c in run(n)]
    if args.json:
        print(json.dumps(checks, indent=2))
    else:
        for c in checks:
            print(f"{'PASS' if c['ok'] else 'FAIL'}  {c['network']:<8}  {c['check']:<45} {c['detail']}")
    return 0 if all(c["ok"] for c in checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
