#!/usr/bin/env python3
"""Check the harness against answers known in advance, on local Monad and Ethereum.

  python3 harness/selftest.py [--network monad|ethereum|both] [--json]

Checks:
  floor       a contract that does nothing pays exactly the EIP-7623 calldata floor
  execution   a loop of known cost reports exactly that execution gas
  charging    with 10% headroom, Monad charges the gas limit and Ethereum the gas used
  mutations   a hash-commitment contract rejects every mutated input and a no-op
              contract rejects none, so the mutation check can tell them apart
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
