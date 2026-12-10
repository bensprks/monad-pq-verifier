#!/usr/bin/env python3
"""Monad gas and rejection checks for `TargetSumXmss` on a local `anvil --network monad`.

Reads signatures exported by the Rust reference signer (`monad-pq-sig`), so every measured
signature is also a Rust -> Solidity differential check:

  (cd prover && cargo build --release --bin monad-pq-sig)
  prover/target/release/monad-pq-sig --production > /tmp/sig.json
  prover/target/release/monad-pq-sig --sweep 10 > /tmp/sig10.json
  prover/target/release/monad-pq-sig --sweep 14 > /tmp/sig14.json
  forge build && python3 -I scripts/bench_sig.py /tmp/sig.json /tmp/sig10.json /tmp/sig14.json

The production sets `W16_H10` and `W16_H14` run against `TargetSumXmssW16H{10,14}Bench`, which
pass the parameters as compile-time constants as an account would; any other set (the `w` sweep)
runs against `TargetSumXmssBench`, which unpacks deploy-time parameters at run time and so costs a
few thousand gas more. For every set it checks that every exported signature
verifies and that structured mutations (signature byte flips, wrong leaf, wrong root, the rho of
the next grinding counter, length +-1) revert, then sends each signature as its own transaction.
`charged` is Monad's gas_limit billing with the limit set to the estimate; `exec` is the EVM
execution gas from `debug_traceTransaction`, reported even when the EIP-7623 calldata floor binds.
For the production sets it also measures `TargetSumXmssAccountW16H{10,14}Bench` (immutable key plus
one monotonic next-leaf slot) consuming the exported leaves in ascending order, and checks that
replaying a consumed leaf or going back reverts.

`security` is the (classical, quantum) bit level from Corollary 2 of ePrint 2025/055 with the
Table 1 (Q)ROM bounds, i.e. Parameter Requirements 2 and 3 solved for k_C and k_Q.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import monad_bench as mb  # noqa: E402

PRODUCTION = {(4, 64, 512, 10): "W16H10", (4, 64, 512, 14): "W16H14"}
LOG_K = 16  # signer attempts K = 2^16 (`MAX_ATTEMPTS` in prover/src/target_sum_xmss.rs)
HASH_BITS = 256  # |H| = |P| = |R| = 2^256


def security_bits(chunk_bits: int, chains: int, height: int) -> tuple[float, float]:
    """Largest (k_C, k_Q) meeting eqs. (13)-(16) of ePrint 2025/055 with q_s <= L = 2^height."""
    l5, l3, l12 = math.log2(5), math.log2(3), math.log2(12)
    b, v, h, n = chunk_bits, chains, height, HASH_BITS
    vb = v * b
    classical = min(
        vb - l5 - 1,  # (13) message-hash output
        n - l5 - h - LOG_K - 1,  # (14) randomness rho
        n - l5 - 2 * b - h - math.log2(v),  # (15) hash output, undetectability term
        n - l5 - 3,  # (16) public parameter
    )
    quantum = min(
        (vb - 3) / 2 - l5 - 1,
        (n - h) / 2 - l5 - l3 - LOG_K,
        n / 2 - l5 - 2 * b - h - math.log2(v) - l12,
        (n - 5) / 2 - l5 - 2,
    )
    return classical, quantum


def word(x: int | bytes) -> bytes:
    return x if isinstance(x, bytes) else x.to_bytes(32, "big")


def hx(s: str) -> bytes:
    return bytes.fromhex(s[2:])


def dyn_bytes(data: bytes) -> bytes:
    return word(len(data)) + data + b"\x00" * ((-len(data)) % 32)


def selector(artifact: dict, signature: str) -> bytes:
    return bytes.fromhex(artifact["methodIdentifiers"][signature])


def load(name: str) -> dict:
    path = ROOT / "out" / "TargetSumXmssBench.sol" / f"{name}.json"
    if not path.is_file():
        sys.exit(f"missing {path}; run `forge build` first")
    return json.loads(path.read_text(encoding="utf-8"))


def initcode(artifact: dict, *args: int | bytes) -> bytes:
    return hx(artifact["bytecode"]["object"]) + b"".join(word(a) for a in args)


def packed(ps: dict) -> int:
    return ps["chunk_bits"] | ps["chains"] << 8 | ps["target"] << 24 | ps["height"] << 40


def send(node: mb.Node, to: str, data: bytes) -> dict:
    """One transaction with gas_limit = estimate: charged gas, gas used, floor and execution gas."""
    tx = {"from": node.sender, "to": to, "data": "0x" + data.hex()}
    limit = int(node.rpc("eth_estimateGas", tx), 16)
    before = node.balance()
    tx_hash = node.rpc("eth_sendTransaction", {**tx, "gas": hex(limit)})
    receipt = None
    for _ in range(600):
        receipt = node.rpc("eth_getTransactionReceipt", tx_hash)
        if receipt:
            break
        time.sleep(0.05)
    if not receipt or int(receipt["status"], 16) != 1:
        raise RuntimeError(f"transaction failed: {receipt}")
    price = int(receipt["effectiveGasPrice"], 16)
    trace = node.rpc(
        "debug_traceTransaction",
        tx_hash,
        {"disableStack": True, "disableMemory": True, "disableStorage": True},
    )
    logs = trace["structLogs"]
    stats = mb.calldata_stats(data)
    return {
        "calldata_bytes": len(data),
        "gas_limit": limit,
        "gas_used": int(receipt["gasUsed"], 16),
        "charged_gas": (before - node.balance()) // price,
        "floor_gas": stats["floor_gas"],
        "standard_intrinsic_gas": stats["standard_intrinsic_gas"],
        "execution_gas": logs[0]["gas"] - logs[-1]["gas"] + logs[-1]["gasCost"],
    }


def rejection_checks(node: mb.Node, to: str, encode, ps: dict, sig: dict, rng: random.Random) -> dict:
    raw = hx(sig["signature"])
    cases = []
    for _ in range(32):
        i = rng.randrange(len(raw))
        m = bytearray(raw)
        m[i] ^= rng.randrange(1, 256)
        cases.append(encode(sig, signature=bytes(m)))
    leaf = sig["leaf_index"]
    cases += [
        encode(sig, leaf=leaf ^ 1),
        encode(sig, leaf=leaf + (1 << ps["height"])),
        encode(sig, root=bytes(32)),
        encode(sig, signature=hx(sig["rho_next_counter"]) + raw[32:]),
        encode(sig, signature=raw + b"\x00"),
        encode(sig, signature=raw[:-1]),
    ]
    return {"tried": len(cases), "rejected": sum(1 for c in cases if not node.call_ok(to, c))}


def bench_set(node: mb.Node, ps: dict, rng: random.Random) -> dict:
    pk = ps["public_key"]
    name = PRODUCTION.get((ps["chunk_bits"], ps["chains"], ps["target"], ps["height"]))
    if name:
        bench = load(f"TargetSumXmss{name}Bench")
        to = node.deploy(initcode(bench))["contract_address"]
    else:
        bench = load("TargetSumXmssBench")
        to = node.deploy(initcode(bench, packed(ps)))["contract_address"]
    sel = selector(bench, "verify(bytes32,bytes32,uint256,bytes32,bytes)")

    def enc(sig: dict, leaf: int | None = None, root: bytes | None = None, signature: bytes | None = None) -> bytes:
        return (
            sel
            + hx(pk["seed"])
            + (root if root is not None else hx(pk["root"]))
            + word(sig["leaf_index"] if leaf is None else leaf)
            + hx(sig["message"])
            + word(0xA0)
            + dyn_bytes(hx(sig["signature"]) if signature is None else signature)
        )

    for sig in ps["signatures"]:
        if not node.call_ok(to, enc(sig)):
            raise RuntimeError(f"valid Rust signature rejected: w={ps['w']} h={ps['height']} leaf={sig['leaf_index']}")
    rejections = rejection_checks(node, to, enc, ps, ps["signatures"][0], rng)
    if rejections["rejected"] != rejections["tried"]:
        raise RuntimeError(f"mutation accepted: {rejections}")
    runs = [send(node, to, enc(sig)) for sig in ps["signatures"]]
    kc, kq = security_bits(ps["chunk_bits"], ps["chains"], ps["height"])
    out = {
        "set": name or "sweep",
        "w": ps["w"],
        "chains": ps["chains"],
        "target": ps["target"],
        "height": ps["height"],
        "signature_bytes": ps["signature_bytes"],
        "verifier_chain_steps": ps["verifier_chain_steps"],
        "expected_grinding_attempts": 1 / ps["target_probability"],
        "security_bits": {"classical": math.floor(kc), "quantum": math.floor(kq)},
        "signatures_measured": len(runs),
        "rejections": rejections,
        "verify": summarize(runs),
    }
    if name:
        out["account"] = bench_account(node, ps, load(f"TargetSumXmssAccount{name}Bench"))
    return out


def bench_account(node: mb.Node, ps: dict, account: dict) -> dict:
    pk = ps["public_key"]
    sel = selector(account, "consume(uint256,bytes32,bytes)")

    def enc(sig: dict) -> bytes:
        return sel + word(sig["leaf_index"]) + hx(sig["message"]) + word(0x60) + dyn_bytes(hx(sig["signature"]))

    to = node.deploy(initcode(account, hx(pk["seed"]), hx(pk["root"])))["contract_address"]
    sigs = sorted(ps["signatures"], key=lambda s: s["leaf_index"])
    runs = [send(node, to, enc(sig)) for sig in sigs]
    replay_rejected = not node.call_ok(to, enc(sigs[-1])) and not node.call_ok(to, enc(sigs[0]))
    if not replay_rejected:
        raise RuntimeError("account accepted a consumed leaf")
    return {"consume": summarize(runs), "replay_rejected": replay_rejected}


def summarize(runs: list[dict]) -> dict:
    charged = [r["charged_gas"] for r in runs]
    return {
        "calldata_bytes": max(r["calldata_bytes"] for r in runs),
        "floor_gas_max": max(r["floor_gas"] for r in runs),
        "execution_gas_max": max(r["execution_gas"] for r in runs),
        "execution_gas_min": min(r["execution_gas"] for r in runs),
        "charged_gas_max": max(charged),
        "charged_gas_spread": max(charged) - min(charged),
        "floor_binds": all(r["gas_used"] == r["floor_gas"] for r in runs),
        "runs": runs,
    }


def table(results: list[dict]) -> list[str]:
    rows = [
        "| set | w | v | T | h | sig B | calldata B | exec gas | floor gas | charged gas | spread | binds | account charged | security (C/Q) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---|",
    ]
    for r in results:
        v = r["verify"]
        acct = f"{r['account']['consume']['charged_gas_max']:,}" if "account" in r else "-"
        rows.append(
            f"| {r['set']} | {r['w']} | {r['chains']} | {r['target']} | {r['height']} | {r['signature_bytes']:,} | "
            f"{v['calldata_bytes']:,} | {v['execution_gas_max']:,} | {v['floor_gas_max']:,} | "
            f"{v['charged_gas_max']:,} | {v['charged_gas_spread']:,} | "
            f"{'floor' if v['floor_binds'] else 'exec'} | {acct} | "
            f"{r['security_bits']['classical']} / {r['security_bits']['quantum']} |"
        )
    return rows


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("exports", nargs="+", help="JSON from `monad-pq-sig` (one parameter set or a sweep list)")
    ap.add_argument("--json-out", help="write the full report here")
    ap.add_argument("--summary-md", help="append the Markdown table here (default: $GITHUB_STEP_SUMMARY)")
    args = ap.parse_args(argv)

    sets: list[dict] = []
    for path in args.exports:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        sets.extend(data if isinstance(data, list) else [data])
    rng = random.Random(0)
    with mb.local_monad("--steps-tracing") as node:
        results = [bench_set(node, ps, rng) for ps in sets]

    for r in results:
        v = r["verify"]
        line = (
            f"PASS  {r['set']:6s} w={r['w']:2d} h={r['height']:2d} sig={r['signature_bytes']:5,d} B  "
            f"exec={v['execution_gas_max']:7,d}  floor={v['floor_gas_max']:7,d}  "
            f"charged={v['charged_gas_max']:7,d} (spread {v['charged_gas_spread']})  "
            f"rejected {r['rejections']['rejected']}/{r['rejections']['tried']}"
        )
        if "account" in r:
            c = r["account"]["consume"]
            line += f"  account charged={c['charged_gas_max']:,} exec={c['execution_gas_max']:,}"
        print(line)
    rows = table(results)
    print("\n".join(rows))
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    summary = args.summary_md or os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("### TargetSumXmss on local Monad (measured)\n\n" + "\n".join(rows) + "\n\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
