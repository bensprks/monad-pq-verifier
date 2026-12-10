#!/usr/bin/env python3
"""Monad gas and rejection checks for `TargetSumXmss` on a local `anvil --network monad`.

Reads signatures exported by the Rust reference signer (`monad-pq-sig`), so every measured
signature is also a Rust -> Solidity differential check:

  (cd prover && cargo build --release --bin monad-pq-sig)
  prover/target/release/monad-pq-sig --production > /tmp/sig.json
  prover/target/release/monad-pq-sig --sweep 10 > /tmp/sig10.json
  prover/target/release/monad-pq-sig --sweep 14 > /tmp/sig14.json
  forge build && python3 -I scripts/bench_sig.py /tmp/sig.json /tmp/sig10.json /tmp/sig14.json

The named sets (`TargetSumXmss.W16_H10` .. `W16_V32_H14`) run against `TargetSumXmss<Set>Bench`,
which passes the parameters as compile-time constants as an inlining account would; any other set
(the `w` sweep) runs against `TargetSumXmssBench`, which unpacks deploy-time parameters at run time
and so costs a few thousand gas more. For every set it checks that every exported signature
verifies and that structured mutations (signature byte flips, wrong leaf, wrong root, the rho of
the next grinding counter, length +-1) revert, then sends each signature as its own transaction
(`verify`: the library alone). `charged` is Monad's gas_limit billing with the limit set to the
estimate; `exec` is the EVM execution gas from `debug_traceTransaction`, reported even when the
EIP-7623 calldata floor binds.

For the named sets it also measures, each consuming the exported leaves in ascending order on a
fresh deployment with one monotonic next-leaf slot, and checks that replaying a consumed leaf or
going back reverts:
  account      `consume`: `(publicSeed, root)` immutable, bare signature, library inlined;
  inline       `consumeEncoded`: `IHashSigVerifier` encoding (public key immutable), library inlined;
  staticcall   `TargetSumXmssStaticcallAccountBench`: the same encoding, verified by a `STATICCALL`
               to `src/sig/TargetSumXmssVerifier.sol` (deploy-time parameters).
plus `verifier`, a direct call to `TargetSumXmssVerifier.verify`, with its own mutation checks.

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

NAMED = {
    (4, 64, 512, 10): "W16H10",
    (4, 64, 512, 14): "W16H14",
    (4, 40, 332, 10): "W16V40H10",
    (4, 40, 332, 14): "W16V40H14",
    (4, 32, 272, 10): "W16V32H10",
    (4, 32, 272, 14): "W16V32H14",
}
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


def load(name: str, source: str = "TargetSumXmssBench.sol") -> dict:
    path = ROOT / "out" / source / f"{name}.json"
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
    seed, root = hx(pk["seed"]), hx(pk["root"])
    name = NAMED.get((ps["chunk_bits"], ps["chains"], ps["target"], ps["height"]))
    bench = load(f"TargetSumXmss{name}Bench" if name else "TargetSumXmssBench")
    args = (seed, root) if name else (packed(ps), seed, root)

    def deploy() -> str:
        return node.deploy(initcode(bench, *args))["contract_address"]

    to = deploy()
    sel = selector(bench, "verify(bytes32,bytes32,uint256,bytes32,bytes)")

    def enc(sig: dict, leaf: int | None = None, root: bytes | None = None, signature: bytes | None = None) -> bytes:
        return (
            sel
            + seed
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
        "security_bits": {"classical": round(kc, 1), "quantum": round(kq, 1)},
        "signatures_measured": len(runs),
        "rejections": rejections,
        "verify": summarize(runs),
    }
    if not name:
        return out

    def raw_call(sig: dict) -> bytes:
        return (
            selector(bench, "consume(uint256,bytes32,bytes)")
            + word(sig["leaf_index"])
            + hx(sig["message"])
            + word(0x60)
            + dyn_bytes(hx(sig["signature"]))
        )

    def encoded(sig: dict, leaf: int | None = None, signature: bytes | None = None, full: bytes | None = None) -> bytes:
        if full is not None:
            return full
        body = hx(sig["signature"]) if signature is None else signature
        return seed + root + word(sig["leaf_index"] if leaf is None else leaf) + body

    def encoded_call(artifact: dict, signature: str, *head: bytes):
        sel = selector(artifact, signature)
        return lambda sig, **kw: (
            sel + b"".join(head) + hx(sig["message"]) + word(0x20 * (len(head) + 2)) + dyn_bytes(encoded(sig, **kw))
        )

    verifier_art = load("TargetSumXmssVerifier", "TargetSumXmssVerifier.sol")
    verifier = node.deploy(initcode(verifier_art, packed(ps)))["contract_address"]
    key_call = selector(verifier_art, "publicKeyOf(bytes32,bytes32)") + seed + root
    key = hx(node.rpc("eth_call", {"to": verifier, "data": "0x" + key_call.hex()}, "latest"))
    if key != hx(pk["commitment"]):
        raise RuntimeError("Rust public key commitment differs from TargetSumXmssVerifier.publicKeyOf")
    for sig in ps["signatures"]:
        if encoded(sig) != hx(sig["encoded_signature"]):
            raise RuntimeError(f"Rust encoded signature differs at leaf {sig['leaf_index']}")
    direct = encoded_call(verifier_art, "verify(bytes32,bytes32,bytes)", key)
    for sig in ps["signatures"]:
        if not node.call_ok(verifier, direct(sig)):
            raise RuntimeError(f"verifier contract rejected leaf {sig['leaf_index']}")
    v_rej = verifier_rejections(node, verifier, direct, ps, ps["signatures"][0], rng)
    if v_rej["rejected"] != v_rej["tried"]:
        raise RuntimeError(f"verifier contract accepted a mutation: {v_rej}")
    out["verifier"] = summarize([send(node, verifier, direct(sig)) for sig in ps["signatures"]])
    out["verifier"]["rejections"] = v_rej
    out["account"] = bench_account(node, deploy(), raw_call, ps)
    out["inline"] = bench_account(
        node, deploy(), encoded_call(bench, "consumeEncoded(bytes32,bytes)"), ps
    )
    static_art = load("TargetSumXmssStaticcallAccountBench")
    static_to = node.deploy(initcode(static_art, word(int(verifier, 16)), key))["contract_address"]
    out["staticcall"] = bench_account(node, static_to, encoded_call(static_art, "consumeEncoded(bytes32,bytes)"), ps)
    return out


def verifier_rejections(node: mb.Node, to: str, call, ps: dict, sig: dict, rng: random.Random) -> dict:
    raw = hx(sig["signature"])
    pk = ps["public_key"]
    good = hx(pk["seed"]) + hx(pk["root"]) + word(sig["leaf_index"]) + raw
    cases = []
    for i in [*range(0, 96, 4), *rng.sample(range(96, len(good)), 16)]:
        m = bytearray(good)
        m[i] ^= rng.randrange(1, 256)
        cases.append(call(sig, full=bytes(m)))
    cases += [
        call(sig, full=hx(pk["root"]) + hx(pk["seed"]) + good[64:]),
        call(sig, leaf=sig["leaf_index"] ^ 1),
        call(sig, leaf=sig["leaf_index"] + (1 << ps["height"])),
        call(sig, signature=hx(sig["rho_next_counter"]) + raw[32:]),
        call(sig, signature=raw + b"\x00"),
        call(sig, signature=raw[:-1]),
    ]
    return {"tried": len(cases), "rejected": sum(1 for c in cases if not node.call_ok(to, c))}


def bench_account(node: mb.Node, to: str, call, ps: dict) -> dict:
    sigs = sorted(ps["signatures"], key=lambda s: s["leaf_index"])
    runs = [send(node, to, call(sig)) for sig in sigs]
    replay_rejected = not node.call_ok(to, call(sigs[-1])) and not node.call_ok(to, call(sigs[0]))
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
    named = [r for r in results if "inline" in r]
    if named:
        rows += [
            "",
            "Encoded `IHashSigVerifier` form, charged gas (exec gas, calldata bytes):",
            "",
            "| set | verifier contract, direct | account, library inlined | account, STATICCALL to verifier |",
            "|---|---:|---:|---:|",
        ]
        for r in named:
            cells = [r["verifier"], r["inline"]["consume"], r["staticcall"]["consume"]]
            rows.append(
                f"| {r['set']} | "
                + " | ".join(
                    f"{c['charged_gas_max']:,} ({c['execution_gas_max']:,}, {c['calldata_bytes']:,} B)" for c in cells
                )
                + " |"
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
            f"PASS  {r['set']:9s} w={r['w']:2d} h={r['height']:2d} sig={r['signature_bytes']:5,d} B  "
            f"exec={v['execution_gas_max']:7,d}  floor={v['floor_gas_max']:7,d}  "
            f"charged={v['charged_gas_max']:7,d} (spread {v['charged_gas_spread']})  "
            f"rejected {r['rejections']['rejected']}/{r['rejections']['tried']}"
        )
        if "account" in r:
            c = r["account"]["consume"]
            line += f"  account charged={c['charged_gas_max']:,} exec={c['execution_gas_max']:,}"
        if "inline" in r:
            line += (
                f"  inline={r['inline']['consume']['charged_gas_max']:,}"
                f"  staticcall={r['staticcall']['consume']['charged_gas_max']:,}"
                f"  verifier rejected {r['verifier']['rejections']['rejected']}/{r['verifier']['rejections']['tried']}"
            )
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
