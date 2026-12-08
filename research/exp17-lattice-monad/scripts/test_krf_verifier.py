#!/usr/bin/env python3
"""Differential test and gas of kernels/KrfRowVerifier.sol against ref/krf.py on anvil --network monad.

For each case the prover side is built in Python (krf.lift_row), the transcript hash and Proth prime
are recomputed exactly as the contract does, and the contract's verdict (accept / reject / revert) is
compared with the reference: krf.check_row_fp at the same prime for the fingerprint identity, and the
lane bounds for reverts. Cheating cases re-derive the prime after the change, so they exercise the
fingerprint check itself, not just transcript binding.

Usage:
  FOUNDRY_SRC=research/exp17-lattice-monad/kernels FOUNDRY_OUT=out-k forge build --skip test
  python3 -I research/exp17-lattice-monad/scripts/test_krf_verifier.py \
      --artifact out-k/KrfRowVerifier.sol/KrfRowVerifier.json --out research/exp17-lattice-monad/results/krf_verifier.json
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "scripts"))
sys.path.insert(0, os.path.join(HERE, "..", "ref"))
sys.path.insert(0, HERE)
import monad_bench as mb  # noqa: E402
import krf  # noqa: E402
from bench_kernels import encode  # noqa: E402
from keccak import keccak256  # noqa: E402

Q, D, K = (1 << 32) - 99, 64, 64
OFF_Z, OFF_G, OFF_H = 1 << 15, 1 << 23, 1 << 55
SIG = "verifyRow(address,uint256,uint256,bytes)"
KINDS = ["honest", "t", "g", "h", "z", "rom", "t_noncanonical", "z_lane", "h_lane", "length", "off"]


def lanes(p: list, off: int) -> bytes:
    return krf.pack_be([c + off for c in p], K)


def in_bounds(z, t, g, h) -> bool:
    ok = all(-OFF_Z <= c < OFF_Z for zj in z for c in zj)
    ok = ok and all(0 <= c < Q for c in t)
    ok = ok and all(-OFF_G <= c < OFF_G for c in g)
    return ok and all(-OFF_H <= c < OFF_H for c in h)


def build(rom_addr: str, z, t, g, h):
    """Proof bytes and the prime the contract will derive. Out-of-lane values are encoded raw (the
    contract must revert on them), so they are clamped into the 64-bit slot only for packing."""
    m = len(z)
    enc = lambda p, off: krf.pack_be([(c + off) % (1 << 64) for c in p], K)  # noqa: E731
    body = b"".join(enc(zj, OFF_Z) for zj in z) + enc(t, 0) + enc(g, OFF_G) + enc(h, OFF_H)
    pre = b"exp17-krf-row".ljust(32, b"\0") + int(rom_addr, 16).to_bytes(32, "big") + m.to_bytes(32, "big")
    H = int.from_bytes(keccak256(pre + body), "big")
    found = krf.proth_prove(H)
    if found is None:  # no prime among the 512 offsets (~0.3%): the prover re-randomises
        return None, None
    P, off, w = found
    return body + off.to_bytes(32, "big") + w.to_bytes(32, "big"), P


def lifted_exact(rc) -> bool:
    """sum_j a_j z_j - t - q g - (X^d + 1) h == 0 in Z[X] (the identity the contract fingerprints)."""
    u = [0] * (2 * D)
    for aj, zj in zip(rc.a_row, rc.z):
        for i, c in enumerate(krf.poly_mul_z(aj, zj)):
            u[i] += c
    for i in range(D):
        u[i] -= rc.t[i] + Q * rc.g[i] + rc.h[i]
        u[i + D] -= rc.h[i]
    return not any(u)


def call(node, addr, ids, args) -> str:
    data = encode(bytes.fromhex(ids[SIG]), args)
    try:
        r = node.rpc("eth_call", {"to": addr, "data": "0x" + data.hex()}, "latest")
    except Exception:  # noqa: BLE001 - any revert
        return "revert"
    return "accept" if int(r, 16) == 1 else "reject"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--artifact", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--cases", type=int, default=66)
    args = ap.parse_args(argv)
    art = json.load(open(args.artifact))
    ids = dict(art["methodIdentifiers"])
    runtime = bytes.fromhex(art["deployedBytecode"]["object"].removeprefix("0x"))
    rng = random.Random(1717)
    res: dict = {"runtime_bytes": len(runtime), "cases": {}, "gas": {}}
    with mb.local_monad() as node:
        ver = node.deploy(mb.runtime_to_initcode(runtime))["contract_address"]
        mmax = 8
        a_full = [[rng.randrange(Q) for _ in range(D)] for _ in range(mmax)]
        rom = node.deploy(mb.runtime_to_initcode(b"\x00" + b"".join(krf.pack_be(a, K) for a in a_full)))
        rom = rom["contract_address"]
        counts: dict = {}
        retries = 0
        for case in range(args.cases):
            kind = KINDS[case % len(KINDS)]
            while True:
                m = rng.choice([1, 2, 4, 8])
                a_row = a_full[:m]
                z = [[rng.randrange(-1024, 1025) for _ in range(D)] for _ in range(m)]
                if kind == "rom":  # the prover lifts against a different matrix than the ROM holds
                    t, g, h = krf.lift_row([[(c + 1) % Q for c in a] for a in a_row], z, Q, D)
                else:
                    t, g, h = krf.lift_row(a_row, z, Q, D)
                i = rng.randrange(D)
                if kind == "t":
                    t[i] = (t[i] + rng.randrange(1, Q)) % Q
                elif kind == "g":
                    g[i] += rng.choice([-1, 1])
                elif kind == "h":
                    h[min(i, D - 2)] += rng.choice([-1, 1])
                elif kind == "z":
                    z[rng.randrange(m)][i] += rng.choice([-1, 1])
                elif kind == "t_noncanonical":  # same residue, lifted differently: t + q, g - 1
                    t[i] += Q
                    g[i] -= 1
                elif kind == "z_lane":
                    z[0][i] = OFF_Z
                elif kind == "h_lane":
                    h[i] = OFF_H
                body, P = build(rom, z, t, g, h)
                if body is None:
                    retries += 1
                    continue
                if kind == "length":
                    body = body + b"\x00"
                elif kind == "off":
                    body = body[:-64] + (int.from_bytes(body[-64:-32], "big") ^ 1).to_bytes(32, "big") + body[-32:]
                got = call(node, ver, ids, [int(rom, 16), m, 1, body])
                if kind in ("length", "off") or not in_bounds(z, t, g, h):
                    want = "revert"
                else:
                    rc = krf.RowCheck(a_row, z, t, g, h)
                    want = "accept" if krf.check_row_fp(rc, Q, D, K, P) else "reject"
                    assert (want == "accept") == lifted_exact(rc), (case, kind)
                    if not krf.check_row_exact(rc, Q, D):
                        assert want == "reject", (case, kind)  # a false R_q relation never passes
                assert got == want, (case, kind, m, got, want)
                counts[f"{kind}:{got}"] = counts.get(f"{kind}:{got}", 0) + 1
                break
        res["cases"] = counts
        res["proth_retries"] = retries
        for m in (1, 4, 8):
            z = [[rng.randrange(-1024, 1025) for _ in range(D)] for _ in range(m)]
            t, g, h = krf.lift_row(a_full[:m], z, Q, D)
            body, _ = build(rom, z, t, g, h)
            while body is None:
                z[0][0] = rng.randrange(-1024, 1025)
                t, g, h = krf.lift_row(a_full[:m], z, Q, D)
                body, _ = build(rom, z, t, g, h)
            gas = {}
            for reps in (1, 3):
                data = encode(bytes.fromhex(ids[SIG]), [int(rom, 16), m, reps, body])
                tx = node.transact(ver, data)
                st = mb.calldata_stats(data)
                gas[reps] = {"gas_used": tx["gas_used"], "floor": st["floor_gas"]}
            res["gas"][str(m)] = {
                "exec_per_verification": (gas[3]["gas_used"] - gas[1]["gas_used"]) / 2,
                "proof_bytes": len(body),
                "tx_gas_used_reps1": gas[1]["gas_used"],
                "floor_binds_reps1": gas[1]["gas_used"] == gas[1]["floor"],
            }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w") as fh:
        json.dump(res, fh, indent=1, sort_keys=True)
    print(json.dumps(res, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
