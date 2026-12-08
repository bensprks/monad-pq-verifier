#!/usr/bin/env python3
"""Measure LatticeKernels on a disposable local Monad node (`anvil --network monad`).

Each kernel is called by a real transaction. Execution gas is `gas_used - standard intrinsic gas`
(21,000 + 4 gas per calldata token), and is only used when the EIP-7623 floor does not bind.
Per-operation gas is the slope between two loop counts with calldata of the same length.

Usage (inside the container, repo at /work/repo, forge artifacts built):
  python3 -I research/exp16-lattice-pcs/scripts/bench_kernels.py \
      --artifact out/LatticeKernels.sol/LatticeKernels.json --out research/exp16-lattice-pcs/results/kernels.json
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
import monad_bench as mb  # noqa: E402

# Moduli used by the kernels (all exact primes).
Q32 = 0x7F000001  # KoalaBear 2^31 - 2^24 + 1 (stand-in for a ~32-bit lattice/field modulus)
Q32_W = 3  # cost stand-in for the X^4 - w reduction constant
GOLD = 0xFFFFFFFF00000001  # Goldilocks 2^64 - 2^32 + 1
GOLD_W2 = 7  # X^2 - 7 irreducible over Goldilocks
GOLD_W3 = 7  # X^3 - 7 (cost stand-in)
P128 = (1 << 128) - 159  # 2^128 - 159 is prime
Q64_NTT = 0xFFFFFFFF00000001  # Goldilocks has 2^32-th roots of unity
GOLD_GEN = 7  # multiplicative generator of Goldilocks
AKITA_Q32 = (1 << 32) - 99  # Akita fp32 profile modulus
AKITA_Q128 = (1 << 128) - (1 << 32) + 22537  # Akita fp128 profile modulus (Prime128OffsetA7F7)


def word(x: int) -> bytes:
    return (x % (1 << 256)).to_bytes(32, "big")


def encode(selector: bytes, args: list) -> bytes:
    """Minimal ABI encoder: ints and one or more `bytes` (dynamic) arguments."""
    head, tail = b"", b""
    n = len(args)
    for a in args:
        if isinstance(a, (bytes, bytearray)):
            head += word(32 * n + len(tail))
            pad = (-len(a)) % 32
            tail += word(len(a)) + bytes(a) + b"\x00" * pad
        else:
            head += word(int(a))
    return selector + head + tail


class Bench:
    def __init__(self, node, addr, ids):
        self.node, self.addr, self.ids = node, addr, ids

    def exec_gas(self, sig: str, args: list) -> int:
        data = encode(bytes.fromhex(self.ids[sig]), args)
        tx = self.node.transact(self.addr, data)
        st = mb.calldata_stats(data)
        if tx["gas_used"] == st["floor_gas"]:
            raise RuntimeError(f"EIP-7623 floor binds for {sig}; raise n")
        return tx["gas_used"] - st["standard_intrinsic_gas"]

    def slope(self, sig: str, make_args, n1: int, n2: int) -> dict:
        """make_args(n) must give calldata of a length independent of n."""
        g1 = self.exec_gas(sig, make_args(n1))
        g2 = self.exec_gas(sig, make_args(n2))
        return {"n1": n1, "n2": n2, "exec_n1": g1, "exec_n2": g2, "per_op": (g2 - g1) / (n2 - n1)}


def rand_bytes(rng, n):
    return bytes(rng.randrange(256) for _ in range(n))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--artifact", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)

    art = json.load(open(args.artifact))
    ids = {k: v for k, v in art["methodIdentifiers"].items()}
    runtime = bytes.fromhex(art["deployedBytecode"]["object"].removeprefix("0x"))
    rng = random.Random(16)
    res: dict = {"runtime_bytes": len(runtime)}

    with mb.local_monad() as node:
        dep = node.deploy(mb.runtime_to_initcode(runtime))
        b = Bench(node, dep["contract_address"], ids)
        a5 = rng.randrange(Q32)
        r = {}
        # --- field / modulus arithmetic ---
        r["zq_mulmod_q32"] = b.slope("zqMulChain(uint256,uint256,uint256,uint256)",
                                     lambda n: [Q32, 12345, 67890, n], 1000, 5000)
        r["zq_mulmod_p128"] = b.slope("zqMulChain(uint256,uint256,uint256,uint256)",
                                      lambda n: [P128, (1 << 120) + 5, (1 << 127) + 3, n], 1000, 5000)
        u = b.slope("zqMulUnrolled16(uint256,uint256,uint256,uint256)",
                    lambda n: [P128, (1 << 120) + 5, (1 << 127) + 3, n], 100, 400)
        u["per_op"] = u["per_op"] / 16
        r["zq_mulmod_p128_unrolled"] = u
        u = b.slope("zqAddUnrolled16(uint256,uint256,uint256,uint256)",
                    lambda n: [P128, 5, (1 << 127) + 3, n], 100, 400)
        u["per_op"] = u["per_op"] / 16
        r["zq_addmod_p128_unrolled"] = u
        r["zq_addmod"] = b.slope("zqAddChain(uint256,uint256,uint256,uint256)",
                                 lambda n: [P128, 5, (1 << 127) + 3, n], 1000, 5000)
        fill = b.slope("zqFillOnly(uint256,uint256,uint256)", lambda n: [GOLD, 7, n], 1000, 3000)
        dot = b.slope("zqDotLazy(uint256,uint256,uint256)", lambda n: [GOLD, 7, n], 1000, 3000)
        r["zq_dot_lazy_per_term"] = {"per_op": dot["per_op"] - fill["per_op"], "raw": dot, "fill": fill}

        def e4(rng_):
            return sum(rng_.randrange(Q32) << (64 * i) for i in range(4))

        x4, y4 = e4(rng), e4(rng)
        r["ext4_q32_mul"] = b.slope("ext4Mul32Chain(uint256,uint256,uint256,uint256,uint256)",
                                    lambda n: [Q32, Q32_W, x4, y4, n], 500, 2500)
        r["ext4_q32_add"] = b.slope("ext4AddChain(uint256,uint256,uint256,uint256)",
                                    lambda n: [Q32, x4, y4, n], 500, 2500)
        r["ext4_q32_mul_base"] = b.slope("ext4MulBaseChain(uint256,uint256,uint256,uint256)",
                                         lambda n: [Q32, x4, 0x12345678, n], 500, 2500)
        x2 = rng.randrange(GOLD) | (rng.randrange(GOLD) << 128)
        y2 = rng.randrange(GOLD) | (rng.randrange(GOLD) << 128)
        r["ext2_gold_mul"] = b.slope("ext2Mul64Chain(uint256,uint256,uint256,uint256,uint256)",
                                     lambda n: [GOLD, GOLD_W2, x2, y2, n], 500, 2500)
        x3 = sum(rng.randrange(GOLD) << (64 * i) for i in range(3))
        y3 = sum(rng.randrange(GOLD) << (64 * i) for i in range(3))
        r["ext3_gold_mul"] = b.slope("ext3Mul64Chain(uint256,uint256,uint256,uint256,uint256)",
                                     lambda n: [GOLD, GOLD_W3, x3, y3, n], 500, 2500)

        # --- sumcheck rounds (Keccak transcript) ---
        sc = {}
        for d in (2, 3, 4, 5, 6, 8):
            rounds_max = 4  # the kernel wraps around this many rounds of data
            proof128 = b"".join(rng.randrange(P128).to_bytes(16, "big") for _ in range(rounds_max * d))
            sc[f"fp128_d{d}"] = b.slope("sumcheckFp128(bytes,uint256,uint256,uint256,uint256)",
                                        lambda n, d=d, pr=proof128: [pr, P128, n, d, 12345], 10, 40)
            proof4 = b"".join(
                b"".join(rng.randrange(Q32).to_bytes(4, "big") for _ in range(4)) for _ in range(rounds_max * d))
            sc[f"ext4q32_d{d}"] = b.slope("sumcheckExt4q32(bytes,uint256,uint256,uint256,uint256,uint256)",
                                          lambda n, d=d, pr=proof4: [pr, Q32, Q32_W, n, d, 7], 10, 40)
        r["sumcheck_round"] = sc

        # --- norm and range checks ---
        nm = {}
        cnt = 256  # coefficients in calldata; kernels repeat over them `reps` times
        for wb in (1, 2, 3, 4):
            data = b"".join(rng.randrange(-100, 100).to_bytes(wb, "big", signed=True) for _ in range(cnt))
            s = b.slope("l2Packed(bytes,uint256,uint256,uint256,uint256)",
                        lambda n, wb=wb, dd=data: [dd, wb, cnt, n, 1 << 255], 8, 32)
            s["per_coeff"] = s["per_op"] / cnt
            nm[f"l2_packed_{8 * wb}bit_per_rep_of_{cnt}"] = s
        words = 16
        data16 = b"".join(rng.randrange(-1000, 1000).to_bytes(2, "big", signed=True) for _ in range(16 * words))
        s16 = b.slope("l2Packed16Word(bytes,uint256,uint256,uint256)", lambda n: [data16, words, n, 1 << 255], 16, 64)
        s16["per_coeff"] = s16["per_op"] / (16 * words)
        nm[f"l2_packed16_unrolled_per_rep_of_{16 * words}"] = s16
        data8 = rand_bytes(rng, 32 * words)
        s8 = b.slope("l2Swar8(bytes,uint256,uint256,uint256)", lambda n: [data8, words, n, 1 << 255], 16, 64)
        s8["per_coeff"] = s8["per_op"] / (32 * words)
        nm[f"l2_swar8_per_rep_of_{32 * words}"] = s8
        for lane in (4, 8, 16):
            bound = 1 << (lane - 2)
            lanes = 256 // lane
            dat = b"".join(
                sum(rng.randrange(bound) << (lane * j) for j in range(lanes)).to_bytes(32, "big")
                for _ in range(words))
            s = b.slope("rangeSwar(bytes,uint256,uint256,uint256,uint256)",
                        lambda n, l=lane, bd=bound, dd=dat: [dd, l, bd, words, n], 64, 256)
            s["per_word"] = s["per_op"] / words
            s["per_coeff"] = s["per_word"] / lanes
            nm[f"range_swar_{lane}bit"] = s
        r["norm_range"] = nm

        # --- NTT (Goldilocks, cyclic) ---
        nt = {}
        for d in (64, 128, 256, 512, 1024):
            root = pow(GOLD_GEN, (GOLD - 1) // d, GOLD)
            full = b.exec_gas("ntt(uint256,uint256,uint256,uint256)", [GOLD, root, d, 9])
            base = b.exec_gas("nttSetupOnly(uint256,uint256,uint256,uint256)", [GOLD, root, d, 9])
            bf = (d // 2) * (d.bit_length() - 1)
            nt[f"d{d}"] = {"exec_full": full, "exec_setup": base, "ntt_gas": full - base, "butterflies": bf,
                           "per_butterfly": (full - base) / bf}
        r["ntt_goldilocks"] = nt

        # --- seed expansion ---
        ex = {}
        for name, q, k in (("q32", Q32, 31), ("gold", GOLD, 64), ("q30_like", (1 << 30) - 35, 30)):
            ex[name] = b.slope("expandUniform(bytes32,uint256,uint256,uint256)",
                               lambda n, q=q, k=k: [0x1234, q, k, n], 2000, 8000)
        r["expand_uniform_per_coeff"] = ex

        # --- direct setup scan (expand + multiply-accumulate + per-ring weight), per coefficient ---
        scan = {}
        for d in (64, 128):
            s = b.slope("scanFp32(bytes32,uint256,uint256,uint256,uint256)",
                        lambda n, d=d: [0x5EED, AKITA_Q32, 3, n, d], 16, 64)
            s["per_coeff"] = s["per_op"] / d
            scan[f"fp32_d{d}"] = s
            s = b.slope("scanFp128(bytes32,uint256,uint256,uint256)",
                        lambda n, d=d: [0x5EED, AKITA_Q128, n, d], 16, 64)
            s["per_coeff"] = s["per_op"] / d
            scan[f"fp128_d{d}"] = s
        r["setup_scan"] = scan
        r["noop_exec"] = b.exec_gas("noop()", [])
        res["measured"] = r

    res["about"] = ("Execution gas of lattice-PCS verifier kernels on anvil --network monad (Foundry 1.9.0), "
                    "per operation = slope between two loop counts with equal-length calldata; includes loop "
                    "and stack overhead, excludes calldata gas.")
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w") as f:
        json.dump(res, f, indent=2)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
