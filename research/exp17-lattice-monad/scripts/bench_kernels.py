#!/usr/bin/env python3
"""Measure Exp17Kernels on a disposable local Monad node (`anvil --network monad`).

Each kernel runs in a real transaction. Execution gas is gas_used minus the standard intrinsic gas
(21,000 + 4 gas per calldata token); a kernel whose EIP-7623 floor binds raises. Per-unit costs are
slopes between two sizes (or repetition counts) with calldata of equal length where possible.

Usage:
  FOUNDRY_SRC=research/exp17-lattice-monad/kernels FOUNDRY_OUT=out-k forge build --skip test
  python3 -I research/exp17-lattice-monad/scripts/bench_kernels.py \
      --artifact out-k/Exp17Kernels.sol/Exp17Kernels.json --out research/exp17-lattice-monad/results/kernels.json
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
import monad_bench as mb  # noqa: E402
import krf  # noqa: E402
from keccak import keccak256  # noqa: E402

Q_NTT = (1 << 32) - (1 << 20) + 1  # 4293918721 = 4095 * 2^20 + 1, prime, NTT-friendly up to d = 2^19


def word(x: int) -> bytes:
    return (x % (1 << 256)).to_bytes(32, "big")


def encode(selector: bytes, args: list) -> bytes:
    """Minimal ABI encoder: uint256, bytes, and address[] (tagged ("addr[]", [...]))."""
    head, tail = b"", b""
    n = len(args)
    for a in args:
        if isinstance(a, tuple) and a[0] == "addr[]":
            head += word(32 * n + len(tail))
            tail += word(len(a[1])) + b"".join(word(int(x, 16)) for x in a[1])
        elif isinstance(a, (bytes, bytearray)):
            head += word(32 * n + len(tail))
            pad = (-len(a)) % 32
            tail += word(len(a)) + bytes(a) + b"\x00" * pad
        else:
            head += word(int(a))
    return selector + head + tail


class Bench:
    def __init__(self, node, addr, ids):
        self.node, self.addr, self.ids = node, addr, ids

    def tx(self, sig: str, args: list) -> dict:
        data = encode(bytes.fromhex(self.ids[sig]), args)
        tx = self.node.transact(self.addr, data)
        st = mb.calldata_stats(data)
        if tx["gas_used"] == st["floor_gas"]:
            raise RuntimeError(f"EIP-7623 floor binds for {sig}")
        return {"exec": tx["gas_used"] - st["standard_intrinsic_gas"], "gas_used": tx["gas_used"],
                "calldata_bytes": len(data)}

    def exec_gas(self, sig: str, args: list) -> int:
        return self.tx(sig, args)["exec"]


def primitive_root_2d(q: int, d: int) -> int:
    """A primitive 2d-th root of unity mod prime q."""
    fac = []
    n, p = q - 1, 2
    while p * p <= n:
        if n % p == 0:
            fac.append(p)
            while n % p == 0:
                n //= p
        p += 1
    if n > 1:
        fac.append(n)
    for g in range(2, q):
        if all(pow(g, (q - 1) // f, q) != 1 for f in fac):
            return pow(g, (q - 1) // (2 * d), q)
    raise ValueError


def ntt_ref(x: list, d: int) -> list:
    q = Q_NTT
    logd = d.bit_length() - 1
    psi = primitive_root_2d(q, d)

    def brv(v):
        r = 0
        for _ in range(logd):
            r = (r << 1) | (v & 1)
            v >>= 1
        return r

    zetas = [pow(psi, brv(i), q) for i in range(d)]
    x = list(x)
    t, m = d, 1
    while m < d:
        t //= 2
        for i in range(m):
            z = zetas[m + i]
            for j in range(2 * i * t, 2 * i * t + t):
                u, v = x[j], x[j + t] * z % q
                x[j], x[j + t] = (u + v) % q, (u - v) % q
        m *= 2
    return x


def bench_straight(node, artifact, P, rng) -> dict:
    art = json.load(open(artifact))
    ids = dict(art["methodIdentifiers"])
    runtime = bytes.fromhex(art["deployedBytecode"]["object"].removeprefix("0x"))
    dep = node.deploy(mb.runtime_to_initcode(runtime))
    b = Bench(node, dep["contract_address"], ids)
    out = {"runtime_bytes": len(runtime), "ntt": {}}
    for d in (16, 32, 64):
        sig = f"ntt{d}(uint256,uint256)"
        g0 = b.exec_gas(sig, [0, 7])
        g2 = b.exec_gas(sig, [2, 7])
        per = (g2 - g0) / 2
        bfly = d // 2 * (d.bit_length() - 1)
        x0 = [(7 * (i + 7) + 3) % Q_NTT for i in range(d)]
        y = ntt_ref(x0, d)
        got = int(node.rpc("eth_call", {"to": b.addr, "data": "0x" + encode(bytes.fromhex(ids[sig]), [1, 7]).hex()},
                           "latest"), 16)
        assert got == y[0] ^ y[-1], f"ntt{d} mismatch"
        out["ntt"][str(d)] = {"per_ntt": per, "per_butterfly_incl_final_reduce": per / bfly}
    lanes = bytes(rng.randrange(256) for _ in range(32 * 64))
    h4 = b.exec_gas("hornerLanes16(bytes,uint256,uint256,uint256)", [lanes, P, 1 << 64, 4])
    h8 = b.exec_gas("hornerLanes16(bytes,uint256,uint256,uint256)", [lanes, P, 1 << 64, 8])
    out["horner_per_coeff"] = (h8 - h4) / 4 / 1024
    l4 = b.exec_gas("l2Lanes16(bytes,uint256,uint256)", [lanes, (1 << 256) - 1, 4])
    l8 = b.exec_gas("l2Lanes16(bytes,uint256,uint256)", [lanes, (1 << 256) - 1, 8])
    out["l2_exact_per_coeff"] = (l8 - l4) / 4 / 1024
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--artifact", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--straight", help="Exp17Straight artifact (straight-line kernels)")
    args = ap.parse_args(argv)

    art = json.load(open(args.artifact))
    ids = dict(art["methodIdentifiers"])
    runtime = bytes.fromhex(art["deployedBytecode"]["object"].removeprefix("0x"))
    rng = random.Random(17)
    res: dict = {"kernel_runtime_bytes": len(runtime)}

    h = int.from_bytes(keccak256(b"exp17 bench prime"), "big")
    P, off, a_wit = krf.proth_prove(h)
    h2 = int.from_bytes(keccak256(b"exp17 bench prime 2"), "big")
    P2, _, _ = krf.proth_prove(h2)

    with mb.local_monad() as node:
        dep = node.deploy(mb.runtime_to_initcode(runtime))
        b = Bench(node, dep["contract_address"], ids)

        # ---------------- ROM data contracts (128 KiB max code on Monad) ----------------
        rom_len = 128 * 1024 - 1  # payload after the 0x00 guard byte
        roms, rom_payloads = [], []
        for i in range(4):
            payload = bytes(rng.randrange(256) for _ in range(rom_len))
            d = node.deploy(mb.runtime_to_initcode(b"\x00" + payload))
            assert d["runtime_bytes"] == rom_len + 1
            roms.append(d["contract_address"])
            rom_payloads.append(payload)
        res["rom_deploy"] = {"bytes": rom_len + 1, "deploy_gas_used": d["gas_used"]}

        def rom_args(nroms, length):
            return ("addr[]", roms[:nroms]), length

        r = {}
        # load-only: one ROM at several lengths, and 1..4 full-length ROMs (cold each)
        sizes = [16384, 32768, 65536, 131072 - 32]
        load1 = {L: b.exec_gas("romLoad(address[],uint256)", [*rom_args(1, L)]) for L in sizes}
        loadk = {k: b.exec_gas("romLoad(address[],uint256)", [*rom_args(k, 131072 - 32)]) for k in (1, 2, 3, 4)}
        r["load_one_rom_by_len"] = load1
        r["load_k_full_roms"] = loadk
        r["load_per_byte_slope"] = (load1[65536] - load1[16384]) / (65536 - 16384)
        r["load_per_extra_full_rom"] = (loadk[4] - loadk[1]) / 3
        res["rom_load"] = r

        # fingerprint over ROM words (one prime, two primes), per-word slope net of loading
        f = {}
        L1, L2 = 16384, 65536
        g1 = b.exec_gas("romFingerprint(address[],uint256,uint256)", [*rom_args(1, L1), P])
        g2 = b.exec_gas("romFingerprint(address[],uint256,uint256)", [*rom_args(1, L2), P])
        f["fp1_total_16KiB"], f["fp1_total_64KiB"] = g1, g2
        f["fp1_per_word_incl_load"] = (g2 - g1) / ((L2 - L1) / 32)
        f["fp1_per_word_net"] = f["fp1_per_word_incl_load"] - r["load_per_byte_slope"] * 32
        g4 = b.exec_gas("romFingerprint(address[],uint256,uint256)", [*rom_args(4, 131072 - 32), P])
        f["fp1_total_4x128KiB"] = g4
        f2a = b.exec_gas("romFingerprint2(address[],uint256,uint256,uint256)", [*rom_args(1, L1), P, P2])
        f2b = b.exec_gas("romFingerprint2(address[],uint256,uint256,uint256)", [*rom_args(1, L2), P, P2])
        f["fp2_per_word_incl_load"] = (f2b - f2a) / ((L2 - L1) / 32)
        rc1 = b.exec_gas("romRowCheck(address[],uint256,uint256,uint256,uint256)", [*rom_args(1, L1), 512, P, 12345])
        rc2 = b.exec_gas("romRowCheck(address[],uint256,uint256,uint256,uint256)", [*rom_args(1, L2), 512, P, 12345])
        f["rowcheck_per_word_incl_load_stride512"] = (rc2 - rc1) / ((L2 - L1) / 32)
        f["rowcheck_per_ring_element_d64_k64"] = f["rowcheck_per_word_incl_load_stride512"] * 16
        s1 = b.exec_gas("seedFingerprint(bytes32,uint256,uint256)", [12345, 512, P])
        s2 = b.exec_gas("seedFingerprint(bytes32,uint256,uint256)", [12345, 2048, P])
        f["seed_expand_fp_per_word"] = (s2 - s1) / 1536
        res["fingerprint"] = f

        # correctness of the ROM fingerprint against the Python reference
        data = rom_payloads[0][:L1]
        onchain = int(node.rpc("eth_call", {"to": b.addr, "data": "0x" + encode(
            bytes.fromhex(ids["romFingerprint(address[],uint256,uint256)"]), [*rom_args(1, L1), P]).hex()},
            "latest"), 16)
        assert onchain == krf.horner_words_mod(data, P), "romFingerprint != reference"
        res["fingerprint"]["reference_match"] = True

        # ---------------- prover vectors in calldata ----------------
        lv = {}
        nwords = 64  # 1024 coefficients of 16 bits
        lanes = bytes(rng.randrange(256) for _ in range(32 * nwords))
        a1 = b.exec_gas("lanesFingerprint16(bytes,uint256,uint256)", [lanes, P, 4])
        a3 = b.exec_gas("lanesFingerprint16(bytes,uint256,uint256)", [lanes, P, 8])
        lv["spread_fp_per_coeff"] = (a3 - a1) / 4 / (16 * nwords)
        lv["spread_fp_offset_removal_and_fixed"] = a1 - 4 * 16 * nwords * lv["spread_fp_per_coeff"]
        h1 = b.exec_gas("lanesHorner16(bytes,uint256,uint256,uint256)", [lanes, P, 1 << 64, 4])
        h3 = b.exec_gas("lanesHorner16(bytes,uint256,uint256,uint256)", [lanes, P, 1 << 64, 8])
        lv["horner_per_coeff"] = (h3 - h1) / 4 / (16 * nwords)
        l1 = b.exec_gas("l2Lanes16(bytes,uint256,uint256)", [lanes, (1 << 256) - 1, 4])
        l3 = b.exec_gas("l2Lanes16(bytes,uint256,uint256)", [lanes, (1 << 256) - 1, 8])
        lv["l2_exact_per_coeff"] = (l3 - l1) / 4 / (16 * nwords)
        # reference check of the spread fingerprint: offset-encoded 16-bit lanes, rho = 2^64
        coeffs = []
        for i in range(nwords):
            w = int.from_bytes(lanes[32 * i:32 * i + 32], "big")
            coeffs += [((w >> (16 * j)) & 0xFFFF) - 0x8000 for j in range(15, -1, -1)]
        # coefficient 0 is the lowest lane of the last word: reverse the big-endian order
        coeffs = list(reversed(coeffs))
        onchain = int(node.rpc("eth_call", {"to": b.addr, "data": "0x" + encode(
            bytes.fromhex(ids["lanesFingerprint16(bytes,uint256,uint256)"]), [lanes, P, 1]).hex()}, "latest"), 16)
        assert onchain == krf.fp(coeffs, 64, P), "lanesFingerprint16 != reference"
        lv["reference_match"] = True
        res["prover_vectors"] = lv

        # ---------------- MODEXP pricing and Kronecker products ----------------
        mx = {}
        for bl in (32, 64, 128, 256, 512):  # EIP-7823 (Osaka): each MODEXP length <= 1024 bytes
            ml = 2 * bl
            g1 = b.exec_gas("modexpSquare(uint256,uint256,uint256)", [bl, ml, 1])
            g3 = b.exec_gas("modexpSquare(uint256,uint256,uint256)", [bl, ml, 3])
            words = (ml + 7) // 8
            eip7883 = max(500, (2 * words * words if ml > 32 else 16) * 1)
            eip2565 = max(200, words * words * 1 // 3)
            mx[str(bl)] = {"modulus_bytes": ml, "per_call": (g3 - g1) / 2, "eip7883_formula": eip7883,
                           "eip2565_formula": eip2565}
        try:
            b.exec_gas("modexpSquare(uint256,uint256,uint256)", [1024, 2048, 1])
            mx["cap_1024_bytes"] = False
        except Exception:
            mx["cap_1024_bytes"] = True  # a 2048-byte modulus reverts
        res["modexp_square"] = mx
        kr = {}
        for d in (16, 32, 64):  # 64-bit slots; d > 64 would need a modulus > 1024 bytes
            bl = d * 8
            ml = 2 * bl
            g1 = b.exec_gas("kroneckerMul(uint256,uint256,uint256)", [bl, ml, 1])
            g3 = b.exec_gas("kroneckerMul(uint256,uint256,uint256)", [bl, ml, 3])
            kr[str(d)] = (g3 - g1) / 2
        res["kronecker_modexp_ring_mul_k64"] = kr
        pr = b.tx("prothPrime(uint256,uint256,uint256)", [h, off, a_wit])
        onchain_p = int(node.rpc("eth_call", {"to": b.addr, "data": "0x" + encode(
            bytes.fromhex(ids["prothPrime(uint256,uint256,uint256)"]), [h, off, a_wit]).hex()}, "latest"), 16)
        assert onchain_p == P
        res["proth_prime"] = {"exec": pr["exec"], "P_bits": P.bit_length(), "offset": off, "witness": a_wit}

        # ---------------- exact ring arithmetic ----------------
        nt = {}
        for d in (64, 128, 256, 512, 1024):
            psi = primitive_root_2d(Q_NTT, d)
            g0 = b.exec_gas("nttNegacyclic(uint256,uint256,uint256,uint256,uint256)", [Q_NTT, psi, d, 0, 7])
            g2 = b.exec_gas("nttNegacyclic(uint256,uint256,uint256,uint256,uint256)", [Q_NTT, psi, d, 2, 7])
            per = (g2 - g0) / 2
            bfly = d // 2 * (d.bit_length() - 1)
            nt[str(d)] = {"per_ntt": per, "per_butterfly": per / bfly}
        res["ntt_negacyclic_q32"] = nt
        sb = {}
        for d in (16, 32, 64, 128):
            g0 = b.exec_gas("schoolbookNegacyclic(uint256,uint256,uint256,uint256)", [Q_NTT, d, 0, 7])
            g1 = b.exec_gas("schoolbookNegacyclic(uint256,uint256,uint256,uint256)", [Q_NTT, d, 1, 7])
            sb[str(d)] = {"per_product": g1 - g0, "per_mac": (g1 - g0) / (d * d)}
        res["schoolbook_negacyclic_q32"] = sb

        if args.straight:
            res["straight_line"] = bench_straight(node, args.straight, P, rng)

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w") as fh:
        json.dump(res, fh, indent=1, sort_keys=True)
    print(json.dumps(res, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
