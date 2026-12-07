#!/usr/bin/env python3
"""Compile the kernels, check them against the Python reference, and measure gas on local Monad.

  python3 measure.py [--fields kb5,bn254] [--out results/raw/solc-default]
  YUL_SEQ=":" python3 measure.py --out results/raw/solc-no-yul-steps

For every field and kernel:
1. Correctness: the kernel's return value must equal fields.py's reference
   for the same calldata (eth_call on a local Monad node).
2. Gas, with the harness (`harness/evm.py: measure`): 23 transactions per
   kernel on a fresh `anvil --network monad` node:
   - one copy whose field elements are re-encoded as x + p by the harness's
     non-canonical check (every one must be rejected), run at n1 iterations;
   - n1, 2*n1 and 3*n1 iterations, to fit gas as a line in n;
   - 20 independent random inputs at 3*n1, for the gas spread.
   Per-iteration gas is the slope of execution gas in n. Per-operation gas
   subtracts the empty loop's slope and divides by the unroll factor.

Writes one raw harness report per field, every transaction included, to
<out>/onchain/<field>.json, and the per-field summary to <out>/kernels.json.
Both stay out of git (results/raw/ is ignored); summarize.py merges the
summaries of both compiler configurations into results/kernels.json, which
is committed. YUL_SEQ, if set, is passed to solc as --yul-optimizations.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "harness"))

import evm  # noqa: E402
from provenance import provenance  # noqa: E402

import gen_kernels as G  # noqa: E402
from fields import FIELDS, BY_NAME, BinaryField, ExtField  # noqa: E402
from keccak import keccak_int, word  # noqa: E402

SOLC_VERSION = "0.8.30"
SOLC_ARGS = ["--strict-assembly", "--optimize", "--optimize-runs", "1000000", "--evm-version", "prague", "--bin"]
# YUL_SEQ overrides solc's Yul optimizer step sequence (see the README).
if os.environ.get("YUL_SEQ") is not None:
    SOLC_ARGS = SOLC_ARGS + ["--yul-optimizations", os.environ["YUL_SEQ"]]
TARGET_GAS = 1_200_000   # execution gas at n1
SPREAD_PROOFS = 20


def find_solc() -> str:
    env = os.environ.get("SOLC")
    if env:
        return env
    cands = [
        os.path.expanduser(f"~/Library/Application Support/svm/{SOLC_VERSION}/solc-{SOLC_VERSION}"),
        os.path.expanduser(f"~/.svm/{SOLC_VERSION}/solc-{SOLC_VERSION}"),
    ]
    for c in cands:
        if os.path.exists(c):
            return c
    raise SystemExit(f"solc {SOLC_VERSION} not found; run `forge build` in experiments/01-monad-cost-model "
                     "to install it, or set SOLC")


def compile_yul(path: str) -> bytes:
    out = subprocess.run([find_solc(), *SOLC_ARGS, path], check=True, capture_output=True, text=True).stdout
    lines = out.splitlines()
    i = lines.index("Binary representation:")
    return bytes.fromhex(lines[i + 1].strip())


def solc_version() -> str:
    out = subprocess.run([find_solc(), "--version"], capture_output=True, text=True).stdout
    return out.strip().splitlines()[-1]


# --------------------------------------------------------------------------
# Inputs and reference outputs


def wordof(f, a) -> int:
    return f.to_word(a)


def rand_elem(f, rng, small=False):
    if isinstance(f, ExtField):
        top = min(f.p, 2**32 - 1) if small else f.p
        return [rng.randrange(1, top) for _ in range(f.d)]
    if isinstance(f, BinaryField):
        return rng.getrandbits(128) | 1
    return rng.randrange(1, f.p)


def rand_base(f, rng, small=False):
    if isinstance(f, ExtField):
        top = min(f.p, 2**32 - 1) if small else f.p
        return rng.randrange(1, top)
    return rand_elem(f, rng)


def scalar(f, a, s):
    return f.scalar(a, s) if isinstance(f, ExtField) else f.mul(a, s)


def field_layout(f, entries):
    """Harness non-canonical layout for (offset, element-or-base) entries."""
    if isinstance(f, BinaryField):
        return []
    out = []
    for off, kind in entries:
        if isinstance(f, ExtField) and kind == "elem":
            for i in range(f.d):
                out.append({"offset": off + i * f.coeff_bytes, "size": f.coeff_bytes, "modulus": f.p})
        else:
            size = f.coeff_bytes if isinstance(f, ExtField) else f.elem_bytes
            out.append({"offset": off, "size": size, "modulus": f.p})
    return out


def build(f, kid: int, name: str, n: int, seed: int, small: bool = False, expect: bool = True):
    """(calldata, expected two-word output or None, non-canonical layout)."""
    rng = random.Random(f"{f.name}/{name}/{n}/{seed}")
    L = G.Layout(f)
    eb, bb = f.elem_bytes, f.base_bytes
    x0, y0 = rand_elem(f, rng, small), rand_elem(f, rng, small)
    s = rand_base(f, rng, small)
    ring = [rand_elem(f, rng, small) for _ in range(2 * G.UNROLL)]
    st0 = rng.getrandbits(256)
    sc = [rand_elem(f, rng, small) for _ in range(6)]
    leaves = [rand_base(f, rng, small) for _ in range(32)]

    data = bytearray(L.END)
    data[0] = kid
    data[1:5] = n.to_bytes(4, "big")
    data[L.A:L.A + eb] = f.encode(x0)
    data[L.Y:L.Y + eb] = f.encode(y0)
    data[L.S:L.S + bb] = f.base_encode(s)
    for i, e in enumerate(ring):
        data[L.RING + i * eb:L.RING + (i + 1) * eb] = f.encode(e)
    data[L.ST:L.ST + 32] = word(st0)
    for i, e in enumerate(sc):
        data[L.SC + i * eb:L.SC + (i + 1) * eb] = f.encode(e)
    for i, e in enumerate(leaves):
        data[L.LF + i * bb:L.LF + (i + 1) * bb] = f.base_encode(e)

    # The reference loops run only when the output is checked.
    reps = n if expect else 0

    def done(output, layout):
        return bytes(data), (output if expect else None), layout

    def off_after(start, tog):
        return start ^ (tog if n % 2 else 0)

    off_ring = off_after(L.RING, L.TOG_RING)
    A = (L.A, "elem")
    if name == "empty":
        return done((0, off_ring), [])
    if name in ("add", "mul"):
        op = f.add if name == "add" else f.mul
        x, y = x0, y0
        for _ in range(reps * G.UNROLL // 2):
            x = op(x, y)
            y = op(y, x)
        return done((wordof(f, x) ^ wordof(f, y), off_ring), field_layout(f, [A, (L.Y, "elem")]))
    if name == "mul_base":
        x = x0
        for _ in range(reps * G.UNROLL):
            x = scalar(f, x, s)
        return done((wordof(f, x), off_ring), field_layout(f, [A, (L.S, "base")]))
    if name in ("inv", "inv_modexp"):
        x = x0
        for _ in range(reps):
            x = f.inv(x)
        return done((wordof(f, x), off_ring), field_layout(f, [A]))
    ring_entries = [(L.RING + i * eb, "elem") for i in range(2 * G.UNROLL)]
    if name in ("load", "load_nocheck"):
        x = 0
        for it in range(reps):
            for u in range(G.UNROLL):
                x ^= wordof(f, ring[(it % 2) * G.UNROLL + u])
        return done((x, off_ring), field_layout(f, ring_entries))
    if name in ("add_cd", "mul_cd"):
        op = f.add if name == "add_cd" else f.mul
        x = x0
        for it in range(reps):
            for u in range(G.UNROLL):
                x = op(x, ring[(it % 2) * G.UNROLL + u])
        return done((wordof(f, x), off_ring), field_layout(f, [A] + ring_entries))
    if name in ("sumcheck2", "sumcheck3"):
        ns = 2 if name == "sumcheck2" else 3
        claim, st = x0, st0
        for it in range(reps):
            el = sc[(it % 2) * 3:(it % 2) * 3 + ns]
            c0, rest = el[0], el[1:]
            c1 = claim
            for v in [c0, c0] + rest:
                c1 = f.sub(c1, v)
            st = keccak_int(word(st) + b"".join(f.encode(e) for e in el))
            h1 = keccak_int(word(st))
            r = f.challenge(st, h1)
            coeffs = [c0, c1] + rest
            h = coeffs[-1]
            for c in reversed(coeffs[:-1]):
                h = f.add(f.mul(h, r), c)
            claim = h
        entries = [A] + [(L.SC + (half * 3 + j) * eb, "elem") for half in range(2) for j in range(ns)]
        return done((wordof(f, claim), st), field_layout(f, entries))
    if name == "leaf16":
        x = 0
        for it in range(reps):
            leaf = leaves[(it % 2) * 16:(it % 2) * 16 + 16]
            x ^= keccak_int(b"".join(f.base_encode(v) for v in leaf))
        entries = [(L.LF + i * bb, "base") for i in range(32)]
        return done((x, off_after(L.LF, L.TOG_LF)), field_layout(f, entries))
    raise ValueError(name)


def build_merkle(kid: int, name: str, n: int, seed: int, expect: bool = True):
    rng = random.Random(f"merkle/{name}/{n}/{seed}")
    leaf, idx = rng.getrandbits(256), rng.getrandbits(256)
    sibs = [rng.getrandbits(256) for _ in range(6)]
    data = bytearray(96 + 6 * 32)
    data[0] = kid
    data[1:5] = n.to_bytes(4, "big")
    data[32:64] = word(leaf)
    data[64:96] = word(idx)
    for i, v in enumerate(sibs):
        data[96 + 32 * i:128 + 32 * i] = word(v)
    x, ix = leaf, idx
    if name == "empty" or not expect:
        return bytes(data), ((leaf, idx) if expect else None), []
    for it in range(n):
        if name == "merkle2":
            b = ix & 1
            ix >>= 1
            sib = sibs[it % 2]
            x = keccak_int(word(sib) + word(x) if b else word(x) + word(sib))
        else:
            j = ix & 3
            ix >>= 2
            trip = sibs[(it % 2) * 3:(it % 2) * 3 + 3]
            order = trip[:j] + [x] + trip[j:]
            x = keccak_int(b"".join(word(v) for v in order))
    return bytes(data), (x, ix), []


# --------------------------------------------------------------------------
# Measurement


def decode2(raw: str):
    b = bytes.fromhex(raw[2:])
    return int.from_bytes(b[:32], "big"), int.from_bytes(b[32:64], "big")


def check_and_size(node, addr, builder, kernels):
    """Correctness against the reference, and n1 for each kernel."""
    plan = {}
    for kid, name, unroll, _ in kernels:
        for n in (2, 3):
            data, expect, _ = builder(kid, name, n, 99)
            got = decode2(node.rpc("eth_call", {"from": node.sender, "to": addr, "data": "0x" + data.hex()}, "latest"))
            if got != expect:
                raise SystemExit(f"{name} n={n}: kernel returned {[hex(v) for v in got]}, reference {[hex(v) for v in expect]}")
        # Size n1 from real transactions: grow n until execution gas is well
        # above the calldata floor, then scale to TARGET_GAS.
        n = 8
        while True:
            data, _, _ = builder(kid, name, n, 99, expect=False)
            rec = node.transact(addr, data)
            stats = evm.calldata_stats(data)
            ex = rec["gas_used"] - stats["standard_intrinsic_gas"]
            if rec["gas_used"] > stats["floor_gas"] and ex > 100_000:
                break
            n *= 4
        plan[name] = max(2, int(TARGET_GAS * n / ex))
    return plan


def measure_object(label, initcode, builder, kernels):
    report = {"object": label, "initcode_bytes": len(initcode), "kernels": {}}
    with evm.local_node("monad") as node:
        dep = node.deploy(initcode)
        report["runtime_bytes"] = dep["runtime_bytes"]
        report["deploy_gas"] = dep["gas_used"]
        plan = check_and_size(node, dep["contract_address"], builder, kernels)
    for kid, name, unroll, what in kernels:
        n1 = plan[name]
        nc_data, _, layout = builder(kid, name, n1, 0, small=True, expect=False)
        proofs = [nc_data]
        series = [(n1, 1), (2 * n1, 1)] + [(3 * n1, s) for s in range(1, SPREAD_PROOFS + 1)]
        proofs += [builder(kid, name, n, s, expect=False)[0] for n, s in series]
        raw = evm.measure("monad", initcode, proofs, field_layout=layout or None)
        ex = [p["verification"]["execution_gas"] for p in raw["proofs"][1:]]
        if any(v is None for v in ex):
            raise SystemExit(f"{label}/{name}: calldata floor binds; raise TARGET_GAS")
        g1, g2, g3 = ex[0], ex[1], ex[2]
        slope = (g3 - g1) / (2 * n1)
        residual = (g2 - g1) - slope * n1
        spread_ex = max(ex[2:]) - min(ex[2:])
        report["kernels"][name] = {
            "id": kid, "unroll": unroll, "unit": what, "n": [n1, 2 * n1, 3 * n1],
            "execution_gas": [g1, g2, g3], "gas_per_iteration": slope, "linearity_residual": residual,
            "spread_execution_gas_20_inputs": spread_ex,
            "spread_receipt_gas_20_inputs": (max(p["verification"]["gas_used"] for p in raw["proofs"][3:])
                                             - min(p["verification"]["gas_used"] for p in raw["proofs"][3:])),
            "noncanonical": raw["noncanonical"],
            "harness": raw,
        }
        print(f"  {label:8s} {name:13s} n1={n1:<6d} gas/iter={slope:10.2f} residual={residual} "
              f"spread={spread_ex} noncanonical={raw['noncanonical']}", flush=True)
    return report


def derive(report):
    k = report["kernels"]
    base = k["empty"]["gas_per_iteration"]
    out = {}
    for name, v in k.items():
        if name == "empty":
            continue
        out[name] = (v["gas_per_iteration"] - base) / v["unroll"]
    out["loop_overhead"] = base
    return out


def summarize_report(rep) -> dict:
    """What results/kernels.json keeps of one field's raw report."""
    k = rep["kernels"].values()
    return {"per_op_gas": derive(rep), "runtime_bytes": rep["runtime_bytes"],
            "transactions_per_kernel": min(len(v["harness"]["proofs"]) for v in k),
            "noncanonical": {name: v["noncanonical"] for name, v in rep["kernels"].items()},
            "max_spread_execution_gas": max(v["spread_execution_gas_20_inputs"] for v in k),
            "max_linearity_residual": max(abs(v["linearity_residual"]) for v in k)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--fields", help="comma-separated subset, plus 'merkle'")
    ap.add_argument("--out", default=os.path.join(HERE, "results", "raw", "solc-default"))
    args = ap.parse_args(argv)
    names = args.fields.split(",") if args.fields else [f.name for f in FIELDS] + ["merkle"]
    os.makedirs(os.path.join(args.out, "onchain"), exist_ok=True)
    kernel_dir = G.write_all()
    prov = provenance()
    prov["tools"]["solc"] = solc_version()
    summary_path = os.path.join(args.out, "kernels.json")
    summary = {}
    if os.path.exists(summary_path):
        with open(summary_path) as fh:
            summary = json.load(fh).get("fields", {})
    for name in names:
        path = os.path.join(kernel_dir, f"{name}.yul")
        initcode = compile_yul(path)
        if name == "merkle":
            def fb_m(kid, kname, n, seed, small=False, expect=True):
                return build_merkle(kid, kname, n, seed, expect)
            rep = measure_object(name, initcode, fb_m, G.MERKLE_KERNELS)
        else:
            f = BY_NAME[name]

            def fb(kid, kname, n, seed, small=False, expect=True, f=f):
                return build(f, kid, kname, n, seed, small, expect)
            rep = measure_object(name, initcode, fb, G.kernels_for(f))
        rep["provenance"] = prov
        rep["compiler"] = {"solc": solc_version(), "args": SOLC_ARGS}
        with open(os.path.join(args.out, "onchain", f"{name}.json"), "w") as fh:
            json.dump(rep, fh, indent=1)
            fh.write("\n")
        summary[name] = summarize_report(rep)
        with open(summary_path, "w") as fh:
            json.dump({"provenance": prov, "fields": summary}, fh, indent=1)
            fh.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
