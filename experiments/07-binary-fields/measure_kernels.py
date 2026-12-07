#!/usr/bin/env python3
"""Compile the kernels, check them against bfields.py, and measure gas on local Monad.

  python3 measure_kernels.py [--fields gf128,gf192,tower192] [--configs solc-default,...]

Method (experiment 02's, extended with table setup):
1. Every kernel is compiled twice with solc 0.8.30: the default Yul optimizer, and with its step
   sequence emptied (`--yul-optimizations ':'`), the two configurations experiment 02 measured.
2. Correctness: for every kernel and setup mode, at n = 0, 2 and 3, the value an eth_call returns
   must equal bfields.py's reference for the same calldata.
3. Gas per multiplication, on a fresh `anvil --network monad` node: n1, 2 n1 and 3 n1 iterations
   (one input), then 20 independent random inputs at 3 n1, as real transactions. Per-iteration gas
   is the slope of execution gas in n; per-operation gas subtracts the empty loop's slope and
   divides by UNROLL. Table kernels run with the table generated at runtime (mode 1).
4. Table setup: the same kernel with n = 0 in each mode (0 none, 1 generate, 2 copy), after an empty
   pad loop that lifts execution gas above the EIP-7623 calldata floor. Setup gas is the execution
   gas of mode 1 or 2 minus that of mode 0: everything else in the transaction is identical, memory
   expansion for the table included.

The t8 copy mode reads the table from a second contract that holds only the 131,072-byte table; it
is deployed with a real transaction on the same node, and its deployment gas is recorded.

Raw output, every transaction included, goes to results/raw/<config>/<field>.json (ignored by git);
the summary of both configurations to results/kernels.json.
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

import kernels as K  # noqa: E402  (also puts experiment 02 on sys.path)
from bfields import GF128, GF192, TOWER, BY_NAME, pmod  # noqa: E402

SOLC_VERSION = "0.8.30"
BASE_ARGS = ["--strict-assembly", "--optimize", "--optimize-runs", "1000000", "--evm-version", "prague", "--bin"]
CONFIGS = {
    "solc-default": BASE_ARGS,
    "solc-no-yul-steps": BASE_ARGS + ["--yul-optimizations", ":"],
}
TARGET_GAS = 1_200_000   # execution gas of the per-multiplication loop at n1
SPREAD_INPUTS = 20
PAD = 1000               # empty-loop iterations before setup-cost transactions
TABLE_KERNELS = {"c4f", "c8f", "t8"}


def find_solc() -> str:
    env = os.environ.get("SOLC")
    if env:
        return env
    for c in (os.path.expanduser(f"~/Library/Application Support/svm/{SOLC_VERSION}/solc-{SOLC_VERSION}"),
              os.path.expanduser(f"~/.svm/{SOLC_VERSION}/solc-{SOLC_VERSION}")):
        if os.path.exists(c):
            return c
    raise SystemExit(f"solc {SOLC_VERSION} not found; run `forge build` in experiments/01-monad-cost-model "
                     "to install it, or set SOLC")


def compile_yul(path: str, args) -> bytes:
    out = subprocess.run([find_solc(), *args, path], check=True, capture_output=True, text=True).stdout
    lines = out.splitlines()
    return bytes.fromhex(lines[lines.index("Binary representation:") + 1].strip())


def solc_version() -> str:
    return subprocess.run([find_solc(), "--version"], capture_output=True, text=True).stdout.strip().splitlines()[-1]


def data_initcode(runtime: bytes) -> bytes:
    """Initcode deploying `runtime` verbatim; PUSH3 sizes, so up to 16 MiB (the harness's stops at 64 KiB)."""
    n = len(runtime)
    pro_len = 14
    prologue = bytes([0x62, n >> 16, (n >> 8) & 0xFF, n & 0xFF, 0x60, pro_len, 0x5F, 0x39,
                      0x62, n >> 16, (n >> 8) & 0xFF, n & 0xFF, 0x5F, 0xF3])
    assert len(prologue) == pro_len
    return prologue + runtime


# --------------------------------------------------------------------------
# Inputs and reference outputs


def build(f, kid, name, n, seed, mode=0, pad=0, taddr=0, expect=True):
    """(calldata, expected two-word output or None)."""
    rng = random.Random(f"exp07/{f.name}/{name}/{n}/{mode}/{seed}")
    x0, y0 = f.random(rng) | 1, f.random(rng) | 1
    s = rng.getrandbits(64) | 1 if f is TOWER else f.random(rng) | 1
    hh, ll = rng.getrandbits(127), rng.getrandbits(64)
    data = bytearray(K.END)
    data[0] = kid
    data[1:5] = n.to_bytes(4, "big")
    data[5] = mode
    data[6:10] = pad.to_bytes(4, "big")
    for off, v in ((K.X, x0), (K.Y, y0), (K.S, s), (K.H, hh), (K.L, ll), (K.TADDR, taddr)):
        data[off:off + 32] = v.to_bytes(32, "big")
    if not expect:
        return bytes(data), None
    off = pad ^ (n & 1)
    steps = n * K.UNROLL
    if name == "empty":
        return bytes(data), (0, off)
    if name in ("kron", "c4", "t8"):
        mul = f.mul if not (name == "t8" and mode == 0) else (lambda a, b: 0)
        x, y = x0, y0
        for _ in range(steps // 2):
            x = mul(x, y)
            y = mul(y, x)
        return bytes(data), (x ^ y, off)
    if name in ("c4f", "c8f"):
        se = {0: 0, 1: s, 2: K.const_operand(f)}[mode]
        x = x0
        for _ in range(steps):
            x = f.mul(se, x)
        return bytes(data), (x, off)
    if name == "reduce":
        x = x0
        for _ in range(steps):
            z = (hh << 128) | x if f is GF128 else (hh << 256) | (ll << 192) | x
            x = pmod(z, f.poly)
        return bytes(data), (x, off)
    if name == "mul_base":
        x = x0
        for _ in range(steps):
            x = TOWER.mul(x, s)
        return bytes(data), (x, off)
    raise ValueError(name)


def decode2(raw: str):
    b = bytes.fromhex(raw[2:])
    return int.from_bytes(b[:32], "big"), int.from_bytes(b[32:64], "big")


def call(node, addr, data):
    return decode2(node.rpc("eth_call", {"from": node.sender, "to": addr, "data": "0x" + data.hex()}, "latest"))


def tx(node, addr, data) -> dict:
    rec = node.transact(addr, data)
    st = evm.calldata_stats(data)
    if rec["gas_used"] <= st["floor_gas"]:
        raise SystemExit("calldata floor binds; raise PAD or TARGET_GAS")
    return {"gas_used": rec["gas_used"], "charged_gas": rec["charged_gas"],
            "execution_gas": rec["gas_used"] - st["standard_intrinsic_gas"], "calldata_bytes": st["bytes"]}


def modes_of(name):
    return (0, 1, 2) if name in TABLE_KERNELS else (0,)


def measure_field(f, cfg, initcode, solc):
    rep = {"field": f.name, "label": f.label, "modulus": f.source, "config": cfg, "solc": solc,
           "solc_args": CONFIGS[cfg], "unroll": K.UNROLL, "kernels": {}}
    kernels = K.kernels_for(f)
    with evm.local_node("monad") as node:
        taddr = 0
        if f is not TOWER:
            table = K.t8_table()
            tdep = node.deploy(data_initcode(table))
            taddr = int(tdep["contract_address"], 16)
            rep["t8_table_contract"] = {"runtime_bytes": tdep["runtime_bytes"], "deploy_gas_used": tdep["gas_used"],
                                        "code_size_limit": evm.NETWORKS["monad"]["code_size_limit"]}
        dep = node.deploy(initcode)
        addr = dep["contract_address"]
        rep["runtime_bytes"] = dep["runtime_bytes"]
        rep["deploy_gas_used"] = dep["gas_used"]
        rep["node"] = node.info()

        def b(kid, name, n, seed, mode=0, pad=0, expect=True):
            return build(f, kid, name, n, seed, mode, pad, taddr, expect)

        # Correctness.
        for kid, name, _, _ in kernels:
            for mode in modes_of(name):
                for n, pad in ((0, 3), (2, 0), (3, 1)):
                    data, want = b(kid, name, n, 99, mode, pad)
                    got = call(node, addr, data)
                    if got != want:
                        raise SystemExit(f"{f.name}/{cfg}/{name} mode {mode} n={n}: kernel returned "
                                         f"{[hex(v) for v in got]}, reference {[hex(v) for v in want]}")
        print(f"  {f.name} {cfg}: every kernel matches the reference", flush=True)

        for kid, name, unit, setups in kernels:
            mode = 1 if name in TABLE_KERNELS else 0
            # n1: grow n until the loop dominates, then scale to TARGET_GAS.
            n = 2
            while True:
                e1 = tx(node, addr, b(kid, name, n, 1, mode, PAD, expect=False)[0])["execution_gas"]
                e2 = tx(node, addr, b(kid, name, 2 * n, 1, mode, PAD, expect=False)[0])["execution_gas"]
                if e2 - e1 > 100_000:
                    break
                n *= 4
            n1 = max(2, int(TARGET_GAS * n / (e2 - e1)))
            series = [(n1, 1), (2 * n1, 1)] + [(3 * n1, s) for s in range(1, SPREAD_INPUTS + 1)]
            txs = [dict(n=nn, seed=s, **tx(node, addr, b(kid, name, nn, s, mode, 0, expect=False)[0])) for nn, s in series]
            g1, g2, g3 = (t["execution_gas"] for t in txs[:3])
            slope = (g3 - g1) / (2 * n1)
            k = {"id": kid, "unit": unit, "mode_for_slope": mode, "n": [n1, 2 * n1, 3 * n1],
                 "execution_gas": [g1, g2, g3], "gas_per_iteration": slope,
                 "linearity_residual": (g2 - g1) - slope * n1,
                 "intercept": g1 - slope * n1,
                 "spread_execution_gas_20_inputs": max(t["execution_gas"] for t in txs[2:]) - min(t["execution_gas"] for t in txs[2:]),
                 "transactions": txs}
            if name in TABLE_KERNELS:
                setup = {}
                for m in (0, 1, 2):
                    runs = [tx(node, addr, b(kid, name, 0, s, m, PAD, expect=False)[0]) for s in (1, 2)]
                    setup[m] = runs
                base = setup[0][0]["execution_gas"]
                k["setup_transactions"] = {str(m): v for m, v in setup.items()}
                k["setup_gas"] = {lab: setup[MODES_N[lab]][0]["execution_gas"] - base for lab in setups}
                k["setup_spread"] = max(max(r["execution_gas"] for r in v) - min(r["execution_gas"] for r in v)
                                        for v in setup.values())
            rep["kernels"][name] = k
            extra = f" setup={k.get('setup_gas')}" if name in TABLE_KERNELS else ""
            print(f"  {f.name:8s} {cfg:17s} {name:9s} n1={n1:<6d} gas/iter={slope:10.2f} "
                  f"residual={k['linearity_residual']} spread={k['spread_execution_gas_20_inputs']}{extra}", flush=True)
    return rep


MODES_N = {"gen": 1, "codecopy": 2, "extcodecopy": 2}


def summarize(rep) -> dict:
    ks = rep["kernels"]
    base = ks["empty"]["gas_per_iteration"]
    out = {"per_op_gas": {}, "setup_gas": {}, "runtime_bytes": rep["runtime_bytes"],
           "max_linearity_residual": max(abs(v["linearity_residual"]) for v in ks.values()),
           "max_spread_execution_gas": max(v["spread_execution_gas_20_inputs"] for v in ks.values()),
           "loop_overhead": base}
    for name, v in ks.items():
        if name == "empty":
            continue
        out["per_op_gas"][name] = (v["gas_per_iteration"] - base) / K.UNROLL
        if "setup_gas" in v:
            out["setup_gas"][name] = v["setup_gas"]
            out["max_setup_spread"] = max(out.get("max_setup_spread", 0), v["setup_spread"])
    if "t8_table_contract" in rep:
        out["t8_table_contract"] = rep["t8_table_contract"]
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--fields", default="gf128,gf192,tower192")
    ap.add_argument("--configs", default=",".join(CONFIGS))
    ap.add_argument("--raw", default=os.path.join(HERE, "results", "raw"))
    ap.add_argument("--out", default=os.path.join(HERE, "results", "kernels.json"))
    args = ap.parse_args(argv)
    kdir = K.write_all()
    solc = solc_version()
    prov = provenance()
    prov["tools"]["solc"] = solc
    summary = {}
    if os.path.exists(args.out):
        with open(args.out) as fh:
            summary = json.load(fh).get("fields", {})
    for name in args.fields.split(","):
        f = BY_NAME[name]
        for cfg in args.configs.split(","):
            initcode = compile_yul(os.path.join(kdir, f"{name}.yul"), CONFIGS[cfg])
            rep = measure_field(f, cfg, initcode, solc)
            rep["provenance"] = prov
            os.makedirs(os.path.join(args.raw, cfg), exist_ok=True)
            with open(os.path.join(args.raw, cfg, f"{name}.json"), "w") as fh:
                json.dump(rep, fh, indent=1)
                fh.write("\n")
            summary.setdefault(name, {})[cfg] = summarize(rep)
            with open(args.out, "w") as fh:
                json.dump({"provenance": prov, "unroll": K.UNROLL, "transactions_per_kernel": 2 + SPREAD_INPUTS,
                           "fields": summary}, fh, indent=1)
                fh.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
