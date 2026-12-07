#!/usr/bin/env python3
"""Build the README tables of experiment 02 from results/*.json.

  python3 summarize.py            # print the tables as markdown
  python3 summarize.py --readme   # also replace the Results section of README.md

If measure.py has written results/raw/<config>/kernels.json (run.sh does),
the two compiler configurations are first merged into results/kernels.json.
Otherwise the committed results/kernels.json is used as it is.
"""

from __future__ import annotations

import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import jsonrows  # noqa: E402
from fields import BY_NAME, FIELDS, BinaryField, ExtField  # noqa: E402

RES = os.path.join(HERE, "results")
ZERO, NONZERO = 10, 40            # EIP-7623 floor, per byte (Monad, experiment 01)
STD_ZERO, STD_NONZERO = 4, 16     # standard calldata cost, per byte
PRIME_REF = "p191"
IDLE_LOAD_PER_CORE = 1 / 3       # 1-minute load average per core below which the client run counts as quiet


def load(name):
    path = os.path.join(RES, name)
    if not os.path.exists(path):
        return None
    with open(path) as fh:
        return json.load(fh)


def calldata(f, samples=20000, seed=2):
    """Bytes per element as the kernels read it, and the expected number of
    nonzero bytes for a uniformly random canonical element."""
    rng = random.Random(seed)
    nz = 0
    for _ in range(samples):
        if isinstance(f, ExtField):
            enc = b"".join(rng.randrange(f.p).to_bytes(f.coeff_bytes, "big") for _ in range(f.d))
        elif isinstance(f, BinaryField):
            enc = rng.getrandbits(128).to_bytes(16, "big")
        else:
            enc = rng.randrange(f.p).to_bytes(f.elem_bytes, "big")
        nz += sum(1 for b in enc if b)
    nb = f.elem_bytes
    e_nz = nz / samples
    return {
        "bytes": nb,
        "expected_nonzero_bytes": round(e_nz, 2),
        "floor_gas": round(NONZERO * e_nz + ZERO * (nb - e_nz), 1),
        "standard_gas": round(STD_NONZERO * e_nz + STD_ZERO * (nb - e_nz), 1),
    }


def floor_gas_uniform(nbytes):
    """Floor gas of nbytes uniformly random bytes, e.g. Keccak digests."""
    nz = nbytes * 255 / 256
    return NONZERO * nz + ZERO * (nbytes - nz)


def base_calldata(f):
    """Calldata of one base-field element (what a first-round leaf carries)."""
    if isinstance(f, ExtField):
        nb = f.coeff_bytes
        p = f.p
    elif isinstance(f, BinaryField):
        return {"bytes": 16, "floor_gas": round(floor_gas_uniform(16), 1)}
    else:
        nb, p = f.elem_bytes, f.p
    rng = random.Random(3)
    nz = sum(sum(1 for b in rng.randrange(p).to_bytes(nb, "big") if b) for _ in range(20000)) / 20000
    return {"bytes": nb, "floor_gas": round(NONZERO * nz + ZERO * (nb - nz), 1)}


CONFIGS = [("solc-default", "solc 0.8.30, default Yul optimizer"),
           ("solc-no-yul-steps", "solc 0.8.30, --yul-optimizations ':'")]


def merged_kernels():
    """Per field and operation, the cheaper of the two compiler configurations,
    next to each configuration's own summary (results/kernels.json)."""
    runs = {c: load(os.path.join("raw", c, "kernels.json")) for c, _ in CONFIGS}
    runs = {c: r for c, r in runs.items() if r}
    if not runs:
        return load("kernels.json")
    out = {"configs": {c: {"compiler": d, "provenance": runs[c]["provenance"]} for c, d in CONFIGS if c in runs},
           "fields": {}}
    names = sorted({f for r in runs.values() for f in r["fields"]})
    for name in names:
        per_op, which = {}, {}
        for c, r in runs.items():
            fr = r["fields"].get(name)
            if not fr:
                continue
            for op, v in fr["per_op_gas"].items():
                if v is None or op == "loop_overhead":
                    continue
                if op not in per_op or v < per_op[op]:
                    per_op[op], which[op] = v, c
        out["fields"][name] = {"per_op_gas": per_op, "config": which,
                               "by_config": {c: r["fields"][name] for c, r in runs.items() if name in r["fields"]}}
    jsonrows.write(os.path.join(RES, "kernels.json"), out)
    return out


def fmt(x, nd=0):
    if x is None:
        return "—"
    if isinstance(x, str):
        return x
    return f"{x:,.{nd}f}"


def main():
    k = merged_kernels()
    reach = load("reach.json")
    native = load("native.json")
    out = []
    w = out.append

    if k:
        F = k["fields"]
        runs = [r for fr in F.values() for r in fr["by_config"].values()]
        txs = min(r["transactions_per_kernel"] for r in runs)
        spread = max(r["max_spread_execution_gas"] for r in runs)
        residual = max(r["max_linearity_residual"] for r in runs)
        w("### On-chain cost per operation (execution gas, Monad rules)\n")
        w(f"Each figure is (slope of gas in n for the kernel − slope of the empty loop) / unroll, over {txs} transactions per kernel "
          f"(n₁, 2n₁ and {txs - 3} inputs at 3n₁, plus a non-canonical variant). Across all kernels and both compiler "
          f"configurations the gas spread over inputs is {spread:g} and the largest residual from a line is {residual:g}. "
          "Every input read from calldata is range-checked; operands already in registers are not.\n")
        w("| Field | Bytes | add | mul | mul by base | inverse (Fermat / MODEXP) | load + range check | range check alone | sumcheck round deg 2 / 3 | 16-element base leaf |")
        w("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
        for f in FIELDS:
            if f.name not in F:
                continue
            g = F[f.name]["per_op_gas"]
            # The check alone is a difference within one configuration: the one that gave `load`.
            bc = F[f.name]["by_config"][F[f.name]["config"]["load"]]["per_op_gas"]
            chk = bc["load"] - bc["load_nocheck"]
            inv = f"{fmt(g['inv'])} / {fmt(g.get('inv_modexp'))}"
            w(f"| {f.label} | {f.elem_bytes} | {fmt(g['add'], 1)} | {fmt(g['mul'], 1)} | {fmt(g['mul_base'], 1)} | {inv} | "
              f"{fmt(g['load'], 1)} | {fmt(chk, 1)} | {fmt(g['sumcheck2'])} / {fmt(g['sumcheck3'])} | {fmt(g['leaf16'])} |")
        w("")
        w("GF(2^128) addition is one XOR (3 gas plus stack work); its figure is below that because solc cancels part of the "
          "unrolled XOR chain, so read it as \"a few gas\". GF(2^128) has no subfield, so its multiplication by a base element is a full one.\n")
        w("Compiler configuration that gave each mul above (both are in `results/kernels.json`): " + ", ".join(
            f"{BY_NAME[n].label if n in BY_NAME else n} {F[n]['config'].get('mul', '').replace('solc-', '')}"
            for n in F if n != "merkle") + ".\n")
        if "merkle" in F:
            g = F["merkle"]["per_op_gas"]
            w("### Keccak-256 Merkle steps (32-byte digests, path from calldata)\n")
            w("| Step | Execution gas per step | Per binary level | Calldata per step |")
            w("|---|---:|---:|---|")
            w(f"| 2-to-1 | {fmt(g['merkle2'])} | {fmt(g['merkle2'])} | 1 sibling digest: 32 B, ≈{fmt(floor_gas_uniform(32))} gas at the floor |")
            w(f"| 4-to-1 | {fmt(g['merkle4'])} | {fmt(g['merkle4'] / 2, 1)} | 3 sibling digests: 96 B, ≈{fmt(floor_gas_uniform(96))} gas at the floor |")
            w("")

        w("### Calldata per element\n")
        w("Floor = 10 gas per zero byte, 40 per nonzero byte (EIP-7623, applies on Monad); standard = 4 / 16. "
          "Expected nonzero bytes are for uniformly random canonical elements.\n")
        w("| Field | Bytes per element | Expected nonzero bytes | Floor gas | Standard gas | Sending one element ÷ multiplying it | Base-field element: bytes, floor gas |")
        w("|---|---:|---:|---:|---:|---:|---|")
        cds = {}
        for f in FIELDS:
            c = calldata(f)
            cds[f.name] = c
            b = base_calldata(f)
            mul = F.get(f.name, {}).get("per_op_gas", {}).get("mul")
            ratio = f"{c['floor_gas'] / mul:.1f}×" if mul else "—"
            w(f"| {f.label} | {c['bytes']} | {c['expected_nonzero_bytes']} | {fmt(c['floor_gas'])} | {fmt(c['standard_gas'])} | {ratio} | {b['bytes']} B, {fmt(b['floor_gas'])} |")
        w("")

        # Hypothesis: ratios against the large prime.
        P = F[PRIME_REF]["per_op_gas"]
        w(f"### Hypothesis check: small-field extension ÷ {BY_NAME[PRIME_REF].label}, per operation\n")
        w("| Field | mul | add | inverse (best of two) | load + check | sumcheck round deg 2 | sumcheck round deg 3 |")
        w("|---|---:|---:|---:|---:|---:|---:|")
        for f in FIELDS:
            if not isinstance(f, ExtField) or f.name not in F:
                continue
            g = F[f.name]["per_op_gas"]
            gi = min(g["inv"], g["inv_modexp"])
            pi = min(P["inv"], P["inv_modexp"])
            w(f"| {f.label} | {g['mul'] / P['mul']:.1f}× | {g['add'] / P['add']:.1f}× | {gi / pi:.2f}× | "
              f"{g['load'] / P['load']:.2f}× | {g['sumcheck2'] / P['sumcheck2']:.1f}× | {g['sumcheck3'] / P['sumcheck3']:.1f}× |")
        w("")

    if reach:
        S = reach["summary"]
        w("### Reach: proven bits of one fold's proximity-gap term, n = 2^24, m = 3\n")
        w("Bits = log₂|F| − log₂|E| (lines, no grinding), as the range over rates 1/2 … 1/16 (worst first). "
          "'Largest n' is the largest domain 2^16 … 2^24 that reaches the target at every rate in that range; — means none. "
          "DKT26 and BCHKS25 are the proven bounds, and DKT26 gives the most bits. "
          "BCGM26 is the conservative, peer-reviewed figure, shown alongside.\n")
        w("| Field | log₂\\|F\\| | DKT26 (n) bits | largest n for 100 / 128 | BCHKS25 (n) bits | largest n for 100 / 128 | BCGM26 (n², conservative) bits | largest n for 100 / 128 |")
        w("|---|---:|---:|---|---:|---|---:|---|")
        for f in FIELDS:
            r = S[f.name]
            cells = []
            for b in ("dkt26", "bchks25", "bcgm26"):
                lo, hi = r[f"{b}_bits_n24_m3"], r[f"{b}_bits_n24_m3_best_rate"]
                a, c = r[f"{b}_max_log_n_100"], r[f"{b}_max_log_n_128"]
                cells.append(f"{lo:.1f}–{hi:.1f}")
                cells.append(f"{'2^' + str(a) if a else '—'} / {'2^' + str(c) if c else '—'}")
            w(f"| {f.label} | {r['log2_field_size']:.1f} | " + " | ".join(cells) + " |")
        w("")

    if native:
        nat = native.get("native", {})
        was = native.get("wasm", {})
        host = native.get("provenance", {}).get("host", {})
        mem = host.get("memory_bytes")
        machine = f"{host.get('cpu') or host.get('machine', '?')}, {host.get('cpus', '?')} cores" + (f", {mem / 2**30:.0f} GB" if mem else "")

        loads = [x[0] for r in (nat, was) for x in (r.get("load_avg_before"), r.get("load_avg_after")) if x]
        if not loads:
            quiet = "The load average was not recorded."
        elif max(loads) < IDLE_LOAD_PER_CORE * host.get("cpus", 1):
            quiet = (f"Nothing else heavy was running: the 1-minute load average stayed between {min(loads):.1f} and "
                     f"{max(loads):.1f} on {host.get('cpus')} cores, and the benchmark uses one thread.")
        else:
            quiet = f"Other work was running: the 1-minute load average was {min(loads):.1f}–{max(loads):.1f} on {host.get('cpus', '?')} cores."

        w("### Client: one operation, single thread, scalar code\n")
        w(f"{machine}. {quiet} Native: {native.get('rustc', '')}, best of {nat.get('runs', '?')} runs. "
          f"WASM: wasm32-wasip1 on Node {native.get('node', '—')} (V8). "
          "Latency is a dependent chain (x ← x·y); throughput is 8 independent chains. "
          "KoalaBear⁶ is this experiment's own schoolbook code without delayed reduction (Plonky3 has no degree-6 KoalaBear), "
          "so it is an upper bound; Plonky3's tuned KoalaBear⁸ shows what a tuned higher degree costs.\n")
        w("| Field | mul latency (ns) | mul throughput (ns) | add (ns) | inverse (ns) | WASM mul latency (ns) | WASM mul throughput (ns) | WASM inverse (ns) |")
        w("|---|---:|---:|---:|---:|---:|---:|---:|")
        for name, r in nat.get("fields", {}).items():
            label = BY_NAME[name].label if name in BY_NAME else "KoalaBear (base field)"
            wr = was.get("fields", {}).get(name, {})
            w(f"| {label} | {r['mul_latency_ns']:.2f} | {r['mul_throughput_ns']:.2f} | {r['add_latency_ns']:.2f} | {fmt(r['inv_latency_ns'])} | "
              f"{fmt(wr.get('mul_latency_ns'), 2)} | {fmt(wr.get('mul_throughput_ns'), 2)} | {fmt(wr.get('inv_latency_ns'))} |")
        w("")
        nf, wf = nat.get("fields", {}), was.get("fields", {})
        if all(k in nf for k in ("p191", "bn254", "kb5", "koalabear_base")):
            def pair(k, key):
                n = nf[k][key]
                v = wf.get(k, {}).get(key)
                return f"{n:.1f} ns" + (f" ({v:.1f} ns in WASM)" if v else "")
            kb, pp = "koalabear_base", "p191"
            ratio_n = nf[pp]["mul_throughput_ns"] / nf[kb]["mul_throughput_ns"]
            ratio_w = (wf[pp]["mul_throughput_ns"] / wf[kb]["mul_throughput_ns"]) if pp in wf and kb in wf else None
            w(f"One P191 multiplication takes {pair('p191', 'mul_latency_ns')}, against {pair('bn254', 'mul_latency_ns')} for BN254 Fr "
              f"and {pair('kb5', 'mul_latency_ns')} for KoalaBear⁵. A prover spends most of its time in the base field, where KoalaBear's "
              f"multiplication throughput is {ratio_n:.0f}× P191's natively" + (f" and {ratio_w:.0f}× in WASM" if ratio_w else "")
              + ", before any SIMD packing.\n")

    text = "\n".join(out)
    print(text)
    if "--readme" in sys.argv:
        path = os.path.join(HERE, "README.md")
        with open(path) as fh:
            readme = fh.read()
        a, b = "<!-- tables: generated by summarize.py -->", "<!-- /tables -->"
        i, j = readme.index(a), readme.index(b)
        with open(path, "w") as fh:
            fh.write(readme[:i] + a + "\n\n" + text.strip() + "\n\n" + readme[j:])


if __name__ == "__main__":
    main()
