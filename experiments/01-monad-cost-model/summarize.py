#!/usr/bin/env python3
"""Print the tables in this experiment's README from results/probe.json."""

import json
import sys


def main(path: str) -> None:
    with open(path) as f:
        r = json.load(f)
    net = {n["network"]: n for n in r["networks"]}
    m, e = net["monad"], net["ethereum"]

    print("| Memory expanded to | Monad | Ethereum (Osaka) | Residual (Monad / Ethereum) |")
    print("|---|---:|---:|---|")
    for a, b in zip(m["memory"], e["memory"]):
        def cell(x):
            return x["measured"]["error"].split('"message": "')[-1].rstrip('"}') if isinstance(x["measured"], dict) else f"{x['measured']:,}"
        print(f"| {a['end_bytes']:,} B | {cell(a)} | {cell(b)} | {a['residual']} / {b['residual']} |")

    print("\n| Precompile | Monad | Ethereum (Osaka) | Ratio |")
    print("|---|---:|---:|---:|")
    for a, b in zip(m["precompiles"]["results"], e["precompiles"]["results"]):
        print(f"| {a['precompile']} | {a['gas']:,} | {b['gas']:,} | {a['gas'] / b['gas']:.0f}× |")

    print("\n| Access (gas incl. 3 for the operand) | Monad | Ethereum |")
    print("|---|---:|---:|")
    print(f"| Cold account | {m['account_access']['cold']:,} | {e['account_access']['cold']:,} |")
    for a, b in zip(m["sload"], e["sload"]):
        print(f"| SLOAD {a['a']} then {a['b']} ({a['relation']}): first / second | {a['first']:,} / {a['second']:,} | {b['first']:,} / {b['second']:,} |")
    for a, b in zip(m["fresh_sstore"], e["fresh_sstore"]):
        print(f"| Fresh SSTORE {a['a']} then {a['b']} ({a['relation']}): first / second | {a['first']:,} / {a['second']:,} | {b['first']:,} / {b['second']:,} |")

    print("\nKeccak residuals (Monad, Ethereum):", [k["residual"] for k in m["keccak"]], [k["residual"] for k in e["keccak"]])
    print("MULMOD/ADDMOD measured (3 operands pushed = 9):", m["modarith"], e["modarith"])
    print("\nMonad limits:")
    for k, v in r["monad_limits"].items():
        print(f"  {k}: {v}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "results/probe.json")
