#!/usr/bin/env python3
"""1-proof-per-fixture local Monad smoke benchmark for Plonky3 test fixtures.

Dynamically inspects `HidingFriVerifier`'s compiled constructor ABI so this
script works across layout/config updates without hardcoding struct arities.
Reports Monad charged gas (`gas_limit` billing), `gas_used`, execution gas (or
`floor-bound` when EIP-7623 binds), and deployed runtime size. Multi-proof gas
spread is measured separately with `scripts/monad_bench.py`, and proof-section
mutation rejection is covered by the structured Foundry suite in
`test/HidingFriVerifier.t.sol`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import monad_bench as mb  # noqa: E402


def camel_to_snake(name: str) -> str:
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()


def abi_type_str(comp: dict) -> str:
    t = comp["type"]
    if t.startswith("tuple"):
        inner = ",".join(abi_type_str(c) for c in comp["components"])
        return f"({inner}){t[len('tuple'):]}"
    return t


def fmt_cast_val(val, sol_type: str) -> str:
    if sol_type.endswith("[]"):
        elem_t = sol_type[:-2]
        return "[" + ",".join(fmt_cast_val(x, elem_t) for x in val) + "]"
    if sol_type == "bool":
        return "true" if val else "false"
    return str(val)


def encode_constructor(artifact: dict, cfg: dict) -> bytes:
    ctor = next(item for item in artifact["abi"] if item["type"] == "constructor")
    assert len(ctor["inputs"]) == 1 and ctor["inputs"][0]["type"] == "tuple"
    struct_inp = ctor["inputs"][0]
    sig = f"f({abi_type_str(struct_inp)})"
    vals = []
    for comp in struct_inp["components"]:
        key = camel_to_snake(comp["name"])
        if key not in cfg:
            raise KeyError(
                f"fixture config missing key `{key}` required by constructor field `{comp['name']}`"
            )
        vals.append(fmt_cast_val(cfg[key], comp["type"]))
    arg = "(" + ",".join(vals) + ")"
    encoded = subprocess.check_output(["cast", "abi-encode", sig, arg], text=True).strip()
    return bytes.fromhex(encoded[2:])


def encode_verify_opening(fx: dict) -> bytes:
    coms = "[" + ",".join(fx["commitments"]) + "]"
    cd_hex = subprocess.check_output(
        [
            "cast",
            "calldata",
            "verifyOpening(bytes32,bytes32[],bytes,bytes)",
            fx["transcript_state"],
            coms,
            fx["claims"],
            fx["proof"],
        ],
        text=True,
    ).strip()
    return bytes.fromhex(cd_hex[2:])


def fmt_exec_gas(val: int | None) -> str:
    return "floor-bound" if val is None else f"{val:,}"


def main() -> None:
    ap = argparse.ArgumentParser(description="1-proof-per-fixture local Monad smoke benchmark.")
    ap.add_argument("--summary-md", help="Optional path to append a Markdown summary.")
    args = ap.parse_args()

    art_path = ROOT / "out" / "HidingFriVerifier.sol" / "HidingFriVerifier.json"
    if not art_path.is_file():
        sys.exit("Missing compiled HidingFriVerifier artifact; run `forge build` first.")
    artifact = json.loads(art_path.read_text(encoding="utf-8"))
    bytecode = bytes.fromhex(artifact["bytecode"]["object"][2:])

    fixture_paths = sorted((ROOT / "test" / "fixtures").glob("*/fixture.json"))
    if not fixture_paths:
        sys.exit("No test fixtures found under test/fixtures/*/fixture.json.")

    rows: list[str] = [
        "### Local Monad Fixture Smoke Benchmark (1 Proof per Fixture)",
        "",
        "| Fixture | Proof (B) | Calldata (B) | Charged Gas | Gas Used | Exec Gas | Runtime (B) |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]

    for fp in fixture_paths:
        name = fp.parent.name
        fx = json.loads(fp.read_text(encoding="utf-8"))
        initcode = bytecode + encode_constructor(artifact, fx["config"])
        calldata = encode_verify_opening(fx)
        rep = mb.measure(initcode, [calldata], mutations=0)
        rt = rep["deployment"]["runtime_bytes"]
        exec_str = fmt_exec_gas(rep["execution_gas_max"])
        rows.append(
            f"| `{name}` | {fx['proof_bytes']:,} | {rep['bytes_max']:,} | "
            f"{rep['charged_gas_max']:,} | {rep['gas_used_max']:,} | {exec_str} | {rt:,} |"
        )
        print(
            f"PASS  {name:16s} proof={fx['proof_bytes']:6,d} B  "
            f"charged={rep['charged_gas_max']:9,d}  gas_used={rep['gas_used_max']:9,d}  "
            f"exec={exec_str:>11s}"
        )

    summary_path = args.summary_md or os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write("\n".join(rows) + "\n\n")


if __name__ == "__main__":
    main()
