#!/usr/bin/env python3
"""1-proof-per-fixture local Monad smoke benchmark for Plonky3 test fixtures.

Dynamically inspects `HidingFriVerifier`'s compiled constructor ABI so this
script works across layout/config updates without hardcoding struct arities,
and ABI-encodes `verifyOpening(bytes32,bytes32[],bytes,bytes)` in pure Python
so arbitrarily large proof fixtures never hit Linux's 128 KiB `MAX_ARG_STRLEN`
limit. Reports Monad charged gas (`gas_limit` billing), `gas_used`, execution
gas (or `floor-bound` when EIP-7623 binds), and deployed runtime size.
Multi-proof gas spread is measured separately with `scripts/monad_bench.py`,
and proof-section mutation rejection is covered by `test/HidingFriVerifier.t.sol`.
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


def _word(n: int) -> bytes:
    return n.to_bytes(32, "big")


def _encode_bytes(data: bytes) -> bytes:
    pad = (-len(data)) % 32
    return _word(len(data)) + data + (b"\x00" * pad)


def encode_verify_opening(selector: bytes, fx: dict, claims_raw: bytes, proof_raw: bytes) -> bytes:
    """ABI-encodes verifyOpening(bytes32,bytes32[],bytes,bytes) in Python (no argv size limit)."""
    state = bytes.fromhex(fx["transcript_state"][2:])
    assert len(state) == 32
    coms_raw = [bytes.fromhex(c[2:]) for c in fx["commitments"]]
    assert all(len(c) == 32 for c in coms_raw)
    coms = _word(len(coms_raw)) + b"".join(coms_raw)
    claims = _encode_bytes(claims_raw)
    proof = _encode_bytes(proof_raw)
    off_coms = 128
    off_claims = off_coms + len(coms)
    off_proof = off_claims + len(claims)
    head = state + _word(off_coms) + _word(off_claims) + _word(off_proof)
    return selector + head + coms + claims + proof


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
    sel_hex = subprocess.check_output(
        ["cast", "sig", "verifyOpening(bytes32,bytes32[],bytes,bytes)"], text=True
    ).strip()
    selector = bytes.fromhex(sel_hex[2:])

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
        # Fixtures committed as raw `.bin` keep their claims and proof next to `fixture.json`.
        for key in ("claims", "proof"):
            if key not in fx:
                fx[key] = "0x" + (fp.parent / f"{key}.bin").read_bytes().hex()
        initcode = bytecode + encode_constructor(artifact, fx["config"])
        claims = (fp.parent / "claims.bin").read_bytes()
        proof = (fp.parent / "proof.bin").read_bytes()
        calldata = encode_verify_opening(selector, fx, claims, proof)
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
