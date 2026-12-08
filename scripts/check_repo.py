#!/usr/bin/env python3
"""Deterministic repository, packaging, and compiler-backed cryptographic guardrails.

Runs against git-tracked files and compiled Foundry artifacts (`out/`, with `ast = true`
in `foundry.toml`) so checks validate real Solidity ASTs, transitive dependency graphs,
and compiled EVM bytecode rather than brittle regexes:
  1. Archive-directory denylist (`research/`, `experiments/`) + total tracked package
     footprint cap (<= 1 MiB outside `lib/` and lockfiles) to keep `forge install` lean.
  2. MIT SPDX headers on all Solidity files under `src/` and `test/`.
  3. Compiler-backed cryptographic & monolithic checks on `src/`:
     - transitive `metadata.sources` checked for forbidden curve/Poseidon dependencies;
     - `solc` AST checked for `ecrecover`, `delegatecall`/`callcode`, and ECC/pairing
       precompile literals (`0x01`, `0x06`-`0x08`, `0x0b`-`0x11`);
     - PUSH-aware EVM bytecode disassembler confirming zero `DELEGATECALL` (`0xf4`) or
       `CALLCODE` (`0xf2`) opcodes in compiled `src/` runtime bytecode.
  4. Single Monad-aware 128 KiB (131,072 B) runtime bytecode size gate.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

DISALLOWED_TOP_DIRS = {"research", "experiments"}
MAX_PACKAGE_BYTES = 1024 * 1024  # 1 MiB total tracked footprint outside lib/ and *.lock
MONAD_MAX_RUNTIME_BYTES = 128 * 1024  # 128 KiB Monad contract code limit

FORBIDDEN_DEP_SUBSTRINGS = ("bn254", "bn256", "bls12", "poseidon", "secp256", "ecdsa")
FORBIDDEN_PRECOMPILES = {0x01, 0x06, 0x07, 0x08, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11}


def git_tracked_files(root: Path) -> list[str]:
    out = subprocess.check_output(["git", "ls-files"], cwd=root, text=True)
    return [line for line in out.splitlines() if line]


def check_package_footprint(root: Path, tracked: list[str]) -> tuple[list[str], int]:
    errors: list[str] = []
    seen_bad_dirs: set[str] = set()
    total_bytes = 0
    for rel in tracked:
        parts = rel.split("/")
        top = parts[0]
        if len(parts) > 1 and top in DISALLOWED_TOP_DIRS and top not in seen_bad_dirs:
            seen_bad_dirs.add(top)
            errors.append(
                f"Disallowed top-level directory `{top}/` on main. "
                "Archive heavy experiments under the `research-archive` git tag/branch so `forge install` stays lean."
            )
        if top == "lib" or rel.endswith(".lock"):
            continue
        p = root / rel
        if p.is_file():
            total_bytes += p.stat().st_size

    if total_bytes > MAX_PACKAGE_BYTES:
        errors.append(
            f"Tracked package footprint (excluding lib/ and *.lock) is {total_bytes:,} B "
            f"(budget {MAX_PACKAGE_BYTES:,} B). Trim large artifacts or archive them outside `main`."
        )
    return errors, total_bytes


def check_spdx(root: Path, tracked: list[str]) -> list[str]:
    errors: list[str] = []
    for rel in tracked:
        if not rel.endswith(".sol") or not (rel.startswith("src/") or rel.startswith("test/")):
            continue
        p = root / rel
        if not p.is_file():
            continue
        first_line = (p.read_text(encoding="utf-8").splitlines() or [""])[0].strip()
        if first_line != "// SPDX-License-Identifier: MIT":
            errors.append(
                f"`{rel}` line 1 must be `// SPDX-License-Identifier: MIT` (got `{first_line}`)."
            )
    return errors


def check_metadata_sources(name: str, sources: dict) -> list[str]:
    errors: list[str] = []
    for src_path in sorted(sources.keys()):
        low = src_path.lower()
        for bad in FORBIDDEN_DEP_SUBSTRINGS:
            if bad in low:
                errors.append(
                    f"`{name}` transitively imports forbidden dependency `{src_path}` (matched `{bad}`)."
                )
    return errors


def _parse_yul_int(node: dict) -> int | None:
    if node.get("nodeType") != "YulLiteral" or node.get("kind") != "number":
        return None
    val = node.get("value", "")
    try:
        return int(val, 16) if val.startswith(("0x", "0X")) else int(val, 10)
    except ValueError:
        return None


def check_ast(name: str, ast: dict) -> list[str]:
    errors: list[str] = []
    stack: list = [ast]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
            continue
        if not isinstance(node, dict):
            continue

        nt = node.get("nodeType")
        if nt == "Identifier" and node.get("name") == "ecrecover":
            errors.append(f"`{name}` AST references forbidden builtin `ecrecover`.")
        elif nt == "MemberAccess" and node.get("memberName") in ("delegatecall", "callcode"):
            errors.append(
                f"`{name}` AST uses `.{node['memberName']}` (keep verifier monolithic on Monad)."
            )
        elif nt == "YulFunctionCall":
            fn = node.get("functionName", {}).get("name")
            if fn in ("delegatecall", "callcode"):
                errors.append(
                    f"`{name}` Yul AST calls `{fn}` (keep verifier monolithic on Monad)."
                )
            elif fn in ("staticcall", "call"):
                args = node.get("arguments", [])
                if len(args) >= 2:
                    addr = _parse_yul_int(args[1])
                    if addr in FORBIDDEN_PRECOMPILES:
                        errors.append(
                            f"`{name}` Yul AST calls `{fn}` to forbidden ECC/pairing precompile `0x{addr:02x}`."
                        )

        for v in node.values():
            if isinstance(v, (dict, list)):
                stack.append(v)
    return errors


def scan_bytecode_opcodes(hex_bytecode: str) -> list[int]:
    """Disassembles EVM bytecode, skipping PUSH1..PUSH32 immediates, and returns forbidden opcodes."""
    raw = bytes.fromhex(hex_bytecode[2:] if hex_bytecode.startswith("0x") else hex_bytecode)
    found: list[int] = []
    i, n = 0, len(raw)
    while i < n:
        op = raw[i]
        if op in (0xF2, 0xF4):  # CALLCODE, DELEGATECALL
            found.append(op)
        if 0x60 <= op <= 0x7F:  # PUSH1..PUSH32
            i += 1 + (op - 0x5F)
        else:
            i += 1
    return found


def check_compiled_src(root: Path) -> tuple[list[str], list[tuple[str, int, int]]]:
    errors: list[str] = []
    sizes: list[tuple[str, int, int]] = []
    out_dir = root / "out"
    if not out_dir.is_dir():
        return ["`out/` directory missing; run `forge build` before `scripts/check_repo.py`."], sizes

    seen_asts: set[str] = set()
    for sol in sorted((root / "src").rglob("*.sol")):
        art_dir = out_dir / sol.name
        if not art_dir.is_dir():
            errors.append(f"Missing compiled artifact directory `out/{sol.name}/`; run `forge build`.")
            continue
        for art_path in sorted(art_dir.glob("*.json")):
            art = json.loads(art_path.read_text(encoding="utf-8"))
            name = art_path.stem

            # 1. Transitive dependency graph from compiler metadata.
            sources = art.get("metadata", {}).get("sources", {})
            errors.extend(check_metadata_sources(name, sources))

            # 2. Compiler AST check (once per source file).
            ast = art.get("ast")
            if not ast:
                errors.append(f"`{art_path.relative_to(root)}` has no `ast`; ensure `ast = true` in foundry.toml.")
            else:
                abs_path = ast.get("absolutePath", str(sol))
                if abs_path not in seen_asts:
                    seen_asts.add(abs_path)
                    errors.extend(check_ast(abs_path, ast))

            # 3. Bytecode opcode & Monad 128 KiB size check for deployable contracts.
            dep = art.get("deployedBytecode", {}).get("object", "")
            init = art.get("bytecode", {}).get("object", "")
            rt_bytes = len(dep[2:]) // 2 if dep.startswith("0x") else 0
            init_bytes = len(init[2:]) // 2 if init.startswith("0x") else 0
            if rt_bytes <= 32:
                continue  # interface or internal-only library stub

            bad_ops = scan_bytecode_opcodes(dep)
            if bad_ops:
                ops_str = ", ".join(f"0x{op:02x}" for op in sorted(set(bad_ops)))
                errors.append(
                    f"`{name}` runtime bytecode contains forbidden opcode(s) {ops_str} (DELEGATECALL/CALLCODE)."
                )

            sizes.append((name, rt_bytes, init_bytes))
            if rt_bytes > MONAD_MAX_RUNTIME_BYTES:
                errors.append(
                    f"Contract `{name}` runtime bytecode is {rt_bytes:,} B "
                    f"(exceeds Monad's {MONAD_MAX_RUNTIME_BYTES:,} B limit)."
                )

    if not sizes:
        errors.append("No deployable compiled contracts found under `out/` for `src/`.")
    return errors, sizes


def selftest() -> None:
    # 1. String literal containing "ecrecover(" must NOT trigger AST check.
    safe_ast = {
        "nodeType": "SourceUnit",
        "nodes": [{"nodeType": "Literal", "kind": "string", "value": "no ecrecover( here"}],
    }
    assert not check_ast("Safe.sol", safe_ast)

    # 2. Real ecrecover Identifier, .delegatecall, and Yul staticcall to 0x08 MUST trigger.
    assert check_ast("Bad1.sol", {"nodeType": "Identifier", "name": "ecrecover"})
    assert check_ast("Bad2.sol", {"nodeType": "MemberAccess", "memberName": "delegatecall"})
    assert check_ast(
        "Bad3.sol",
        {
            "nodeType": "YulFunctionCall",
            "functionName": {"name": "staticcall"},
            "arguments": [
                {"nodeType": "YulFunctionCall", "functionName": {"name": "gas"}, "arguments": []},
                {"nodeType": "YulLiteral", "kind": "number", "value": "0x08"},
            ],
        },
    )

    # 3. Multiline / transitive Poseidon import caught via metadata.sources.
    assert check_metadata_sources("Bad4", {"lib/poseidon/Poseidon2.sol": {}})
    assert not check_metadata_sources("Good", {"lib/solady/src/utils/LibSort.sol": {}})

    # 4. Bytecode disassembler skips PUSH data (0x60 0xf4 = PUSH1 0xf4) and catches real DELEGATECALL (0xf4).
    assert not scan_bytecode_opcodes("0x60f4600052")
    assert scan_bytecode_opcodes("0x60006000f4") == [0xF4]
    print("PASS  check_repo selftest")


def main() -> None:
    ap = argparse.ArgumentParser(description="Repository & compiler-backed crypto hygiene guardrails.")
    ap.add_argument("--selftest", action="store_true", help="Run internal AST/bytecode checker self-tests.")
    ap.add_argument("--summary-md", help="Optional path to append a Markdown size summary.")
    args = ap.parse_args()

    if args.selftest:
        selftest()

    tracked = git_tracked_files(ROOT)
    pkg_errs, total_bytes = check_package_footprint(ROOT, tracked)
    spdx_errs = check_spdx(ROOT, tracked)
    comp_errs, sizes = check_compiled_src(ROOT)
    errors = pkg_errs + spdx_errs + comp_errs

    if errors:
        for e in errors:
            print(f"FAIL  {e}", file=sys.stderr)
        sys.exit(1)

    print(
        f"PASS  package footprint ({total_bytes / 1024:.1f} KiB / {MAX_PACKAGE_BYTES // 1024} KiB), "
        "SPDX, AST/dependency/bytecode hygiene"
    )
    lines = [
        "### Contract Bytecode Sizes (Monad 128 KiB Gate)",
        "",
        "| Contract | Runtime (B) | Initcode (B) | Monad 128 KiB Margin |",
        "|---|---:|---:|---:|",
    ]
    for name, rt, init in sizes:
        margin = MONAD_MAX_RUNTIME_BYTES - rt
        print(f"PASS  {name}: runtime={rt:,} B, initcode={init:,} B, Monad margin={margin:,} B")
        lines.append(f"| `{name}` | {rt:,} | {init:,} | {margin:,} B |")
    summary_path = args.summary_md or os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n\n")


if __name__ == "__main__":
    main()
