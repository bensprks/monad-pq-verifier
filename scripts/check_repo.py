#!/usr/bin/env python3
"""Repository packaging, SPDX, Monad size gate, and advisory AST review aid.

Mandatory gates (fail CI):
  1. Tracked size budgets (excluding `lib/` submodules and `*.lock`), using NUL-delimited
     `git ls-files -z` so non-ASCII filenames are never skipped: see `AREA_BUDGETS`,
     `MAX_EXAMPLE_BYTES`, `MAX_FILE_BYTES` and `MAX_PACKAGE_BYTES`.
  2. `// SPDX-License-Identifier: MIT` on line 1 of every `.sol` file in `src/`, `test/` and `examples/`.
  3. Single Monad-aware 128 KiB (131,072 B) runtime bytecode limit on compiled `src/` contracts
     and on the deployable STARK verifiers in `test/stark/generated/`, `examples/rescue24-withdraw/src/`
     and `examples/dkim-email/src/`.

Advisory review aid (logged and reported to `$GITHUB_STEP_SUMMARY`, does not fail CI):
  - Transitive `metadata.sources` check for forbidden curve/Poseidon dependency names.
  - `solc` AST check (`ast = true` in `foundry.toml`) for `ecrecover`, `.delegatecall`/`.callcode`,
    and Yul calls to ECC/pairing precompile literals (`0x01`, `0x06`-`0x08`, `0x0b`-`0x11`).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

KIB = 1024
MAX_PACKAGE_BYTES = 3 * 1024 * KIB  # whole tracked footprint outside lib/ and *.lock (backstop)
MAX_FILE_BYTES = 256 * KIB  # any single tracked file
MAX_EXAMPLE_BYTES = 256 * KIB  # each `examples/<name>/`
# Library code consumers depend on, and test data, budgeted separately (path prefix -> bytes).
AREA_BUDGETS = (
    ("src/", 512 * KIB),
    ("prover/src/", 512 * KIB),
    ("test/fixtures/", 1024 * KIB),
)
MONAD_MAX_RUNTIME_BYTES = 128 * 1024  # 128 KiB Monad contract code limit

# Deployable verifiers kept outside `src/`: generated test verifiers and reference examples.
GENERATED_VERIFIER_DIRS = ("test/stark/generated", "examples/rescue24-withdraw/src", "examples/dkim-email/src")

ADVISORY_DEP_SUBSTRINGS = ("bn254", "bn256", "bls12", "poseidon", "secp256", "ecdsa")
ADVISORY_PRECOMPILES = {0x01, 0x06, 0x07, 0x08, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11}


def parse_nul_paths(raw: bytes) -> list[str]:
    return [entry.decode("utf-8", errors="surrogateescape") for entry in raw.split(b"\x00") if entry]


def git_tracked_files(root: Path) -> list[str]:
    raw = subprocess.check_output(["git", "ls-files", "-z"], cwd=root)
    return parse_nul_paths(raw)


def package_sizes(root: Path, tracked: list[str]) -> tuple[list[tuple[str, int]], list[str]]:
    sizes: list[tuple[str, int]] = []
    errors: list[str] = []
    for rel in tracked:
        if rel.split("/", 1)[0] == "lib" or rel.endswith(".lock"):
            continue
        p = root / rel
        if not p.exists():
            errors.append(f"Tracked path `{rel}` is missing on disk.")
        elif p.is_file():
            sizes.append((rel, p.stat().st_size))
    return sizes, errors


def check_budgets(sizes: list[tuple[str, int]]) -> tuple[list[str], int]:
    errors: list[str] = []
    hint = "Shrink it (raw `.bin` proofs, not hex JSON) or archive it outside `main`."
    for rel, n in sizes:
        if n > MAX_FILE_BYTES:
            errors.append(f"`{rel}` is {n:,} B (per-file budget {MAX_FILE_BYTES:,} B). {hint}")
    for prefix, budget in AREA_BUDGETS:
        n = sum(sz for rel, sz in sizes if rel.startswith(prefix))
        if n > budget:
            errors.append(f"`{prefix}` totals {n:,} B (budget {budget:,} B). {hint}")
    examples: dict[str, int] = {}
    for rel, sz in sizes:
        parts = rel.split("/")
        if parts[0] == "examples" and len(parts) > 2:
            examples[parts[1]] = examples.get(parts[1], 0) + sz
    for name, n in sorted(examples.items()):
        if n > MAX_EXAMPLE_BYTES:
            errors.append(f"`examples/{name}/` totals {n:,} B (budget {MAX_EXAMPLE_BYTES:,} B). {hint}")
    total = sum(sz for _, sz in sizes)
    if total > MAX_PACKAGE_BYTES:
        errors.append(f"Tracked footprint is {total:,} B (budget {MAX_PACKAGE_BYTES:,} B). {hint}")
    return errors, total


def check_package_footprint(root: Path, tracked: list[str]) -> tuple[list[str], int]:
    sizes, errors = package_sizes(root, tracked)
    budget_errors, total = check_budgets(sizes)
    return errors + budget_errors, total


def check_spdx(root: Path, tracked: list[str]) -> list[str]:
    errors: list[str] = []
    for rel in tracked:
        if not rel.endswith(".sol") or not rel.startswith(("src/", "test/", "examples/")):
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


def scan_metadata_sources(name: str, sources: dict) -> list[str]:
    findings: list[str] = []
    for src_path in sorted(sources.keys()):
        low = src_path.lower()
        for bad in ADVISORY_DEP_SUBSTRINGS:
            if bad in low:
                findings.append(
                    f"`{name}` transitively imports `{src_path}` (matched `{bad}`)."
                )
    return findings


def _parse_yul_int(node: dict) -> int | None:
    if node.get("nodeType") != "YulLiteral" or node.get("kind") != "number":
        return None
    val = node.get("value", "")
    try:
        return int(val, 16) if val.startswith(("0x", "0X")) else int(val, 10)
    except ValueError:
        return None


def scan_ast(name: str, ast: dict) -> list[str]:
    findings: list[str] = []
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
            findings.append(f"`{name}` AST references `ecrecover`.")
        elif nt == "MemberAccess" and node.get("memberName") in ("delegatecall", "callcode"):
            findings.append(f"`{name}` AST uses `.{node['memberName']}`.")
        elif nt == "YulFunctionCall":
            fn = node.get("functionName", {}).get("name")
            if fn in ("delegatecall", "callcode"):
                findings.append(f"`{name}` Yul AST calls `{fn}`.")
            elif fn in ("staticcall", "call"):
                args = node.get("arguments", [])
                if len(args) >= 2:
                    addr = _parse_yul_int(args[1])
                    if addr in ADVISORY_PRECOMPILES:
                        findings.append(
                            f"`{name}` Yul AST calls `{fn}` to ECC/pairing precompile `0x{addr:02x}`."
                        )

        for v in node.values():
            if isinstance(v, (dict, list)):
                stack.append(v)
    return findings


def check_compiled_src(
    root: Path,
) -> tuple[list[str], list[str], list[tuple[str, int, int]]]:
    errors: list[str] = []
    advisories: list[str] = []
    sizes: list[tuple[str, int, int]] = []
    out_dir = root / "out"
    if not out_dir.is_dir():
        return ["`out/` directory missing; run `forge build` before `scripts/check_repo.py`."], advisories, sizes

    seen_asts: set[str] = set()
    sources = sorted((root / "src").rglob("*.sol"))
    for rel in GENERATED_VERIFIER_DIRS:
        sources += sorted((root / rel).glob("*.sol"))
    for sol in sources:
        art_dir = out_dir / sol.name
        if not art_dir.is_dir():
            errors.append(f"Missing compiled artifact directory `out/{sol.name}/`; run `forge build`.")
            continue
        for art_path in sorted(art_dir.glob("*.json")):
            art = json.loads(art_path.read_text(encoding="utf-8"))
            name = art_path.stem

            # Advisory: transitive dependency graph & Solidity AST review aid.
            advisories.extend(scan_metadata_sources(name, art.get("metadata", {}).get("sources", {})))
            ast = art.get("ast")
            if ast:
                abs_path = ast.get("absolutePath", str(sol))
                if abs_path not in seen_asts:
                    seen_asts.add(abs_path)
                    advisories.extend(scan_ast(abs_path, ast))
            else:
                advisories.append(
                    f"`{art_path.relative_to(root)}` has no `ast` (set `ast = true` in foundry.toml)."
                )

            # Mandatory: Monad 128 KiB runtime bytecode size gate for deployable contracts.
            dep = art.get("deployedBytecode", {}).get("object", "")
            init = art.get("bytecode", {}).get("object", "")
            rt_bytes = len(dep[2:]) // 2 if dep.startswith("0x") else 0
            init_bytes = len(init[2:]) // 2 if init.startswith("0x") else 0
            if rt_bytes <= 32:
                continue  # interface or internal-only library stub

            sizes.append((name, rt_bytes, init_bytes))
            if rt_bytes > MONAD_MAX_RUNTIME_BYTES:
                errors.append(
                    f"Contract `{name}` runtime bytecode is {rt_bytes:,} B "
                    f"(exceeds Monad's {MONAD_MAX_RUNTIME_BYTES:,} B limit)."
                )

    if not sizes:
        errors.append("No deployable compiled contracts found under `out/` for `src/`.")
    return errors, advisories, sizes


def selftest() -> None:
    # 1. NUL-delimited Git paths preserve UTF-8 filenames without C-quoting.
    assert parse_nul_paths("résultats.json\x00src/A.sol\x00".encode("utf-8")) == [
        "résultats.json",
        "src/A.sol",
    ]

    # 2. String literal containing "ecrecover(" must NOT trigger AST scan.
    safe_ast = {
        "nodeType": "SourceUnit",
        "nodes": [{"nodeType": "Literal", "kind": "string", "value": "no ecrecover( here"}],
    }
    assert not scan_ast("Safe.sol", safe_ast)

    # 3. Real ecrecover Identifier, .delegatecall, and Yul staticcall to 0x08 MUST trigger.
    assert scan_ast("Bad1.sol", {"nodeType": "Identifier", "name": "ecrecover"})
    assert scan_ast("Bad2.sol", {"nodeType": "MemberAccess", "memberName": "delegatecall"})
    assert scan_ast(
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

    # 4. Transitive Poseidon import caught via metadata.sources.
    assert scan_metadata_sources("Bad4", {"lib/poseidon/Poseidon2.sol": {}})
    assert not scan_metadata_sources("Good", {"lib/solady/src/utils/LibSort.sol": {}})
    # 5. Size budgets: per file, per area, per example, and the whole-repo backstop.
    assert not check_budgets([("src/A.sol", 100 * KIB), ("examples/x/a.sol", 10 * KIB)])[0]
    assert check_budgets([("docs/big.json", MAX_FILE_BYTES + 1)])[0]
    assert check_budgets([(f"src/F{i}.sol", 200 * KIB) for i in range(3)])[0]
    assert check_budgets([("examples/x/a.json", 200 * KIB), ("examples/x/b.json", 100 * KIB)])[0]
    assert not check_budgets([("examples/x/a.json", 200 * KIB), ("examples/y/b.json", 100 * KIB)])[0]
    assert check_budgets([(f"docs/f{i}", 200 * KIB) for i in range(16)])[0]
    print("PASS  check_repo selftest")


def main() -> None:
    ap = argparse.ArgumentParser(description="Repository footprint, SPDX, Monad size gate, and advisory AST scan.")
    ap.add_argument("--selftest", action="store_true", help="Run internal self-tests.")
    ap.add_argument("--summary-md", help="Optional path to append a Markdown summary.")
    args = ap.parse_args()

    if args.selftest:
        selftest()

    tracked = git_tracked_files(ROOT)
    pkg_errs, total_bytes = check_package_footprint(ROOT, tracked)
    spdx_errs = check_spdx(ROOT, tracked)
    comp_errs, advisories, sizes = check_compiled_src(ROOT)
    errors = pkg_errs + spdx_errs + comp_errs

    for note in advisories:
        print(f"ADVISORY  {note}")

    if errors:
        for e in errors:
            print(f"FAIL  {e}", file=sys.stderr)
        sys.exit(1)

    print(
        f"PASS  package footprint ({total_bytes / 1024:.1f} KiB / {MAX_PACKAGE_BYTES // 1024} KiB), "
        f"SPDX, Monad 128 KiB size gate ({len(advisories)} advisory AST/dep findings)"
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
    if advisories:
        lines.extend(["", "### Advisory AST / Dependency Review Notes", ""])
        lines.extend(f"- {note}" for note in advisories)
    summary_path = args.summary_md or os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n\n")


if __name__ == "__main__":
    main()
