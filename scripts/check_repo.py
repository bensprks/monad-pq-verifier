#!/usr/bin/env python3
"""Deterministic repository, packaging, and cryptographic-hygiene guardrails.

Enforces structural and post-quantum verifier invariants in CI so recurring
mistakes are caught automatically with actionable error messages:
  1. Top-level directory/file allowlist (keeps `forge install` clean).
  2. Max tracked file size (blocks large raw JSON/experiment dumps on `main`).
  3. MIT SPDX headers on all Solidity files in `src/` and `test/`.
  4. Static cryptographic-hygiene rules on `src/` (no ECC/pairing precompiles,
     no forbidden curve/Poseidon imports, no `DELEGATECALL`).
  5. Optional compiled runtime bytecode size checks against Monad's 128 KiB cap.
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

ALLOWED_TOP_DIRS = {
    ".github",
    "docs",
    "lib",
    "prover",
    "scripts",
    "src",
    "test",
}

ALLOWED_TOP_FILES = {
    ".gitignore",
    ".gitmodules",
    "AGENTS.md",
    "LICENSE",
    "README.md",
    "foundry.lock",
    "foundry.toml",
    "remappings.txt",
}

MAX_FILE_BYTES = 100 * 1024  # 100 KiB outside lib/ and lockfiles
MONAD_MAX_RUNTIME_BYTES = 128 * 1024  # 128 KiB Monad contract code limit
ETH_REF_RUNTIME_BYTES = 24 * 1024

# Patterns checked on comment-stripped Solidity code inside `src/`.
FORBIDDEN_SRC_PATTERNS = [
    (
        re.compile(r"\becrecover\s*\("),
        "ecrecover() is forbidden in src/ (elliptic-curve dependency).",
    ),
    (
        re.compile(r"\bdelegatecall\s*\("),
        "delegatecall() is forbidden in src/ (keep verifier monolithic to avoid 10,100-gas cold calls).",
    ),
    (
        re.compile(
            r"\bstaticcall\s*\(\s*[^,]+,\s*(?:0x0*[678]|0x0*[bBcCdDeEfF]|0x1[01]|[678]|1[1-7])\b"
        ),
        "ECC/pairing precompile staticcall (BN254 0x06-0x08 or BLS12-381 0x0b-0x11) is forbidden in src/.",
    ),
    (
        re.compile(r"^\s*import\b.*(?:bn254|bn256|bls12|poseidon)", re.IGNORECASE | re.MULTILINE),
        "Importing BN254/BN256, BLS12-381, or Poseidon into src/ is forbidden.",
    ),
]


def strip_solidity_comments(code: str) -> str:
    """Removes `//` and `/* ... */` comments while preserving line structure."""
    out: list[str] = []
    i, n = 0, len(code)
    in_str: str | None = None
    while i < n:
        ch = code[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(code[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
        elif ch in ('"', "'"):
            in_str = ch
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and code[i + 1] == "/":
            while i < n and code[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and code[i + 1] == "*":
            i += 2
            while i + 1 < n and not (code[i] == "*" and code[i + 1] == "/"):
                if code[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def git_tracked_files(root: Path) -> list[str]:
    out = subprocess.check_output(["git", "ls-files"], cwd=root, text=True)
    return [line for line in out.splitlines() if line]


def check_layout_and_sizes(root: Path, tracked: list[str]) -> list[str]:
    errors: list[str] = []
    seen_top: set[str] = set()
    for rel in tracked:
        parts = rel.split("/")
        top = parts[0]
        if top not in seen_top:
            seen_top.add(top)
            if len(parts) > 1:
                if top not in ALLOWED_TOP_DIRS:
                    errors.append(
                        f"Disallowed top-level directory `{top}/` on main. "
                        f"Allowed: {sorted(ALLOWED_TOP_DIRS)}. "
                        "Keep heavy experiments/sweeps in the `research-archive` tag/branch so `forge install` stays clean."
                    )
            else:
                if top not in ALLOWED_TOP_FILES:
                    errors.append(
                        f"Disallowed top-level file `{top}`. Allowed: {sorted(ALLOWED_TOP_FILES)}."
                    )

        if top == "lib" or rel.endswith(".lock"):
            continue
        p = root / rel
        if p.is_file():
            sz = p.stat().st_size
            if sz > MAX_FILE_BYTES:
                errors.append(
                    f"Tracked file `{rel}` is {sz:,} B (limit {MAX_FILE_BYTES:,} B). "
                    "Keep fixtures compact and archive large sweep outputs outside `main`."
                )
    return errors


def check_solidity_hygiene(root: Path, tracked: list[str]) -> list[str]:
    errors: list[str] = []
    for rel in tracked:
        if not rel.endswith(".sol"):
            continue
        if not (rel.startswith("src/") or rel.startswith("test/")):
            continue
        p = root / rel
        if not p.is_file():
            continue
        text = p.read_text(encoding="utf-8")
        first_line = text.splitlines()[0].strip() if text else ""
        if first_line != "// SPDX-License-Identifier: MIT":
            errors.append(
                f"`{rel}` line 1 must be `// SPDX-License-Identifier: MIT` (got `{first_line}`)."
            )
        if rel.startswith("src/"):
            stripped = strip_solidity_comments(text)
            for pattern, msg in FORBIDDEN_SRC_PATTERNS:
                m = pattern.search(stripped)
                if m:
                    line_no = stripped.count("\n", 0, m.start()) + 1
                    errors.append(f"`{rel}:{line_no}`: {msg}")
    return errors


def check_contract_sizes(root: Path) -> tuple[list[str], list[tuple[str, int, int]]]:
    errors: list[str] = []
    sizes: list[tuple[str, int, int]] = []
    out_dir = root / "out"
    if not out_dir.is_dir():
        return ["`out/` directory missing; run `forge build` before `--check-sizes`."], sizes

    for sol in sorted((root / "src").rglob("*.sol")):
        art_dir = out_dir / sol.name
        if not art_dir.is_dir():
            continue
        for art_path in sorted(art_dir.glob("*.json")):
            art = json.loads(art_path.read_text(encoding="utf-8"))
            dep = art.get("deployedBytecode", {}).get("object", "")
            init = art.get("bytecode", {}).get("object", "")
            rt_bytes = len(dep[2:]) // 2 if dep.startswith("0x") else 0
            init_bytes = len(init[2:]) // 2 if init.startswith("0x") else 0
            if rt_bytes <= 32:
                continue  # interface or internal-only library stub
            name = art_path.stem
            sizes.append((name, rt_bytes, init_bytes))
            if rt_bytes > MONAD_MAX_RUNTIME_BYTES:
                errors.append(
                    f"Contract `{name}` runtime bytecode is {rt_bytes:,} B "
                    f"(exceeds Monad's {MONAD_MAX_RUNTIME_BYTES:,} B limit)."
                )
    if not sizes:
        errors.append("No compiled contract artifacts found under `out/` for `src/`.")
    return errors, sizes


def selftest() -> None:
    good = """
    // SPDX-License-Identifier: MIT
    // No BN254, no ecrecover(), no delegatecall(), no staticcall(gas(), 0x08, ...)
    /* staticcall(gas(), 0x07, 0, 0, 0, 0) */
    import {KoalaBear5} from "../fields/KoalaBear5.sol";
    contract Ok { function f() external pure returns (uint256) { return 1; } }
    """
    stripped = strip_solidity_comments(good)
    for pat, msg in FORBIDDEN_SRC_PATTERNS:
        assert not pat.search(stripped), f"false positive: {msg}"

    bad_samples = [
        "contract A { function f(bytes32 h, uint8 v, bytes32 r, bytes32 s) external pure { ecrecover(h, v, r, s); } }",
        "contract B { function f(address a) external { assembly { pop(delegatecall(gas(), a, 0, 0, 0, 0)) } } }",
        "contract C { function f() external view { assembly { pop(staticcall(gas(), 0x08, 0, 0, 0, 0)) } } }",
        "contract D { function f() external view { assembly { pop(staticcall(gas(), 0x0b, 0, 0, 0, 0)) } } }",
        'import {BN254} from "lib/BN254.sol";',
    ]
    for sample in bad_samples:
        s = strip_solidity_comments(sample)
        assert any(pat.search(s) for pat, _ in FORBIDDEN_SRC_PATTERNS), f"missed bad sample: {sample}"
    print("PASS  check_repo selftest")


def main() -> None:
    ap = argparse.ArgumentParser(description="Repository & cryptographic hygiene guardrails.")
    ap.add_argument("--check-sizes", action="store_true", help="Verify compiled bytecode sizes under out/.")
    ap.add_argument("--selftest", action="store_true", help="Run internal linter self-tests.")
    ap.add_argument("--summary-md", help="Optional path to append a Markdown size summary.")
    args = ap.parse_args()

    if args.selftest:
        selftest()

    tracked = git_tracked_files(ROOT)
    errors = check_layout_and_sizes(ROOT, tracked) + check_solidity_hygiene(ROOT, tracked)
    sizes: list[tuple[str, int, int]] = []
    if args.check_sizes:
        sz_errs, sizes = check_contract_sizes(ROOT)
        errors.extend(sz_errs)

    if errors:
        for e in errors:
            print(f"FAIL  {e}", file=sys.stderr)
        sys.exit(1)

    print(f"PASS  repo layout, file sizes (<= {MAX_FILE_BYTES // 1024} KiB), SPDX, and src/ crypto hygiene")
    if sizes:
        lines = [
            "### Contract Bytecode Sizes",
            "",
            "| Contract | Runtime (B) | Initcode (B) | Monad 128 KiB Margin |",
            "|---|---:|---:|---:|",
        ]
        for name, rt, init in sizes:
            margin = MONAD_MAX_RUNTIME_BYTES - rt
            note = " (also <24 KiB)" if rt <= ETH_REF_RUNTIME_BYTES else ""
            print(f"PASS  {name}: runtime={rt:,} B{note}, initcode={init:,} B, Monad margin={margin:,} B")
            lines.append(f"| `{name}` | {rt:,} | {init:,} | {margin:,} B |")
        summary_path = args.summary_md or os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_path:
            with open(summary_path, "a", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n\n")


if __name__ == "__main__":
    main()
