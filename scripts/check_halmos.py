"""Run every symbolic harness, failing on skipped checks, stuck paths and incomplete loops."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def main():
    expected = {name for path in Path("test").glob("*.halmos.t.sol")
                for name in re.findall(r"function\s+(check_\w+)\(", path.read_text())}
    if not expected:
        raise SystemExit("No symbolic checks found")
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "results.json"
        subprocess.run(["halmos", "--solver-threads", "1", "--contract", ".*SymbolicTest$", "--json-output", str(report),
                        *sys.argv[1:]], check=True)
        suites = json.loads(report.read_text())["test_results"]
    seen = set()
    for results in suites.values():
        for r in results:
            name = r["name"].split("(")[0]
            total, success, blocked = r["num_paths"]
            if (name in seen or r["exitcode"] or r["num_bounded_loops"] != 0
                    or blocked or success < 1 or total < success):
                raise SystemExit(f"Incomplete check: {r}")
            seen.add(name)
    if seen != expected:
        raise SystemExit(f"Symbolic check mismatch: {seen ^ expected}")
    print(f"Verified {len(seen)} symbolic checks with no blocked paths or loop cutoffs")


if __name__ == "__main__":
    main()
