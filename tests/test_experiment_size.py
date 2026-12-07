"""Keep experiments small: sources, summaries and records, not every
transaction or build output. Only tracked files count, so ignored output such
as results/raw/ does not (see experiments/README.md#size-limits)."""

import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILE_LIMIT_BYTES = 250_000
EXPERIMENT_LIMIT_BYTES = 1_000_000


def tracked_sizes(root: str) -> dict[str, int]:
    """Size on disk of each tracked file under experiments/, by path relative to root."""
    out = subprocess.run(["git", "-C", root, "ls-files", "-z", "--", "experiments"],
                         check=True, capture_output=True).stdout.decode()
    paths = [p for p in out.split("\0") if p]
    return {p: os.path.getsize(os.path.join(root, p))
            for p in paths if os.path.isfile(os.path.join(root, p))}


def over_limits(sizes: dict[str, int]) -> list[str]:
    """One message per file over FILE_LIMIT_BYTES and per experiment folder over EXPERIMENT_LIMIT_BYTES."""
    problems = [f"{p}: {n:,} bytes, limit {FILE_LIMIT_BYTES:,}"
                for p, n in sorted(sizes.items()) if n > FILE_LIMIT_BYTES]
    folders: dict[str, int] = {}
    for p, n in sizes.items():
        parts = p.split("/")
        if len(parts) > 2:
            folders[parts[1]] = folders.get(parts[1], 0) + n
    problems += [f"experiments/{d}/: {n:,} bytes in all, limit {EXPERIMENT_LIMIT_BYTES:,}"
                 for d, n in sorted(folders.items()) if n > EXPERIMENT_LIMIT_BYTES]
    return problems


class ExperimentSizeTest(unittest.TestCase):
    def test_limits_catch_large_files_and_folders(self):
        sizes = {f"experiments/02-x/results/{i}.json": 193_000 for i in range(6)}
        sizes["experiments/03-y/results/layout.json"] = 320_000
        sizes["experiments/04-z/src/lib.rs"] = 50_000
        sizes["experiments/README.md"] = 2_000_000  # not in an experiment folder, but still one file
        problems = over_limits(sizes)
        self.assertEqual(len(problems), 3, problems)
        self.assertTrue(any(p.startswith("experiments/02-x/:") for p in problems))
        self.assertTrue(any(p.startswith("experiments/03-y/results/layout.json:") for p in problems))
        self.assertTrue(any(p.startswith("experiments/README.md:") for p in problems))

    def test_tracked_experiments_within_limits(self):
        if shutil.which("git") is None or not os.path.exists(os.path.join(ROOT, ".git")):
            self.skipTest("needs a git checkout")
        problems = over_limits(tracked_sizes(ROOT))
        if problems:
            self.fail("experiments over the size limits:\n  " + "\n  ".join(problems) +
                      "\nCommit compact summaries, write per-transaction output to results/raw/, "
                      "and leave out build output (experiments/README.md#what-stays-out).")
