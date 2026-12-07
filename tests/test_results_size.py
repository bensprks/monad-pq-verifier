"""Keep committed experiment results small: summaries and records, not every
transaction. Raw output belongs in results/raw/, which git ignores, so only
tracked files are checked (see experiments/README.md)."""

import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIMIT_BYTES = 250_000


def tracked_results(root: str) -> list[str]:
    """Paths of tracked files under experiments/*/results/, relative to root."""
    out = subprocess.run(["git", "-C", root, "ls-files", "-z", "--", "experiments"],
                         check=True, capture_output=True).stdout.decode()
    paths = [p for p in out.split("\0") if p]
    return [p for p in paths if len(p.split("/")) > 3 and p.split("/")[2] == "results"]


class ResultsSizeTest(unittest.TestCase):
    def test_tracked_results_are_small(self):
        if shutil.which("git") is None or not os.path.exists(os.path.join(ROOT, ".git")):
            self.skipTest("needs a git checkout")
        sizes = {p: os.path.getsize(os.path.join(ROOT, p))
                 for p in tracked_results(ROOT) if os.path.isfile(os.path.join(ROOT, p))}
        big = sorted((p, n) for p, n in sizes.items() if n > LIMIT_BYTES)
        if big:
            self.fail("tracked results over %s bytes: %s. Commit a compact summary and write "
                      "per-transaction output to results/raw/ instead."
                      % (f"{LIMIT_BYTES:,}", ", ".join(f"{p} ({n:,} B)" for p, n in big)))
