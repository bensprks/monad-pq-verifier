"""Unit tests for the harness's pure functions. The chain-facing parts are
covered by harness/selftest.py, which needs anvil."""

import copy
import io
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HARNESS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "harness")
sys.path.insert(0, HARNESS)

import compare  # noqa: E402
import evm  # noqa: E402
import measure_prover  # noqa: E402
import quiet  # noqa: E402
import results  # noqa: E402

GOOD = {
    "schema": results.SCHEMA_ID,
    "kind": "candidate",
    "experiment": "e99-example",
    "candidate": "whir-kb5",
    "workload": "keccak-x16",
    "status": "measured",
    "zk": "zk",
    "security": {
        "profile": "128",
        "classical_bits_proven": 128,
        "quantum_bits": 64,
        "quantum_model": "QROM, generic bound",
        "conjectures": [],
        "assumptions": ["Keccak-256 modelled as a random oracle"],
    },
    "monad": {
        "proof_bytes": 70_000,
        "calldata_bytes": 70_100,
        "gas_used": 5_000_000,
        "charged_gas": 5_000_000,
        "execution_gas": 3_800_000,
        "runtime_bytes": 40_000,
        "deploy_gas": 9_000_000,
        "gas_spread": 0,
        "proofs_measured": 20,
        "mutations": "32/32",
        "noncanonical": "40/40",
    },
    "prover": [{"env": "native-4t", "time_ms_median": 850.0, "peak_rss_bytes": 600 * 2**20}],
    "sources": [],
    "_path": "experiments/e99-example/results/x.result.json",
}


class CalldataTest(unittest.TestCase):
    def test_floor_and_standard(self):
        s = evm.calldata_stats(bytes([0, 0, 1, 2]))
        self.assertEqual((s["zero_bytes"], s["nonzero_bytes"], s["tokens"]), (2, 2, 10))
        self.assertEqual(s["standard_intrinsic_gas"], 21_000 + 2 * 4 + 2 * 16)
        self.assertEqual(s["floor_gas"], 21_000 + 2 * 10 + 2 * 40)

    def test_initcode_prologue_points_at_runtime(self):
        runtime = bytes(range(1, 200))
        init = evm.runtime_to_initcode(runtime)
        self.assertEqual(init[15:], runtime)
        self.assertEqual(init[5], 15)  # CODECOPY offset
        self.assertEqual(int.from_bytes(init[1:3], "big"), len(runtime))

    def test_initcode_rejects_oversized_runtime(self):
        with self.assertRaises(ValueError):
            evm.runtime_to_initcode(bytes(0x10000))

    def test_noncanonical_adds_modulus_and_skips_overflow(self):
        p = 97
        data = (5).to_bytes(4, "big") + (2**32 - 10).to_bytes(4, "big")
        layout = [{"offset": 0, "size": 4, "modulus": p}, {"offset": 4, "size": 4, "modulus": hex(p)}]
        out = list(evm.noncanonical_mutations(data, layout))
        self.assertEqual(len(out), 1)  # the second element would overflow 4 bytes
        self.assertEqual(int.from_bytes(out[0][:4], "big"), 5 + p)
        self.assertEqual(out[0][4:], data[4:])
        self.assertEqual(len(list(evm.noncanonical_mutations(data, layout * 3, limit=2))), 2)

    def test_mutations_skip_selector_and_change_one_byte(self):
        data = bytes(range(64))
        for m in evm.mutations(data, 50):
            diff = [i for i in range(64) if m[i] != data[i]]
            self.assertEqual(len(diff), 1)
            self.assertGreaterEqual(diff[0], 4)


class StatsTest(unittest.TestCase):
    def test_percentile_nearest_rank(self):
        self.assertEqual(measure_prover.percentile([5, 1, 3, 2, 4], 0.95), 5)
        self.assertEqual(measure_prover.percentile(list(range(1, 101)), 0.95), 95)
        self.assertEqual(measure_prover.percentile([7], 0.95), 7)

    def test_median(self):
        self.assertEqual(measure_prover.median([3, 1, 2]), 2)
        self.assertEqual(measure_prover.median([4, 1, 2, 3]), 2.5)


class RecordTest(unittest.TestCase):
    def test_good_record_validates_and_qualifies(self):
        self.assertEqual(results.validate(GOOD), [])
        self.assertEqual(results.qualification(GOOD), (True, []))

    def test_conjecture_disqualifies(self):
        rec = copy.deepcopy(GOOD)
        rec["security"]["conjectures"] = ["RS proximity gaps up to capacity"]
        ok, why = results.qualification(rec)
        self.assertFalse(ok)
        self.assertIn("relies on a conjecture", why)

    def test_low_soundness_and_missing_quantum_disqualify(self):
        rec = copy.deepcopy(GOOD)
        rec["security"]["classical_bits_proven"] = 96
        rec["security"]["quantum_bits"] = None
        ok, why = results.qualification(rec)
        self.assertFalse(ok)
        self.assertEqual(len(why), 2)

    def test_accepting_bad_proofs_disqualifies(self):
        rec = copy.deepcopy(GOOD)
        rec["monad"]["mutations"] = "31/32"
        rec["monad"]["noncanonical"] = "39/40"
        ok, why = results.qualification(rec)
        self.assertFalse(ok)
        self.assertIn("accepts a mutated proof", why)
        self.assertIn("accepts a non-canonical field element", why)

    def test_bad_ratio_rejected(self):
        rec = copy.deepcopy(GOOD)
        rec["monad"]["noncanonical"] = "41/40"
        self.assertEqual(len(results.validate(rec)), 1)

    def test_tx_cap_disqualifies(self):
        rec = copy.deepcopy(GOOD)
        rec["monad"]["charged_gas"] = 30_000_001
        self.assertFalse(results.qualification(rec)[0])

    def test_projected_numbers_never_qualify(self):
        rec = copy.deepcopy(GOOD)
        rec["status"] = "projected"
        self.assertFalse(results.qualification(rec)[0])

    def test_validation_catches_bad_fields(self):
        rec = copy.deepcopy(GOOD)
        rec["zk"] = "maybe"
        rec["security"]["quantum_model"] = ""
        rec["monad"]["gas_used"] = "5M"
        errs = results.validate(rec)
        self.assertEqual(len(errs), 3, errs)


class RenderTest(unittest.TestCase):
    def test_empty(self):
        self.assertIn("No candidate", compare.render([]))

    def test_row(self):
        table = compare.render([GOOD])
        self.assertIn("| whir-kb5 | keccak-x16 | 128 | 128 / 64 | zk | 70.0 KB | 5.00M | 0 (20 proofs) | 3.80M |", table)
        self.assertIn("native-4t: 850 ms, 600 MB", table)
        self.assertNotIn("busy machine", table)
        self.assertIn("| yes |", table)

    def test_busy_timing_is_marked(self):
        rec = copy.deepcopy(GOOD)
        rec["prover"][0].update(quiet=False, background_cores_max=3.5)
        self.assertEqual(results.validate(rec), [])
        self.assertIn("native-4t: 850 ms, 600 MB (busy machine)", compare.render([rec]))
        rec["prover"][0]["quiet"] = "no"
        self.assertEqual(len(results.validate(rec)), 1)


_LOCK_PROBE = """import sys
sys.path.insert(0, {harness!r})
import quiet
try:
    with quiet.lock("probe", timeout_s=0.5):
        print("got")
except TimeoutError:
    print("blocked")
"""


def _spin(seconds):
    t = time.perf_counter()
    while time.perf_counter() - t < seconds:
        pass


class QuietTest(unittest.TestCase):
    def test_background_subtracts_own_cpu(self):
        # 16 CPUs half busy for 10 s is 8 cores; the command itself used 6.
        self.assertAlmostEqual(quiet.background_cores(0.5, 16, 10.0, 60.0), 2.0)
        self.assertEqual(quiet.background_cores(0.1, 16, 10.0, 30.0), 0.0)
        self.assertIsNone(quiet.background_cores(None, 16, 1.0, 0.0))

    def test_busy_fraction_survives_counter_wraparound(self):
        mod = 2 ** 32
        before = {"busy": (mod - 10, 0, 0), "idle": (mod - 30,), "mod": mod}
        after = {"busy": (20, 0, 0), "idle": (60,), "mod": mod}
        self.assertAlmostEqual(quiet.busy_fraction(before, after), 30 / 120)

    def test_counters_advance_on_this_platform(self):
        before = quiet.snapshot()
        if before is None:
            self.skipTest("no system CPU counters here")
        _spin(0.3)
        frac = quiet.busy_fraction(before, quiet.snapshot())
        self.assertIsNotNone(frac)
        self.assertGreater(frac, 0)
        self.assertLessEqual(frac, 1)

    def test_window_counts_the_child_as_its_own_work(self):
        with quiet.Window() as w:
            subprocess.run([sys.executable, "-c", "import time\nt = time.perf_counter()\n"
                            "while time.perf_counter() - t < 0.5: pass"])
        self.assertGreater(w.result["own_cores"], 0.5)

    def test_lock_excludes_other_processes_but_not_its_children(self):
        probe = _LOCK_PROBE.format(harness=HARNESS)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "bench.lock")
            env = {k: v for k, v in os.environ.items() if k != quiet.HELD_ENV}
            env[quiet.LOCK_ENV] = path

            def run(extra=None):
                out = subprocess.run([sys.executable, "-c", probe], env=dict(env, **(extra or {})),
                                     capture_output=True, text=True)
                return out.stdout.strip()

            with quiet.lock("selftest", path=path):
                self.assertEqual(quiet.holder(path)["what"], "selftest")
                self.assertEqual(run(), "blocked")
                self.assertEqual(run({quiet.HELD_ENV: "1"}), "got")
            self.assertIsNone(quiet.holder(path))
            self.assertEqual(run(), "got")


def _run(bg):
    return {"wall_ms": 100.0, "peak_rss_bytes": 1, "own_cores": 1.0, "background_cores": bg, "stdout_tail": ""}


class TimedRunsTest(unittest.TestCase):
    QUIET = {"quiet": True, "waited_s": 0.0, "background_cores": 0.1}
    BUSY = {"quiet": False, "waited_s": 5.0, "background_cores": 9.0}

    def test_busy_repetition_is_retried(self):
        with mock.patch.object(quiet, "wait_quiet", return_value=self.QUIET), \
             mock.patch.object(measure_prover, "time_once", side_effect=[_run(0.2), _run(4.0), _run(0.3)]):
            t = measure_prover.timed_runs(["x"], 0, 2, 1.0, 10, 2, False, log=io.StringIO())
        self.assertTrue(t["quiet"])
        self.assertEqual(t["discarded_busy_runs"], 1)
        self.assertEqual([r["background_cores"] for r in t["runs"]], [0.2, 0.3])

    def test_still_busy_after_retries_is_flagged(self):
        with mock.patch.object(quiet, "wait_quiet", return_value=self.QUIET), \
             mock.patch.object(measure_prover, "time_once", side_effect=[_run(4.0), _run(5.0)]):
            t = measure_prover.timed_runs(["x"], 0, 1, 1.0, 10, 1, False, log=io.StringIO())
        self.assertFalse(t["quiet"])
        self.assertEqual(t["background_cores_max"], 5.0)

    def test_never_quiet_refuses_unless_allowed(self):
        with mock.patch.object(quiet, "wait_quiet", return_value=self.BUSY), \
             mock.patch.object(measure_prover, "time_once", side_effect=[_run(9.0)]):
            with self.assertRaises(SystemExit):
                measure_prover.timed_runs(["x"], 0, 1, 1.0, 10, 0, False, log=io.StringIO())
            t = measure_prover.timed_runs(["x"], 0, 1, 1.0, 10, 0, True, log=io.StringIO())
        self.assertFalse(t["quiet"])


if __name__ == "__main__":
    unittest.main()
