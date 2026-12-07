"""Unit tests for the harness's pure functions. The chain-facing parts are
covered by harness/selftest.py, which needs anvil."""

import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "harness"))

import compare  # noqa: E402
import evm  # noqa: E402
import measure_prover  # noqa: E402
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

    def test_mutation_check_not_run_disqualifies(self):
        for value in (None, "0/0"):
            rec = copy.deepcopy(GOOD)
            rec["monad"]["mutations"] = value
            self.assertEqual(results.validate(rec), [])
            self.assertEqual(results.qualification(rec), (False, ["mutation check not run"]))

    def test_noncanonical_check_not_run_disqualifies(self):
        for value in (None, "0/0"):
            rec = copy.deepcopy(GOOD)
            rec["monad"]["noncanonical"] = value
            self.assertEqual(results.validate(rec), [])
            self.assertEqual(results.qualification(rec), (False, ["non-canonical check not run"]))

    def test_runtime_not_measured_disqualifies(self):
        rec = copy.deepcopy(GOOD)
        rec["monad"]["runtime_bytes"] = None
        self.assertEqual(results.validate(rec), [])
        self.assertEqual(results.qualification(rec), (False, ["runtime size not measured"]))

    def test_runtime_over_code_limit_disqualifies(self):
        rec = copy.deepcopy(GOOD)
        rec["monad"]["runtime_bytes"] = 128 * 1024
        self.assertEqual(results.qualification(rec), (True, []))
        rec["monad"]["runtime_bytes"] = 128 * 1024 + 1
        self.assertEqual(results.qualification(rec), (False, ["runtime exceeds Monad's 128 KiB code limit"]))

    def test_too_few_proofs_disqualify(self):
        for value in (None, 19):
            rec = copy.deepcopy(GOOD)
            rec["monad"]["proofs_measured"] = value
            self.assertEqual(results.qualification(rec), (False, ["fewer than 20 proofs measured"]))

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
        self.assertIn("| yes |", table)


if __name__ == "__main__":
    unittest.main()
