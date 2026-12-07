"""Unit tests for experiment 02 (field kernels): the field definitions, the
Keccak reference and the proximity-gap bounds in reach.py. The on-chain
kernels themselves are checked against the same reference by measure.py,
which needs anvil and solc."""

import math
import os
import sys
import unittest

HERE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "experiments", "02-field-kernels")
sys.path.insert(0, HERE)

import fields  # noqa: E402
import keccak  # noqa: E402
import reach  # noqa: E402


class Bounds(unittest.TestCase):
    def test_dkt26_matches_plonky3(self):
        # Plonky3 @ 0d80373, security/src/proximity.rs tests: log2 of
        # 8 n (m + 1/2)^3 / (3 rho_minus) for (log_degree, log_inv_rate, m).
        for args, want in [((1, 1, 3), 10.837102265451657), ((2, 1, 3), 11.2521397647305),
                           ((20, 2, 3), 30.83710364131352), ((20, 2, 10), 35.59199114347699)]:
            self.assertAlmostEqual(reach.dkt26_plonky3(*args), want, places=9)

    def test_bcgm26_closed_form(self):
        # (m + 1/2)^7 n^2 / (3 rho^(3/2)) at n = 2^20, rho = 1/4, m = 3.
        n, rho, m = 2**20, 0.25, 3
        want = math.log2((m + 0.5) ** 7 * n * n / (3 * rho**1.5))
        self.assertAlmostEqual(reach.log2_count("bcgm26", 20, 2, 3), want, places=9)

    def test_order_of_bounds(self):
        # At every point of the grid the newer bounds are no larger.
        for ln in reach.LOG_N:
            for lir in reach.LOG_INV_RATE:
                for m in reach.MS:
                    a = reach.log2_count("bcgm26", ln, lir, m)
                    b = reach.log2_count("bchks25", ln, lir, m)
                    c = reach.log2_count("dkt26", ln, lir, m)
                    self.assertLess(b, a)
                    self.assertLess(c, a)


class Fields(unittest.TestCase):
    def test_selfcheck(self):
        fields.selfcheck(verbose=False)

    def test_p191(self):
        p = fields.p191()[0]
        self.assertEqual(p, 2**191 - 193 * 2**96 + 1)
        self.assertEqual(((p - 1) & -(p - 1)).bit_length() - 1, 96)
        self.assertLess(p, 2**191)

    def test_keccak(self):
        self.assertEqual(keccak.keccak256(b"abc").hex(),
                         "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")


if __name__ == "__main__":
    unittest.main()
