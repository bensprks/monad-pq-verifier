"""Experiment 11: the coding bounds behind the paper analysis reproduce Plonky3's own numbers, and
the committed summaries are consistent with them.

Plonky3's figures below are from its hiding base-case report at commit 0d80373 (Goldilocks
cubic, 2^16 coefficients, initial rate 1/4, 128-bit profile, ell_zk 3, mask rate 1/32), in the
raw sweep. results/plonky3.json keeps the product of lists, rounded.
"""

import math
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXP = os.path.join(ROOT, "experiments", "11-hiding-whir")
sys.path.insert(0, os.path.join(EXP, "scripts"))

import analyse  # noqa: E402
import bounds  # noqa: E402


class CodingBounds(unittest.TestCase):
    def test_lists_match_plonky3_at_the_dyadic_envelope(self):
        # Sumcheck mask group: RS[2048, 3 + 55], 4 masks, paired with their fresh masks.
        self.assertAlmostEqual(bounds.interleaved_list_bits(bounds.rate(58, 2048, True), 8), 31.358101707440845, places=9)
        # Code-switch mask: RS[8192, 116 + 55], one mask and its fresh mask.
        self.assertAlmostEqual(bounds.interleaved_list_bits(bounds.rate(171, 8192, True), 2), 16.643856189774723, places=9)
        # Base-case source: RS[4096, 16 + 37], old and fresh.
        self.assertAlmostEqual(bounds.interleaved_list_bits(bounds.rate(53, 4096, True), 2), 18.643856189774723, places=9)

    def test_product_list_is_one_factor_per_mask_group(self):
        # Plonky3 multiplies one list per group: source, three sumcheck groups, two switch masks.
        product = 18.643856189774723 + 3 * 31.358101707440845 + 16.643856189774723 + 16.643856189774723
        self.assertAlmostEqual(product, 146.0058736916467, places=9)

    def test_lemma_3_13_does_not_grow_with_width(self):
        rho = bounds.rate(171, 8192, True)
        self.assertEqual(bounds.interleaved_list_bits(rho, 28), bounds.interleaved_list_bits(rho, 1000))

    def test_mca_matches_plonky3(self):
        # Plonky3: prox_gaps_error at the envelope minus log2(width), width 4.
        bits = 191 - bounds.mca_count_bits(58, 2048, True) - math.log2(4)
        self.assertAlmostEqual(bits, 161.3852901558848, places=9)

    def test_siblings(self):
        self.assertAlmostEqual(analyse.siblings(1, 1), 1.0)
        self.assertAlmostEqual(analyse.siblings(12, 1), 12.0)
        self.assertLess(analyse.siblings(11, 55), 55 * 11)


class Summaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plonky3 = analyse.read_summary(os.path.join(EXP, "results", "plonky3.json"))
        cls.paper = analyse.read_summary(os.path.join(EXP, "results", "paper.json"))

    def test_plonky3_rows(self):
        self.assertTrue(self.plonky3)
        for r in self.plonky3:
            self.assertGreater(r["hiding_calldata"], r["plain_calldata"])
            # No bound exists for Plonky3's earlier hiding rounds.
            self.assertEqual(r["earlier_rounds"], "Unavailable")

    def test_mask_tree_model_tracks_measured_openings(self):
        # paper_size models mask openings with analyse.trees; each proof's pruning is random.
        for r in self.plonky3:
            self.assertLess(abs(r["mask_openings_model_bytes"] / r["mask_openings_bytes"] - 1), 0.04)

    def test_product_list_does_not_depend_on_ell_zk(self):
        rows = [r for r in self.plonky3 if (r["field"], r["k"], r["lir"], r["profile"], r["mask_lir"]) == ("gl3", 16, 2, 128, 5)]
        self.assertEqual(sorted(r["ell_zk"] for r in rows), [3, 4, 16])
        for r in rows:
            self.assertEqual(r["base_list_bits"], 146.0)

    def test_one_mask_code_covers_every_source(self):
        self.assertTrue(self.paper)
        for r in self.paper:
            message, randomness, domain = r["mask_code"]
            self.assertGreaterEqual(randomness, r["mask_queries"])
            self.assertGreaterEqual(domain, (message + randomness) * 2)

    def test_headline_bounds(self):
        best = {}
        for r in self.paper:
            key = (r["field"], r["profile"])
            best[key] = max(best.get(key, 0), r["retuned_bits"])
        # KoalaBear^5 cannot reach 128 bits under Theorem 10.2; the larger fields can.
        self.assertLess(best[("kb5", 128)], 128)
        for f in ("kb6", "gl3", "p191", "kb8"):
            self.assertGreaterEqual(best[(f, 128)], 128)
            self.assertGreaterEqual(best[(f, 100)], 100)


if __name__ == "__main__":
    unittest.main()
