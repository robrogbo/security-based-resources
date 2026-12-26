import random
import unittest

import _path  # noqa: F401
import covesec


class VerifierFaultTests(unittest.TestCase):
    """The three stages must each be necessary (python reference backend; z3 is used automatically if installed)."""

    @classmethod
    def setUpClass(cls):
        cls.data = covesec.make_dataset(300, 11, "mixed")

    def rejected(self, fault, stages):
        rng, n, rej = random.Random(5), 0, 0
        for kind, log, gt in self.data:
            if fault == "threshold_tamper" and kind not in ("rate_admin", "boundary_above"):
                continue
            pkg = covesec.FAULTS[fault](log, rng)
            if fault in ("wrong_conclusion", "wrong_rule") or pkg != covesec.build_package(log):
                n += 1
                rej += not covesec.verify(pkg, log, stages=stages)[0]
        self.assertGreater(n, 10)
        return rej / n

    def test_derivation_alone_catches_wrong_conclusion_and_wrong_rule(self):
        self.assertEqual(self.rejected("wrong_conclusion", (3,)), 1.0)
        self.assertEqual(self.rejected("wrong_rule", (3,)), 1.0)

    def test_derivation_alone_misses_consistent_hallucinated_facts_and_tampered_thresholds(self):
        self.assertEqual(self.rejected("fact_flip", (3,)), 0.0)
        self.assertEqual(self.rejected("threshold_tamper", (3,)), 0.0)

    def test_all_stages_catch_every_fault(self):
        for fault in covesec.FAULTS:
            self.assertEqual(self.rejected(fault, (1, 2, 3)), 1.0, fault)

    def test_clean_packages_are_certified_or_explicit_abstentions(self):
        for kind, log, gt in self.data:
            ok, status = covesec.verify(covesec.build_package(log), log)
            self.assertTrue(ok)
            self.assertIn(status, ("certified", "no_proof_abstain"))


if __name__ == "__main__":
    unittest.main()
