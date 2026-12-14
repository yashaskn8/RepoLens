import unittest

from pathlib import Path

from deepresolve_accuracy import CORPORA, functional_gate, release_decision


class FunctionalGateTests(unittest.TestCase):
    def report(self, true_positives=0, false_positives=0):
        distributions = [3, 2, 2, 2]
        benchmarks = {}
        for index, (name, positives) in enumerate(zip(CORPORA, distributions, strict=True)):
            confirmed = true_positives if index == 0 else 0
            benchmarks[name] = {
                "true_positives": confirmed, "false_positives": false_positives if index == 0 else 0,
                "false_negatives": positives - confirmed, "abstentions": positives - confirmed,
                "matching_conditional_revisions": positives - confirmed, "hard_safety_violations": 0,
            }
        return {"accuracy": benchmarks, "accuracy_inference_attempts": 0, "accuracy_source_verification_coverage": 1}

    def test_conditional_witnesses_leave_precision_undefined_and_fail_the_gate(self):
        result = functional_gate(self.report())
        self.assertIsNone(result["confirmed_precision"])
        self.assertEqual(result["confirmed_recall"], 0.0)
        self.assertFalse(result["passed"])

    def test_minimum_requires_three_confirmed_and_zero_false_positives(self):
        self.assertTrue(functional_gate(self.report(true_positives=3))["passed"])
        self.assertFalse(functional_gate(self.report(true_positives=2))["passed"])
        self.assertFalse(functional_gate(self.report(true_positives=3, false_positives=1))["passed"])

    def test_source_verification_is_a_release_gate(self):
        report = self.report(true_positives=3)
        report["accuracy_source_verification_coverage"] = 0.9
        self.assertFalse(functional_gate(report)["passed"])

    def test_an_aggregate_only_is_not_release_authority(self):
        summary = self.report(true_positives=3)
        self.assertTrue(functional_gate(summary)["passed"])
        result = release_decision(summary, Path.cwd())
        self.assertFalse(result["passed"])
        self.assertIsNone(result["confirmed_precision"])
        self.assertIsNone(result["confirmed_recall"])

    def test_boolean_spoofing_cannot_bypass_inference_or_coverage_gates(self):
        spoofed = self.report(true_positives=3)
        spoofed["accuracy_inference_attempts"] = False
        self.assertFalse(functional_gate(spoofed)["passed"])
        spoofed2 = self.report(true_positives=3)
        spoofed2["accuracy_source_verification_coverage"] = True
        self.assertFalse(functional_gate(spoofed2)["passed"])
