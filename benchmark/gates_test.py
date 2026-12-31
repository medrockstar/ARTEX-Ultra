#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests for gates.evaluate_gates (pure, no I/O)."""

import unittest

from gates import evaluate_gates


def _gate(gates, name):
    return next(g for g in gates if g["name"] == name)


class TestGates(unittest.TestCase):
    def _report(self, success_rate=1.0, flaky=0, stable=1):
        return {
            "scen-a": {
                "runs": 3,
                "successes": 3,
                "success_rate": success_rate,
                "stable": [{"name": "f%d" % i} for i in range(stable)],
                "flaky": [{"name": "x%d" % i} for i in range(flaky)],
            }
        }

    def test_all_pass(self):
        gates = evaluate_gates(self._report(), min_success=0.5, max_flaky=0, min_scenarios=1)
        self.assertTrue(all(g["ok"] for g in gates))

    def test_success_rate_fails(self):
        gates = evaluate_gates(self._report(success_rate=0.2), min_success=0.5)
        self.assertFalse(_gate(gates, "success_rate")["ok"])

    def test_flaky_fails(self):
        gates = evaluate_gates(self._report(flaky=2), max_flaky=0)
        self.assertFalse(_gate(gates, "flaky_findings")["ok"])
        # tolerating 2 flaky passes it again
        gates = evaluate_gates(self._report(flaky=2), max_flaky=2)
        self.assertTrue(_gate(gates, "flaky_findings")["ok"])

    def test_requires_stable(self):
        gates = evaluate_gates(self._report(stable=0), require_stable=True)
        self.assertFalse(_gate(gates, "stable_finding_each_scenario")["ok"])
        gates = evaluate_gates(self._report(stable=0), require_stable=False)
        self.assertFalse(any(g["name"] == "stable_finding_each_scenario" for g in gates))

    def test_min_scenarios(self):
        gates = evaluate_gates(self._report(), min_scenarios=3)
        self.assertFalse(_gate(gates, "scenarios_covered")["ok"])

    def test_empty_report(self):
        gates = evaluate_gates({}, min_scenarios=1)
        self.assertFalse(_gate(gates, "scenarios_covered")["ok"])
        # with no scenarios, success/flaky/stable gates are vacuously ok
        self.assertTrue(_gate(gates, "success_rate")["ok"])


if __name__ == "__main__":
    unittest.main()
