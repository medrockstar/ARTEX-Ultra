#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Self-checks for regression (A10). No network, no DB:

    python3 benchmark/regression_test.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from regression import compare  # noqa: E402


def rec(scenario, success, *names):
    return {"scenario": scenario, "success": success,
            "matched_findings": [{"vulnclass": "vc", "name": n, "evidence": "poc"} for n in names]}


def test_success_rate_drop_is_regression():
    base = [rec("s", True, "a"), rec("s", True, "a")]       # 100%
    cur = [rec("s", False), rec("s", False)]                # 0%
    diff = compare(base, cur)
    assert any(r["kind"] == "success_rate_drop" for r in diff["regressions"]), diff


def test_lost_stable_finding_is_regression():
    base = [rec("s", True, "a")]
    cur = [rec("s", True, "b")]  # same success, different finding
    diff = compare(base, cur)
    assert any(r["kind"] == "finding_lost" and r["detail"] == "a" for r in diff["regressions"]), diff
    assert any(i["kind"] == "finding_gained" and i["detail"] == "b" for i in diff["improvements"]), diff


def test_missing_scenario_is_regression():
    diff = compare([rec("s", True, "a")], [rec("other", True, "a")])
    assert any(r["kind"] == "scenario_missing" for r in diff["regressions"]), diff


def test_no_change_is_clean():
    base = [rec("s", True, "a")]
    cur = [rec("s", True, "a")]
    diff = compare(base, cur)
    assert diff["regressions"] == [], diff


def main():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print("ok", t.__name__)
    print("\nALL PASS (%d)" % len(tests))
    return 0


if __name__ == "__main__":
    sys.exit(main())
