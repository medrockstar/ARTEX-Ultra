#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Self-checks for consensus (A3). No network, no DB:

    python3 benchmark/consensus_test.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from consensus import consensus, finding_key  # noqa: E402


def rec(scenario, success, *finding_names):
    return {"scenario": scenario, "success": success,
            "matched_findings": [{"vulnclass": "vc", "name": n, "evidence": "poc"} for n in finding_names]}


def test_finding_key_is_case_insensitive():
    assert finding_key({"vulnclass": "SQLi", "name": "Login  "}) == finding_key({"vulnclass": "sqli", "name": "login"})


def test_stable_vs_flaky_by_agreement():
    runs = [rec("s", True, "a", "b"), rec("s", True, "a"), rec("s", False, "a")]
    r = consensus(runs, threshold=0.5)["s"]
    assert r["runs"] == 3 and r["successes"] == 2
    stable = {tuple(e["key"]) for e in r["stable"]}
    flaky = {tuple(e["key"]) for e in r["flaky"]}
    assert ("vc", "a") in stable   # 3/3
    assert ("vc", "b") in flaky    # 1/3 < 0.5


def test_threshold_boundary_inclusive():
    runs = [rec("s", True, "x"), rec("s", False)]  # x in 1/2 = 0.5
    r = consensus(runs, threshold=0.5)["s"]
    assert any(tuple(e["key"]) == ("vc", "x") for e in r["stable"]), "0.5 >= 0.5 must be stable"


def test_empty_is_safe():
    assert consensus([]) == {}


def main():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print("ok", t.__name__)
    print("\nALL PASS (%d)" % len(tests))
    return 0


if __name__ == "__main__":
    sys.exit(main())
