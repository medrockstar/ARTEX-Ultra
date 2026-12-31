#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ARTEX-Ultra — benchmark gates: a single go/no-go verdict over the results.

consensus.py (A3) tells you, per scenario, the success rate and which findings
reproduce; regression.py (A10) compares two result sets. This adds the missing
top layer: aggregate the consensus report into a short table of pass/fail GATES
and exit non-zero when a required one fails, so CI (or a human) gets one verdict
instead of reading per-scenario detail. Pure over the consensus report; it
launches nothing and spends nothing (operates on benchmark/results/*.json).

    python3 benchmark/gates.py                       # verdict over results/
    python3 benchmark/gates.py --min-success 0.6 --max-flaky 0 --min-scenarios 3
"""

import argparse
import sys
from pathlib import Path

from consensus import consensus, load_records

HERE = Path(__file__).resolve().parent
RESULTS_DIR = HERE / "results"


def evaluate_gates(report, min_success=0.5, max_flaky=0, min_scenarios=1, require_stable=True):
    """Turn a consensus report into an ordered list of gate results. Each gate is
    {name, ok, detail}. Pure: no I/O. A gate with ok=False should fail the run."""
    gates = []
    scenarios = sorted(report.items())

    gates.append({
        "name": "scenarios_covered",
        "ok": len(scenarios) >= min_scenarios,
        "detail": "%d scenario(s), need >= %d" % (len(scenarios), min_scenarios),
    })

    below = [s for s, c in scenarios if c["success_rate"] < min_success]
    gates.append({
        "name": "success_rate",
        "ok": not below,
        "detail": "all >= %.0f%%" % (min_success * 100) if not below
        else "below threshold: " + ", ".join(below),
    })

    flaky_total = sum(len(c["flaky"]) for _, c in scenarios)
    gates.append({
        "name": "flaky_findings",
        "ok": flaky_total <= max_flaky,
        "detail": "%d flaky, allow <= %d" % (flaky_total, max_flaky),
    })

    if require_stable:
        no_stable = [s for s, c in scenarios if not c["stable"]]
        gates.append({
            "name": "stable_finding_each_scenario",
            "ok": not no_stable,
            "detail": "every scenario has a stable finding" if not no_stable
            else "no stable finding: " + ", ".join(no_stable),
        })

    return gates


def main(argv=None):
    ap = argparse.ArgumentParser(description="Aggregate benchmark gates into one go/no-go verdict.")
    ap.add_argument("--results", default=str(RESULTS_DIR), help="results dir")
    ap.add_argument("--min", type=float, default=0.5, help="consensus threshold for stable findings (0..1)")
    ap.add_argument("--min-success", type=float, default=0.5, help="min per-scenario success rate (0..1)")
    ap.add_argument("--max-flaky", type=int, default=0, help="max tolerated flaky findings in total")
    ap.add_argument("--min-scenarios", type=int, default=1, help="min scenarios that must be present")
    ap.add_argument("--no-require-stable", action="store_true", help="don't require a stable finding per scenario")
    args = ap.parse_args(argv)

    report = consensus(load_records(args.results), args.min)
    gates = evaluate_gates(
        report,
        min_success=args.min_success,
        max_flaky=args.max_flaky,
        min_scenarios=args.min_scenarios,
        require_stable=not args.no_require_stable,
    )

    failed = 0
    for g in gates:
        mark = "PASS" if g["ok"] else "FAIL"
        if not g["ok"]:
            failed += 1
        print("  [%s] %-30s %s" % (mark, g["name"], g["detail"]))
    verdict = "GO" if failed == 0 else "NO-GO"
    print("\n%s — %d/%d gates passed." % (verdict, len(gates) - failed, len(gates)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
