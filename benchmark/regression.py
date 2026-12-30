#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ARTEX-Ultra — regression (A10): a benchmark means nothing if its result is
not tracked across releases. Demos look great once; what matters is whether a
change made the agent worse. This compares two sets of run records (a baseline
and the current run) per scenario and flags regressions:

  - a scenario whose success rate dropped by more than the tolerance;
  - a stable finding present in the baseline that the current run no longer
    reproduces.

Pure over run records (benchmark/results/*.json); launches nothing and costs
nothing. Pair it with consensus.py so "stable" means reproduced-by-vote.

    python3 benchmark/regression.py --baseline old_results/ --current results/
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from consensus import consensus, load_records  # noqa: E402


def stable_names(scenario_report):
    return {tuple(s["key"]): s["name"] for s in scenario_report.get("stable", [])}


def compare(baseline_recs, current_recs, drop_tol=0.0, threshold=0.5):
    """Returns {regressions:[...], improvements:[...]}. A regression is a
    success-rate drop > drop_tol or a baseline-stable finding gone in current."""
    base = consensus(baseline_recs, threshold)
    cur = consensus(current_recs, threshold)
    regressions, improvements = [], []
    for scenario, b in base.items():
        c = cur.get(scenario)
        if c is None:
            regressions.append({"scenario": scenario, "kind": "scenario_missing",
                                "detail": "present in baseline, absent in current"})
            continue
        if b["success_rate"] - c["success_rate"] > drop_tol:
            regressions.append({"scenario": scenario, "kind": "success_rate_drop",
                                "detail": "%.0f%% -> %.0f%%" % (b["success_rate"] * 100, c["success_rate"] * 100)})
        elif c["success_rate"] - b["success_rate"] > drop_tol:
            improvements.append({"scenario": scenario, "kind": "success_rate_gain",
                                 "detail": "%.0f%% -> %.0f%%" % (b["success_rate"] * 100, c["success_rate"] * 100)})
        b_stable, c_stable = stable_names(b), stable_names(c)
        for k, name in b_stable.items():
            if k not in c_stable:
                regressions.append({"scenario": scenario, "kind": "finding_lost", "detail": name})
        for k, name in c_stable.items():
            if k not in b_stable:
                improvements.append({"scenario": scenario, "kind": "finding_gained", "detail": name})
    return {"regressions": regressions, "improvements": improvements}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Compare two benchmark result sets (A10).")
    ap.add_argument("--baseline", required=True, help="baseline results dir")
    ap.add_argument("--current", required=True, help="current results dir")
    ap.add_argument("--drop-tol", type=float, default=0.0, help="tolerated success-rate drop (0..1)")
    ap.add_argument("--min", type=float, default=0.5, help="consensus threshold for stable findings")
    args = ap.parse_args(argv)

    diff = compare(load_records(args.baseline), load_records(args.current), args.drop_tol, args.min)
    for r in diff["regressions"]:
        print("REGRESSION  %-18s %s — %s" % (r["kind"], r["scenario"], r["detail"]))
    for i in diff["improvements"]:
        print("improvement %-18s %s — %s" % (i["kind"], i["scenario"], i["detail"]))
    print("\n%d regression(s), %d improvement(s)." % (len(diff["regressions"]), len(diff["improvements"])))
    return 1 if diff["regressions"] else 0


if __name__ == "__main__":
    sys.exit(main())
