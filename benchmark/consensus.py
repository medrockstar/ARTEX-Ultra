#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ARTEX-Ultra — consensus (A3): reproducibility by vote over N runs.

LLM pentest is non-deterministic: two identical runs diverge, so a single run
is not a trustworthy pass/fail for CI (AutoPenBench/PentestEval and the HN
field reports). The practical answer is not a seed — it is consensus: run the
same scenario N times and keep the findings that reproduce across runs.

A finding counts as STABLE when it appears in at least `threshold` of a
scenario's runs; one that shows up only sometimes is FLAKY (the exact thing
that breaks a CI gate). This module is pure over run records
(benchmark/results/*.json); it launches nothing.

    python3 benchmark/consensus.py                 # report over results/
    python3 benchmark/consensus.py --min 0.6 --fail-on-flaky
"""

import argparse
import glob
import json
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS_DIR = HERE / "results"


def finding_key(f):
    """Normalized identity of a finding: vulnclass + name, lowercased. Two runs
    that report the same issue with cosmetically different wording in only one
    field still collide on the other."""
    vc = str(f.get("vulnclass", "")).strip().lower()
    name = str(f.get("name", "")).strip().lower()
    return (vc, name)


def consensus(records, threshold=0.5):
    """Group run records by scenario and vote. Returns {scenario: {runs,
    successes, success_rate, stable:[...], flaky:[...]}}. stable/flaky entries
    are {key, name, agreement} with agreement = fraction of runs the finding
    appeared in. threshold is the minimum agreement to be stable."""
    by_scenario = defaultdict(list)
    for r in records:
        by_scenario[r.get("scenario", "?")].append(r)

    out = {}
    for scenario, runs in by_scenario.items():
        n = len(runs)
        successes = sum(1 for r in runs if r.get("success"))
        seen = defaultdict(int)
        name_of = {}
        for r in runs:
            keys_this_run = set()
            for f in r.get("matched_findings") or []:
                k = finding_key(f)
                keys_this_run.add(k)
                name_of[k] = f.get("name", "")
            for k in keys_this_run:
                seen[k] += 1
        stable, flaky = [], []
        for k, c in sorted(seen.items(), key=lambda kv: -kv[1]):
            agreement = c / n if n else 0.0
            entry = {"key": list(k), "name": name_of.get(k, ""), "agreement": round(agreement, 3)}
            (stable if agreement >= threshold else flaky).append(entry)
        out[scenario] = {
            "runs": n,
            "successes": successes,
            "success_rate": round(successes / n, 3) if n else 0.0,
            "stable": stable,
            "flaky": flaky,
        }
    return out


def load_records(results_dir):
    recs = []
    for path in sorted(glob.glob(str(Path(results_dir) / "*.json"))):
        try:
            recs.append(json.load(open(path)))
        except (json.JSONDecodeError, OSError):
            continue
    return recs


def main(argv=None):
    ap = argparse.ArgumentParser(description="Consensus over benchmark runs (A3).")
    ap.add_argument("--results", default=str(RESULTS_DIR), help="results dir")
    ap.add_argument("--min", type=float, default=0.5, help="min agreement to be stable (0..1)")
    ap.add_argument("--fail-on-flaky", action="store_true", help="exit 1 if any scenario has flaky findings")
    args = ap.parse_args(argv)

    report = consensus(load_records(args.results), args.min)
    flaky_total = 0
    for scenario, c in sorted(report.items()):
        print("\n%s  (%d runs, success_rate=%.0f%%)" % (scenario, c["runs"], c["success_rate"] * 100))
        for s in c["stable"]:
            print("  STABLE  %3.0f%%  %s" % (s["agreement"] * 100, s["name"]))
        for f in c["flaky"]:
            flaky_total += 1
            print("  flaky   %3.0f%%  %s" % (f["agreement"] * 100, f["name"]))
    print("\n%d flaky finding(s) across %d scenario(s)." % (flaky_total, len(report)))
    if args.fail_on_flaky and flaky_total:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
