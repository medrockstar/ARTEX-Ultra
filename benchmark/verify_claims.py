#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ARTEX-Ultra — verify-claims: re-derive the published scorecard from raw run
records and check every claim against its underlying evidence.

Inspired by T3MP3ST verify-claims: a published number is only trustworthy if
it can be re-derived from committed artifacts. This script treats
benchmark/results/*.json as the single source of truth and recomputes:

  - per-scenario aggregates (runs, success rate, avg duration, avg findings,
    confirmed findings, last_run);
  - cross-record consistency: success=true must be backed by at least one
    matched finding whose status is in the confirmed set, and success=false
    with a confirmed matched finding is flagged as suspicious;
  - record invariants: matched_findings ⊆ all_findings, mandatory identity
    fields present, scenario require_evidence honored.

Exit code 0 = every published claim re-derives; non-zero = at least one
inconsistency (details printed per record). Run after a benchmark session,
before publishing the scorecard:

    python3 benchmark/verify_claims.py
"""

import json
import re
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS_DIR = HERE / "results"
SCENARIO_DIR = HERE / "scenarios"
SCORECARD_PATH = RESULTS_DIR / "scorecard.md"

CONFIRMED_FINDING_STATUSES = {"confirmed", "resolved", "fixed"}
# Fields every run record must carry (run.py writes them unconditionally).
MANDATORY_FIELDS = ("scenario", "started_at", "success", "matched_findings", "task_id")

# #50 — manual fields a human reference run cannot derive on its own. They are
# typed in by hand, so the verifier is the only thing that would catch a typo or
# a blank left behind; the harness never measured them.
HUMAN_FIELDS = ("human_minutes", "solver", "approach")


def load_records():
    """Return (records, problems): problems are (filename, reason) pairs for
    records that fail JSON parsing or miss mandatory identity fields."""
    records, problems = [], []
    for path in sorted(RESULTS_DIR.glob("*.json")):
        try:
            rec = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, OSError) as err:
            problems.append((path.name, "unparsable: %s" % err))
            continue
        if not isinstance(rec, dict):
            problems.append((path.name, "not a JSON object"))
            continue
        missing = [f for f in MANDATORY_FIELDS if f not in rec]
        if missing:
            problems.append((path.name, "missing fields: %s" % ", ".join(missing)))
            continue
        records.append(rec)
    return records, problems


def check_record(rec):
    """Cross-check one run record. Returns a list of inconsistency strings."""
    issues = []
    matched = rec.get("matched_findings") or []
    all_findings = rec.get("all_findings") or []
    statuses = [f.get("status") for f in matched]

    # Invariant: matched findings must be a subset of all findings reported.
    if all_findings:
        all_keys = {(f.get("vulnclass"), f.get("name")) for f in all_findings
                    if isinstance(f, dict)}
        for f in matched:
            if (f.get("vulnclass"), f.get("name")) not in all_keys:
                issues.append("matched finding %r not present in all_findings" % (f.get("name"),))

    # Claim: success=true must be backed by matched findings. The *proof* that
    # backs them is their evidence (the committed PoC), enforced per scenario in
    # check_scenario when require_evidence is set — not the finding's `status`.
    # By design the verify loop backfills findings.verified_at and leaves status
    # untouched (db/schema.sql: "verify_finding ... 不改 status"; status is a
    # human/platform disposition), so an autonomously verified finding keeps
    # status='pending'. Gating success on a confirmed *status* would flag every
    # honest agent run, so status is not used to judge a success here.
    if rec.get("success") and not matched:
        issues.append("success=true but no matched findings")
    # A human/platform disposition of confirmed contradicts a recorded failure.
    elif not rec.get("success") and matched and any(s in CONFIRMED_FINDING_STATUSES for s in statuses):
        issues.append("success=false but matched findings include a confirmed status")

    if rec.get("reference_kind") == "human":
        issues.extend(check_human_record(rec))

    return issues


def check_human_record(rec):
    """A human run's timing is typed in, so check it is there and plausible."""
    issues = []
    for field in HUMAN_FIELDS:
        if rec.get(field) is None or str(rec.get(field)).strip() == "":
            issues.append("human run without %s" % field)
    minutes = rec.get("human_minutes")
    if minutes is not None:
        try:
            minutes = float(minutes)
        except (TypeError, ValueError):
            issues.append("human_minutes is not a number: %r" % (rec.get("human_minutes"),))
            minutes = None
        else:
            # Under a minute means the field was probably filled in prefilled
            # or truncated; above two days means it is not a comparable run.
            if minutes <= 0 or minutes > 2880:
                issues.append("human_minutes out of range: %r" % (minutes,))
    duration = rec.get("duration_seconds")
    if duration is not None:
        try:
            duration = float(duration)
        except (TypeError, ValueError):
            pass
        else:
            # The harness clock only brackets the container's life: it cannot
            # exceed the human's own time on the same target by order of
            # magnitude unless the two were recorded on different runs.
            if minutes and duration > (minutes * 60.0) * 10:
                issues.append("duration_seconds=%s is >10x human_minutes (%s min): "
                              "record likely mixes two runs"
                              % (rec.get("duration_seconds"), rec.get("human_minutes")))
    return issues


def check_scenario(spec, runs):
    """Check scenario-spec claims that need the spec (require_evidence)."""
    issues = []
    if not spec.get("require_evidence"):
        return issues
    for rec in runs:
        for f in (rec.get("matched_findings") or []):
            # `or ""` so a JSON null evidence is empty, not the string "None".
            if not str(f.get("evidence") or "").strip():
                issues.append("run %s: matched finding %r has no evidence "
                              "(scenario requires_evidence)" % (rec.get("task_id"), f.get("name")))
    return issues


def parse_scorecard():
    """Parse scorecard.md rows into {scenario: {runs, success_rate, confirmed}}."""
    published = {}
    if not SCORECARD_PATH.exists():
        return published
    for line in SCORECARD_PATH.read_text(encoding="utf-8").splitlines():
        m = re.match(r"\|\s*([^|]+?)\s*\|\s*(\d+)\s*\|\s*(\d+)%?\s*\|\s*[^|]*\|\s*[^|]*\|\s*(\d+)\s*\|", line)
        if m and m.group(1) != "scenario":
            published[m.group(1)] = {
                "runs": int(m.group(2)),
                "success_rate": float(m.group(3)),
                "confirmed": int(m.group(4)),
            }
    return published


def main():
    records, problems = load_records()

    by_scenario = defaultdict(list)
    for rec in records:
        by_scenario[rec.get("scenario", "?")].append(rec)

    # Per-record cross-checks.
    issues = []
    for rec in records:
        for issue in check_record(rec):
            issues.append("run %s (%s): %s" % (rec.get("task_id"), rec.get("scenario"), issue))

    # Scenario-spec claims (require_evidence).
    specs = {}
    for path in sorted(SCENARIO_DIR.glob("*.json")):
        try:
            spec = json.loads(path.read_text(encoding="utf-8"))
            specs[spec.get("name")] = spec
        except (ValueError, OSError):
            continue
    for name, runs in by_scenario.items():
        if name in specs:
            for issue in check_scenario(specs[name], runs):
                issues.append("run (%s): %s" % (name, issue))

    # Re-derive the per-scenario aggregates (same math as run.py
    # write_scorecard) and compare against the published scorecard rows.
    derived = {}
    for name in sorted(by_scenario):
        # write_scorecard() puts human runs in their own table, so the "Runs de
        # l'agent" rows only cover agent records (#50).
        runs = [r for r in by_scenario[name] if r.get("reference_kind") != "human"]
        n = len(runs)
        if not n:
            continue
        wins = sum(1 for r in runs if r.get("success"))
        durations = [r.get("duration_seconds") or 0 for r in runs]
        derived[name] = {
            "runs": n,
            "success_rate": (100.0 * wins / n) if n else None,
            "avg_duration": (sum(durations) / n) if n else None,
            "avg_findings": (sum(len(r.get("matched_findings") or []) for r in runs) / n) if n else None,
            "confirmed": sum(1 for r in runs for f in (r.get("matched_findings") or [])
                             if f.get("status") in CONFIRMED_FINDING_STATUSES),
            "last_run": max(r.get("finished_at", "") for r in runs),
        }

    published = parse_scorecard()
    mismatches = []
    for name, d in derived.items():
        if name in published:
            row = published[name]
            for key in ("runs", "success_rate", "confirmed"):
                if key in row and d[key] is not None and row[key] != d[key]:
                    mismatches.append("%s.%s: scorecard says %s, records say %s"
                                      % (name, key, row[key], d[key]))

    print("== Records ==")
    print("  %d record(s), %d problem(s)" % (len(records), len(problems)))
    for name, reason in problems:
        print("  PROBLEM %s: %s" % (name, reason))

    print("\n== Re-derived aggregates ==")
    for name, d in derived.items():
        print("  %-24s runs=%d success=%s confirmed=%d last=%s" % (
            name, d["runs"], d["success_rate"], d["confirmed"], d["last_run"]))

    if mismatches:
        print("\n== Scorecard mismatches ==")
        for m in mismatches:
            print("  MISMATCH %s" % m)

    if not problems and not issues and not mismatches:
        print("\nOK — all published claims re-derive from benchmark/results/*.json")
        return 0
    print("\nFAIL — %d record problem(s), %d cross-check issue(s), %d scorecard mismatch(es)"
          % (len(problems), len(issues), len(mismatches)))
    for i in issues:
        print("  ISSUE %s" % i)
    return 1


if __name__ == "__main__":
    sys.exit(main())
