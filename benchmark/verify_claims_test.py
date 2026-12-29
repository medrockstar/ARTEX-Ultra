#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Self-checks for verify_claims cross-record rules. No network, no DB:

    python3 benchmark/verify_claims_test.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_claims import check_record, check_scenario  # noqa: E402


def finding(name, status="pending", evidence="poc: GET / -> 200"):
    return {"name": name, "vulnclass": "vc", "status": status, "evidence": evidence}


def test_success_with_pending_evidenced_finding_is_clean():
    # The regression: the verify loop backfills verified_at and leaves status
    # at 'pending', so a genuine agent success must NOT be flagged for lacking
    # a confirmed status.
    rec = {"success": True, "matched_findings": [finding("sqli")]}
    assert check_record(rec) == [], check_record(rec)


def test_success_without_any_matched_finding_is_flagged():
    rec = {"success": True, "matched_findings": []}
    assert any("no matched findings" in i for i in check_record(rec))


def test_failure_with_confirmed_disposition_is_flagged():
    rec = {"success": False, "matched_findings": [finding("x", status="confirmed")]}
    assert any("success=false" in i for i in check_record(rec))


def test_check_record_does_not_require_evidence():
    # Evidence is check_scenario's job (gated by the scenario's require_evidence),
    # so check_record stays consistent with run.py and does not impose it.
    rec = {"success": True, "matched_findings": [finding("x", evidence="")]}
    assert check_record(rec) == [], check_record(rec)


def test_require_evidence_flags_missing_and_null_but_not_present():
    spec = {"require_evidence": True}
    present = {"task_id": "1", "matched_findings": [finding("a")]}
    assert check_scenario(spec, [present]) == []

    blank = {"task_id": "2", "matched_findings": [finding("a", evidence="  ")]}
    assert any("no evidence" in i for i in check_scenario(spec, [blank]))

    null = {"task_id": "3", "matched_findings": [finding("a", evidence=None)]}
    assert any("no evidence" in i for i in check_scenario(spec, [null]))

    # A scenario that does not require evidence imposes nothing.
    assert check_scenario({}, [blank]) == []


def main():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print("ok", t.__name__)
    print("\nALL PASS (%d)" % len(tests))
    return 0


if __name__ == "__main__":
    sys.exit(main())
