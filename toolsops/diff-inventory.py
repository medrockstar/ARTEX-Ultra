#!/usr/bin/env python3
"""Diff two ARTEX inventory snapshots and produce a targeted retest plan.

Usage:
    diff-inventory.py <old.json> <new.json> [--out plan.json]
    diff-inventory.py --latest <new.json> [--out plan.json]   # auto-pick previous
    diff-inventory.py --plan <old.json> <new.json>            # human-readable plan

Without arguments, compares the two most recent snapshots in toolsops/snapshots/.

Output JSON: {"added": [...], "removed": [...],
              "changed": [{"asset": key, "field": name, "old": x, "new": y}]}
Each added/removed entry keeps the full asset record; each changed entry is
per-field. Retest targets = added + (assets with at least one changed field).

Stdlib-only.
"""

import argparse
import glob
import json
import os
import sys

SNAPSHOT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "snapshots")

# Fields whose change is meaningful for retesting.
TRACKED_FIELDS = [
    "type", "company_id", "task_ids", "domain", "root_domain", "ip", "port",
    "url", "service_type", "service_name", "status_code", "content_length",
    "page_title", "method", "record_type", "bundle_id", "app_name", "category",
    "app_description",
]


def load_snapshot(path):
    with open(path, encoding="utf-8") as f:
        snap = json.load(f)
    if snap.get("format") != "artex-inventory-snapshot":
        raise ValueError("%s is not an inventory snapshot" % path)
    return snap


def by_key(snap):
    return {a["asset_key"]: a for a in snap["assets"]}


def diff(old, new):
    """Compute added/removed/changed between two snapshots."""
    old_assets, new_assets = by_key(old), by_key(new)
    added = [new_assets[k] for k in sorted(set(new_assets) - set(old_assets))]
    removed = [old_assets[k] for k in sorted(set(old_assets) - set(new_assets))]

    changed = []
    for key in sorted(set(old_assets) & set(new_assets)):
        o, n = old_assets[key], new_assets[key]
        for field in TRACKED_FIELDS:
            ov, nv = o.get(field), n.get(field)
            if ov != nv:
                changed.append({"asset": key, "asset_id": n.get("id"),
                                "asset_type": n.get("type"),
                                "field": field, "old": ov, "new": nv})
    return {"added": added, "removed": removed, "changed": changed}


def retest_targets(report):
    """Assets that must be retested: added + assets with changed fields."""
    targets = list(report["added"])
    seen = {t["asset_key"] for t in targets}
    for c in report["changed"]:
        if c["asset"] not in seen:
            targets.append({"asset_key": c["asset"], "asset_id": c["asset_id"],
                            "asset_type": c["asset_type"], "change": c})
            seen.add(c["asset"])
    return targets


def latest_snapshots():
    files = sorted(glob.glob(os.path.join(SNAPSHOT_DIR, "snapshot-*.json")))
    if len(files) < 2:
        raise SystemExit("error: need >= 2 snapshots in %s" % SNAPSHOT_DIR)
    return files[-2], files[-1]


def write_plan_text(targets, fh):
    fh.write("Retest plan: %d target(s)\n" % len(targets))
    fh.write("=" * 60 + "\n")
    for i, t in enumerate(targets, 1):
        fh.write("\n[%d] %s\n" % (i, t["asset_key"]))
        if t.get("asset_id"):
            fh.write("    asset id : %s\n" % t["asset_id"])
        if "change" in t:
            c = t["change"]
            fh.write("    changed  : %s  %r -> %r\n" % (c["field"], c["old"], c["new"]))
        else:
            fh.write("    reason   : newly discovered asset\n")
        for field in ("url", "domain", "ip", "port"):
            if t.get(field):
                fh.write("    %-9s: %s\n" % (field, t[field]))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Diff ARTEX inventory snapshots")
    ap.add_argument("old", nargs="?", help="previous snapshot JSON")
    ap.add_argument("new", nargs="?", help="current snapshot JSON")
    ap.add_argument("--out", help="write diff report JSON here")
    ap.add_argument("--plan", action="store_true",
                    help="print a human-readable retest plan")
    args = ap.parse_args(argv)

    if not args.old and not args.new:
        args.old, args.new = latest_snapshots()
    try:
        old, new = load_snapshot(args.old), load_snapshot(args.new)
    except (OSError, ValueError, json.JSONDecodeError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2

    report = diff(old, new)
    report["summary"] = {
        "added": len(report["added"]),
        "removed": len(report["removed"]),
        "changed_fields": len(report["changed"]),
        "retest_targets": len(retest_targets(report)),
    }

    out_path = args.out or os.path.join(SNAPSHOT_DIR, "diff-latest.json")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=1)
    print(out_path)

    if args.plan:
        write_plan_text(retest_targets(report), sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
