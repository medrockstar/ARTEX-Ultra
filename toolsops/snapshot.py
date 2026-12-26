#!/usr/bin/env python3
"""Capture an inventory snapshot of ARTEX assets from the Postgres database.

Reads the `assets` table via `docker exec ... psql` (stdlib subprocess, same
pattern as benchmark/run.py) and dumps a normalized JSON snapshot to
toolsops/snapshots/snapshot-<timestamp>.json.

Usage:
    snapshot.py [--task-id N] [--container NAME] [--out FILE]

Stdlib-only. Each snapshot stores: the psql query fingerprint, timestamp and
one record per asset with a stable identity key (asset_key) so two snapshots
can be diffed by toolsops/diff-inventory.py.
"""

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timezone

SNAPSHOT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "snapshots")

DEFAULT_CONTAINER = "artex-postgres-1"

# Columns captured per asset. `type` is part of the identity; the rest are
# compared field-by-field by diff-inventory.py.
ASSET_COLUMNS = [
    "id", "type", "company_id", "task_ids", "domain", "root_domain", "ip",
    "port", "url", "service_type", "service_name", "status_code",
    "content_length", "page_title", "method", "record_type", "bundle_id",
    "app_name", "category", "app_description",
]

# Fields excluded from change detection (volatile metadata, not real state).
VOLATILE_FIELDS = {"id", "created_at", "last_seen"}

PSQL_SQL = ("SELECT %s FROM assets%s ORDER BY id")


def _psql_rows(container, sql):
    """Run a psql COPY query via docker exec and return parsed JSON rows."""
    cmd = ["docker", "exec", container, "psql", "-U", "artex", "-d", "artex",
           "-X", "-q", "-c", sql]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError("psql failed (rc=%d): %s" % (
            proc.returncode, (proc.stderr or proc.stdout).strip()))
    rows = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        rows.append(json.loads(line))
    return rows


def fetch_assets(container, task_id=None):
    """Fetch all assets (or those belonging to one task) as dicts."""
    cols = ", ".join(ASSET_COLUMNS)
    where = ""
    if task_id is not None:
        where = " WHERE %d = ANY(task_ids)" % int(task_id)
    sql = (PSQL_SQL % (cols, where)).replace("SELECT", "COPY (SELECT", 1) \
        .replace("ORDER BY id", "ORDER BY id) TO STDOUT") + " FORMAT CSV"
    # COPY needs quoted identifiers for text fields; build a proper query.
    sql = PSQL_SQL % (cols, where)
    sql = ("COPY (%s) TO STDOUT WITH (FORMAT csv, HEADER false)"
           % sql.replace('"', '""'))
    cmd = ["docker", "exec", container, "psql", "-U", "artex", "-d", "artex",
           "-X", "-q", "-c", "\\copy (%s)" % sql.replace("TO STDOUT", "")]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError("psql failed (rc=%d): %s" % (
            proc.returncode, (proc.stderr or proc.stdout).strip()))
    return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]


def asset_key(asset):
    """Stable identity for an asset across snapshots."""
    a = asset.get("type")
    if a == "service":
        return "service|%s|%s|%s" % (asset.get("domain") or asset.get("ip"),
                                     asset.get("port"), asset.get("service_name"))
    if a == "endpoint":
        return "endpoint|%s|%s" % (asset.get("url"), asset.get("method"))
    if a == "ip":
        return "ip|%s" % asset.get("ip")
    if a == "subdomain":
        return "subdomain|%s" % asset.get("domain")
    if a == "app":
        return "app|%s|%s" % (asset.get("bundle_id"), asset.get("app_name"))
    return "%s|%s" % (asset.get("type"), asset.get("domain") or asset.get("ip"))


def build_snapshot(container, task_id=None):
    assets = fetch_assets(container, task_id)
    by_key = {}
    for asset in assets:
        k = asset_key(asset)
        if k in by_key:
            # duplicate identity: keep the newest (highest id)
            if asset["id"] > by_key[k]["id"]:
                by_key[k] = asset
        else:
            by_key[k] = asset
    return {
        "format": "artex-inventory-snapshot",
        "version": 1,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "container": container,
        "task_id": task_id,
        "asset_count": len(by_key),
        "assets": sorted(by_key.values(), key=lambda r: r["id"]),
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description="Capture ARTEX inventory snapshot")
    ap.add_argument("--task-id", type=int, default=None,
                    help="Filter assets by task membership")
    ap.add_argument("--container", default=DEFAULT_CONTAINER,
                    help="Postgres docker container name")
    ap.add_argument("--out", default=None,
                    help="Output file (default: snapshots/snapshot-<ts>.json)")
    args = ap.parse_args(argv)

    try:
        snap = build_snapshot(args.container, args.task_id)
    except RuntimeError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = args.out or os.path.join(SNAPSHOT_DIR, "snapshot-%s.json" % ts)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(snap, f, ensure_ascii=False, indent=1)
    print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
