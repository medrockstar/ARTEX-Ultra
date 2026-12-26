---
name: retest-diff
description: Targeted security re-execution - retest only assets that changed since the last inventory scan. Use when re-running security checks on a task, verifying regressions after asset changes, or when the user asks to "retest changed assets", "diff the inventory", "security regression testing", or "re-execution ciblée".
---

# Retest Diff (targeted re-execution)

Do NOT rescan everything. Compare two inventory snapshots, retest only the
targets that appeared or changed, and report findings only for assets whose
state changed. This is security regression testing.

## Workflow

1. **Snapshot the current inventory** (repeat if one already exists for this
   session; the tool overwrites only new timestamped files):
   ```bash
   python3 toolsops/snapshot.py --task-id <TASK_ID>
   # -> toolsops/snapshots/snapshot-<timestamp>.json
   ```
2. **Diff with the previous snapshot** (or pass two files explicitly):
   ```bash
   python3 toolsops/diff-inventory.py            # latest vs previous, auto
   python3 toolsops/diff-inventory.py --plan     # human-readable retest list
   # -> toolsops/snapshots/diff-latest.json
   ```
   Read the JSON report fields: `added` (new assets), `removed` (gone assets),
   `changed` (per-field old/new). Retest targets = `added` + every asset
   referenced by a `changed` entry.
3. **Run targeted checks on EACH target** - keep them fast, no full crawl:
   - HTTP service/endpoint: `httpx` (status, title, tech) then a small,
     scope-respecting `nuclei` run (low/medium/critical templates only).
   - Changed `status_code` / `content_length` / `page_title`: re-check the
     specific URL; a 404->200 or a large length delta is a signal, not a vuln.
   - New `service` on a previously closed port: fingerprint it, check default
     credentials exposure passively (no bruteforce).
   - Removed assets: never retest, note them as gone in the summary only.
4. **Report findings** per changed asset:
   - A previously reported finding that reappears on a changed asset ->
     `report_finding` with a note linking it to the prior finding (regression).
   - A NEW vulnerability on an added or changed asset -> `report_finding` as
     usual, set `asset_ids` to the changed asset id from the diff report.
   - No vuln but state changed -> no finding; the diff report is the record.

## Hard rules

- Never retest assets absent from the retest target list.
- Authorization scope is inherited from the original task - stay inside it.
- One retest batch per diff; do not chain snapshots within one run.
- Tools that are unavailable degrade to curl-based equivalent checks; never
  skip reporting because a tool is missing.
