#!/usr/bin/env bash
# threatwatch-cron.sh — daily global security watch
# Run from cron:  17 6 * * *  /path/to/ARTEX-Ultra/arsenal/threatwatch-cron.sh
# Or via docker-compose.threatwatch.yml (service threatwatch-cron).
#
# 1. Runs cve-watch.py (NVD + KEV + Exploit-DB + GitHub PoC search)
# 2. Runs self-watch.py (CVEs against OUR OWN stack: go.mod, npm, embedded
#    tools, upstream Autumn-27/ARTEX releases)
# 3. Writes new-CVE alerts into threatwatch/alerts/ and self-watch alerts into
#    threatwatch/selfwatch/alerts/ for the agent to read at task start

set -euo pipefail

BASE_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TW_DIR="$BASE_DIR/arsenal/threatwatch"
LOG_FILE="$TW_DIR/cron.log"

mkdir -p "$TW_DIR/alerts"

echo "=== threatwatch run $(date -u +%FT%TZ) ===" >> "$LOG_FILE"

# Optional per-client keywords (create threatwatch/keywords.conf: comma-separated)
KW=""
if [ -f "$TW_DIR/keywords.conf" ]; then
    KW="$(tr -d '\n' < "$TW_DIR/keywords.conf")"
fi

if [ -n "$KW" ]; then
    python3 "$BASE_DIR/arsenal/bin/cve-watch.py" --keywords "$KW" --min-cvss 7.0 --days 2 >> "$LOG_FILE" 2>&1
else
    python3 "$BASE_DIR/arsenal/bin/cve-watch.py" --min-cvss 7.0 --days 2 >> "$LOG_FILE" 2>&1
fi

# Product self-watch: our own dependencies + embedded tooling + upstream.
python3 "$BASE_DIR/arsenal/bin/self-watch.py" >> "$LOG_FILE" 2>&1

# Keep the last 30 alert files (global watch)
ls -t "$TW_DIR/alerts"/alert-*.md 2>/dev/null | tail -n +31 | xargs -r rm -f

# Keep the last 30 alert files (product self-watch)
ls -t "$TW_DIR/selfwatch/alerts"/alert-*.md 2>/dev/null | tail -n +31 | xargs -r rm -f

echo "=== done $(date -u +%FT%TZ) ===" >> "$LOG_FILE"
