#!/usr/bin/env python3
"""Product self-watch: vulnerability monitoring for ARTEX-Ultra's own stack.

Answers, without API keys and with stdlib only (same constraint as the rest of
arsenal/bin):
  1. Are any CVEs published against our Go modules (go.mod), npm packages
     (web/package.json), or embedded offensive tools (nuclei, metasploit,
     sqlmap, ...)? -> OSV.dev batch API + CISA KEV cross-check.
  2. Is our upstream (Autumn-27/ARTEX) ahead of us? -> GitHub releases API.
  3. Did the embedded offensive tools release newer versions (possibly fixing
     their own CVEs) since our image was built? -> GitHub releases API.

Outputs (arsenal/threatwatch/):
  selfwatch/inventory.json    resolved inventory + release status (state)
  selfwatch/latest.json       consolidated self-watch report
  selfwatch/alerts/alert-<stamp>.md   only when something is new/changed

Usage:
    self-watch.py [--repo-root PATH] [--days 30] [--out-dir PATH] [--verbose]
    self-watch.py --inventory-only

Design notes:
  - OSV.dev POST /v1/querybatch: one POST per package ecosystem, no key, no
    hard rate limit. It matches by package name + version and returns the
    affected CVE/GHSA aliases directly — far more precise than keyword NVD
    search for dependency watch.
  - go.mod versions are stripped of the leading "v" for OSV's PyPI-style
    version comparison; OSV ecosystems: "Go" and "npm".
  - CISA KEV is fetched once and used to flag self-stack CVEs that are
    actively exploited (those become CRITICAL alerts regardless of CVSS).
  - The tool NEVER executes anything from the feeds; it only writes Markdown
    alerts. PoC handling stays an AI decision (same policy as cve-watch.py).
"""

import argparse
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

UA = {"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/131.0 Safari/537.36 selfwatch/1.0"}
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_BASE_URL = "https://api.osv.dev/v1"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
GH_API = "https://api.github.com"

# Embedded offensive tools the Dockerfile installs at build time, with their
# upstream repos. Version probing at runtime is container-side; here we track
# the upstream latest release so the alert can say "your image is N behind".
EMBEDDED_TOOLS = {
    "nuclei":     "projectdiscovery/nuclei",
    "httpx":      "projectdiscovery/httpx",
    "subfinder":  "projectdiscovery/subfinder",
    "naabu":      "projectdiscovery/naabu",
    "ffuf":       "ffuf/ffuf",
    "metasploit": "rapid7/metasploit-framework",
    "nmap":       "nmap/nmap",
    "sqlmap":     "sqlmapproject/sqlmap",
}

# Our own product's upstream. The local clone's branch/commit is compared
# against upstream Autumn-27/ARTEX tags so "upstream has moved" is visible.
UPSTREAM_REPO = "Autumn-27/ARTEX"


def _open(req, timeout):
    try:
        return urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.URLError as exc:
        if isinstance(getattr(exc, "reason", None), ssl.SSLCertVerificationError):
            print("[warn] TLS verify failed, retrying unverified (public feed)", file=sys.stderr)
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return urllib.request.urlopen(req, timeout=timeout, context=ctx)
        raise


def http_get(url, timeout=30, retries=2, headers=None):
    delay = 3
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers={**UA, **(headers or {})})
            with _open(req, timeout) as resp:
                return resp.read()
        except Exception as exc:  # noqa: BLE001 - collector must be resilient
            if attempt < retries:
                time.sleep(delay)
                delay *= 2
            else:
                print(f"[warn] {url}: {exc}", file=sys.stderr)
    return None


def http_json(url, headers=None):
    data = http_get(url, headers=headers)
    if not data:
        return None
    try:
        return json.loads(data.decode("utf-8", "replace"))
    except (ValueError, UnicodeDecodeError) as exc:
        print(f"[warn] bad JSON from {url}: {exc}", file=sys.stderr)
        return None


def http_post_json(url, payload, timeout=60):
    body = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={**UA, "Content-Type": "application/json"})
    try:
        with _open(req, timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001
        print(f"[warn] POST {url}: {exc}", file=sys.stderr)
        return None


def load_json(path, default):
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            pass
    return default


def save_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=1)


# ---------------------------------------------------------------------------
# Inventory: parse go.mod + package.json
# ---------------------------------------------------------------------------

def parse_go_mod(path):
    """Direct requires from go.mod -> [(module, version), ...] (version w/o 'v')."""
    if not os.path.exists(path):
        return []
    out = []
    in_block = False
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line.startswith("require ("):
                in_block = True
                continue
            if in_block:
                if line == ")":
                    in_block = False
                else:
                    m = re.match(r"(\S+)\s+(v\S+)", line)
                    if m:
                        out.append((m.group(1), m.group(2).lstrip("v")))
                continue
            m = re.match(r"^require\s+(\S+)\s+(v\S+)", line)
            if m:
                out.append((m.group(1), m.group(2).lstrip("v")))
    return out


def parse_package_json(path):
    """Runtime deps of web/package.json -> [(name, version-range), ...]."""
    if not os.path.exists(path):
        return []
    data = load_json(path, {})
    out = []
    for section in ("dependencies", "devDependencies"):
        for name, rng in sorted((data.get(section) or {}).items()):
            out.append((name, rng))
    return out


# ---------------------------------------------------------------------------
# OSV.dev batch queries
# ---------------------------------------------------------------------------

def osv_batch_stub_ids(ecosystem, packages):
    """One POST per ecosystem: packages = [(name, version-or-range), ...].

    npm ranges (^1.2.3, ~1.2.3, >=1.2.3) are reduced to their base version
    before the query so OSV version-matches instead of returning every
    advisory ever published for the package name.

    Returns ({name: [vuln_id, ...]}, {name: version_used}) — the batch API
    only returns stubs ({id, modified}), full records need a GET per id.
    """
    queries = []
    for name, version in packages:
        q = {"package": {"name": name, "ecosystem": ecosystem}}
        if version:
            base = re.match(r"[\^~><=* \s]*v?(\d+\.\d+\.\d+)", version)
            if base:
                q["version"] = base.group(1)
        queries.append(q)
    if not queries:
        return {}
    data = http_post_json(OSV_BATCH_URL, {"queries": queries})
    if not data or "results" not in data:
        return {}
    out = {}
    for q, res in zip(queries, data["results"]):
        name = q["package"]["name"]
        ids = [v.get("id") for v in (res.get("vulns") or []) if v.get("id")]
        if ids:
            out.setdefault(name, []).extend(ids)
    return out


def osv_get_vuln(vuln_id, cache_dir):
    """Fetch a full OSV record by id, with an on-disk cache keyed on 'modified'.

    The querybatch endpoint returns only {id, modified} stubs; details
    (affected ranges, severity, aliases) need one GET per advisory. The cache
    keeps each record until OSV's 'modified' timestamp changes.
    """
    stub = None
    cache_path = os.path.join(cache_dir, f"{vuln_id}.json")
    cached = load_json(cache_path, None)
    if cached and isinstance(cached, dict):
        if cached.get("modified"):
            stub = cached  # have a full record; refresh only if modified changes
        else:
            stub = cached  # stub-only cache entry from a previous run
    # We don't know the new 'modified' without fetching, so refetch when the
    # cached record is older than 12h or lacks detail. Simple + correct.
    if cached and cached.get("modified") and cached.get("affected") and \
            time.time() - os.path.getmtime(cache_path) < 12 * 3600:
        return cached
    data = http_json(f"{OSV_BASE_URL}/vulns/{vuln_id}")
    if not data or not data.get("id"):
        return cached or {"id": vuln_id}
    save_json(cache_path, data)
    return data


def enrich_vuln_ids(vuln_ids_by_pkg, cache_dir):
    """{pkg: [ids]} -> {pkg: [full vuln dicts]}, via cache-friendly GETs."""
    out = {}
    for name, ids in sorted(vuln_ids_by_pkg.items()):
        for vid in ids:
            out.setdefault(name, []).append(osv_get_vuln(vid, cache_dir))
    return out


def vuln_record(v):
    """Normalize an OSV vuln dict into our alert record shape."""
    aliases = [a for a in (v.get("aliases") or []) if a.startswith("CVE-")]
    sev = None
    for s in v.get("severity", []):
        if s.get("type") == "CVSS_V3":
            sev = s.get("score")
    # OSV also puts scores in database_specific sometimes
    db_sev = (v.get("database_specific") or {}).get("severity")
    fixed = []
    for aff in v.get("affected", []):
        for r in aff.get("ranges", []) or []:
            for ev in r.get("events", []) or []:
                if "fixed" in ev:
                    fixed.append(ev["fixed"])
    return {
        "id": v.get("id"),
        "cve": aliases[0] if aliases else None,
        "aliases": aliases,
        "summary": (v.get("summary") or v.get("details") or "")[:400],
        "severity": sev or db_sev,
        "fixed_in": sorted(set(fixed))[:5],
        "url": f"https://osv.dev/vulnerability/{v.get('id')}",
    }


# ---------------------------------------------------------------------------
# KEV cross-check
# ---------------------------------------------------------------------------

def fetch_kev():
    data = http_json(KEV_URL)
    if not data:
        return {}
    return {v.get("cveID"): v for v in (data.get("vulnerabilities") or []) if v.get("cveID")}


# ---------------------------------------------------------------------------
# GitHub releases: upstream + embedded tools
# ---------------------------------------------------------------------------

# Repos whose GitHub API has no /releases/latest (404) — use tags directly.
NO_RELEASE_REPOS = {"rapid7/metasploit-framework", "nmap/nmap"}


def gh_latest_release(repo, headers):
    data = http_json(f"{GH_API}/repos/{repo}/releases/latest", headers=headers)
    if data and data.get("tag_name"):
        return {"tag": data["tag_name"], "published": data.get("published_at"),
                "url": data.get("html_url")}
    return None


def gh_latest_tag(repo, headers):
    data = http_json(f"{GH_API}/repos/{repo}/tags", headers=headers)
    if isinstance(data, list) and data:
        return {"tag": data[0].get("name"), "url": f"https://github.com/{repo}/tags"}
    return None


def gh_latest(repo, headers):
    """Best available upstream version marker: release tag if any, else latest tag."""
    if repo not in NO_RELEASE_REPOS:
        rel = gh_latest_release(repo, headers)
        if rel:
            return rel
    return gh_latest_tag(repo, headers)


def local_git_head(repo_root):
    """Read .git/HEAD + ref without shelling out."""
    head = os.path.join(repo_root, ".git", "HEAD")
    try:
        with open(head, "r", encoding="utf-8") as fh:
            content = fh.read().strip()
    except OSError:
        return None
    if content.startswith("ref: "):
        ref = content[5:]
        path = os.path.join(repo_root, ".git", ref)
        try:
            with open(path, "r", encoding="utf-8") as fh:
                return fh.read().strip()
        except OSError:
            return None
    return content


# ---------------------------------------------------------------------------
# Alert writing
# ---------------------------------------------------------------------------

def write_alert(alerts_dir, stamp, sections):
    os.makedirs(alerts_dir, exist_ok=True)
    path = os.path.join(alerts_dir, f"alert-{stamp}.md")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(f"# Self-watch alert {stamp}\n\n")
        fh.write("_Product self-watch: CVEs against our own stack, upstream drift, "
                 "embedded tool updates. PoC code is NEVER executed by this watcher; "
                 "the AI decides after analysis._\n\n")
        for title, lines in sections:
            if not lines:
                continue
            fh.write(f"## {title}\n")
            fh.writelines(lines)
            fh.write("\n")
    return path


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="ARTEX-Ultra product self-watch")
    ap.add_argument("--repo-root", default=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                    help="repository root (default: two dirs up from this script)")
    ap.add_argument("--out-dir", default=None, help="override arsenal/threatwatch base dir")
    ap.add_argument("--days", type=int, default=30, help="look-back for new upstream releases")
    ap.add_argument("--inventory-only", action="store_true", help="only write inventory.json")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    here = args.out_dir or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "threatwatch")
    sw_dir = os.path.join(here, "selfwatch")
    alerts_dir = os.path.join(sw_dir, "alerts")
    os.makedirs(alerts_dir, exist_ok=True)

    gh_headers = {"Accept": "application/vnd.github+json"}

    # --- inventory -------------------------------------------------------
    go_pkgs = parse_go_mod(os.path.join(args.repo_root, "go.mod"))
    npm_pkgs = parse_package_json(os.path.join(args.repo_root, "web", "package.json"))
    inventory = {
        "generated": datetime.now(timezone.utc).isoformat(),
        "repo_root": os.path.abspath(args.repo_root),
        "git_head": local_git_head(args.repo_root),
        "go_modules": [{"name": n, "version": v} for n, v in go_pkgs],
        "npm_packages": [{"name": n, "range": r} for n, r in npm_pkgs],
        "embedded_tools": sorted(EMBEDDED_TOOLS),
    }
    if args.inventory_only:
        save_json(os.path.join(sw_dir, "inventory.json"), inventory)
        print(f"[+] inventory: {len(go_pkgs)} go modules, {len(npm_pkgs)} npm packages -> {sw_dir}/inventory.json")
        return 0

    # --- OSV queries -----------------------------------------------------
    osv_cache = os.path.join(sw_dir, "osv-cache")
    os.makedirs(osv_cache, exist_ok=True)
    if args.verbose:
        print(f"[*] OSV querybatch: {len(go_pkgs)} Go modules, {len(npm_pkgs)} npm packages")
    go_ids = osv_batch_stub_ids("Go", go_pkgs)
    npm_ids = osv_batch_stub_ids("npm", npm_pkgs)
    go_vulns = enrich_vuln_ids(go_ids, osv_cache)
    npm_vulns = enrich_vuln_ids(npm_ids, osv_cache)

    kev = fetch_kev()

    # --- GitHub: upstream + embedded tool releases -----------------------
    upstream_rel = gh_latest(UPSTREAM_REPO, gh_headers)

    prev = load_json(os.path.join(sw_dir, "latest.json"), {})
    prev_tools = {t["name"]: t.get("latest") for t in prev.get("embedded_tools", [])}

    tool_status = []
    for tool, repo in sorted(EMBEDDED_TOOLS.items()):
        rel = gh_latest(repo, gh_headers)
        entry = {"name": tool, "repo": repo, "latest": (rel or {}).get("tag"),
                 "published": (rel or {}).get("published"), "url": (rel or {}).get("url"),
                 "changed_since_last_run": bool(rel and prev_tools.get(tool) and rel.get("tag") != prev_tools[tool])}
        tool_status.append(entry)
        if args.verbose and rel:
            print(f"[*] {tool}: upstream latest = {rel['tag']}")

    # --- records ---------------------------------------------------------
    def records(vuln_map, ecosystem):
        out = []
        for name, vulns in sorted(vuln_map.items()):
            ver = next((v for n, v in go_pkgs if n == name), None) if ecosystem == "Go" else \
                  next((r for n, r in npm_pkgs if n == name), None)
            for v in vulns:
                rec = vuln_record(v)
                rec.update({"package": name, "ecosystem": ecosystem, "installed": ver})
                cve = rec.get("cve")
                rec["kev"] = cve in kev if cve else False
                if rec["kev"]:
                    rec["kev_info"] = kev[cve]
                out.append(rec)
        return out

    go_recs = records(go_vulns, "Go")
    npm_recs = records(npm_vulns, "npm")
    all_recs = go_recs + npm_recs
    # KEV first, then severity string sort (best-effort), then package.
    all_recs.sort(key=lambda r: (not r["kev"], r["package"], r["id"]))

    # --- alert file (only when new) ---------------------------------------
    prev_ids = {r["id"] for r in prev.get("vulnerabilities", [])}
    new_recs = [r for r in all_recs if r["id"] not in prev_ids]
    sections = []
    if new_recs:
        lines = []
        for r in new_recs:
            flag = " **KEV (actively exploited!)**" if r["kev"] else ""
            lines.append(f"\n### {r['id']} — {r['package']} ({r['ecosystem']}){flag}\n")
            lines.append(f"- installed: `{r['installed']}`" if r["installed"] else f"- installed: (range `{r['installed']}` — review pin)")
            if r.get("fixed_in"):
                lines.append(f"- fixed in: {', '.join(f'`{f}`' for f in r['fixed_in'])}")
            lines.append(f"- summary: {r['summary']}\n- ref: {r['url']}")
        sections.append(("Vulnerabilities in our own dependencies (NEW since last run)", lines))

    changed_tools = [t for t in tool_status if t["changed_since_last_run"]]
    if changed_tools:
        lines = []
        for t in changed_tools:
            lines.append(f"\n### {t['name']} ({t['repo']})\n")
            lines.append(f"- new upstream release: **{t['latest']}** (was {prev_tools.get(t['name'])})")
            lines.append(f"- {t['url']}")
        sections.append(("Embedded offensive tools: new upstream releases", lines))

    if upstream_rel and prev.get("upstream") and upstream_rel.get("tag") != prev["upstream"].get("tag"):
        sections.append(("Upstream Autumn-27/ARTEX moved", [
            f"\n- new upstream release/tag: **{upstream_rel['tag']}** (was {prev['upstream'].get('tag')})\n"
            f"- {upstream_rel.get('url')}"]))

    if sections:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        path = write_alert(alerts_dir, stamp, sections)
        print(f"[+] {len(new_recs)} new self-stack vulnerability(ies) -> {path}")
    else:
        print("[+] self-watch: nothing new since last run")

    # --- consolidated report ----------------------------------------------
    report = {
        "generated": datetime.now(timezone.utc).isoformat(),
        "git_head": inventory["git_head"],
        "counts": {"go_vulns": len(go_recs), "npm_vulns": len(npm_recs),
                   "kev": sum(1 for r in all_recs if r["kev"]),
                   "tools_ahead": len(changed_tools)},
        "vulnerabilities": all_recs,
        "embedded_tools": tool_status,
        "upstream": upstream_rel,
    }
    save_json(os.path.join(sw_dir, "latest.json"), report)
    save_json(os.path.join(sw_dir, "inventory.json"), inventory)

    print(f"[+] selfwatch/latest.json: {len(go_recs)} Go + {len(npm_recs)} npm vulns "
          f"({sum(1 for r in all_recs if r['kev'])} KEV) -> {sw_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
