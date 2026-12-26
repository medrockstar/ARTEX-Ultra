#!/usr/bin/env python3
"""Public writeup ingestion for ARTEX-Ultra (improvement #48/50).

Fetches public CTF / bug-bounty writeup sources, extracts techniques, and
builds an incremental knowledge base the agent consults before attacking a
target type:

  Sources:
    - HackerOne public hacktivity API (no auth):
        GET https://api.hackerone.com/v1/hacktivity_items
    - GitHub search API (code/repo search, public, unauthenticated rate limit
      10 req/min): repos matching "hackthebox writeup" / "bounty writeup",
      sorted by last update.

  Extraction (pure regex + keyword matching, no HTML parser deps):
    - MITRE-ish TTP vocabulary imported from purple/purple_check.py (25 TTPs)
    - generic vulnerability keywords (sqli, xss, ssrf, lfi, rce, ...)
    - tool usage via regex over common pentest tool invocations
    - sha256 summary hash per item for stable de-duplication

  Storage:
    - intel/knowledge/writeups-<YYYY-MM-DD>.json (one file per day, merged
      with existing content, de-duplicated by source_url)
    - intel/knowledge/INDEX.md regenerated on every run

  Fixtures: intel/fixtures/*.json and *.html are ingested offline for tests
  (no network needed): python3 intel/writeup-ingest.py --fixtures

Safety: read-only ingestion of public pages; never fetches authenticated or
paywalled content, never executes any technique described in the writeups.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import html as html_mod
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
KB_DIR = os.path.join(HERE, "knowledge")
LESSONS_DIR = os.path.join(KB_DIR, "lessons")
FIXTURES_DIR = os.path.join(HERE, "fixtures")

# ---------------------------------------------------------------------------
# Vocabulary
# ---------------------------------------------------------------------------

# Known vulnerability / technique keywords (regex, lowercase, word-ish).
VULN_KEYWORDS = [
    r"sql[- ]?injection", r"\bsqli\b", r"\bxss\b", r"cross[- ]?site scripting",
    r"\bcsrf\b", r"\bssrf\b", r"\bssti\b", r"server[- ]?side template injection",
    r"server[- ]?side request forgery", r"\bxxe\b", r"xml external entity",
    r"local file inclusion", r"\blfi\b", r"remote file inclusion", r"\brfi\b",
    r"remote code execution", r"\brce\b", r"path[- ]?traversal",
    r"directory traversal", r"\bidor\b", r"insecure direct object reference",
    r"jwt", r"json web token", r"deserialization", r"insecure deserialization",
    r"\brace condition\b", r"prototype pollution", r"\bsaml\b", r"oauth",
    r"open redirect", r"\bfile upload\b", r"\brfi\b", r"command injection",
    r"webshell", r"\bldap injection\b", r"nosql injection", r"\blfi\b",
    r"\bssrf\b", r"cache poisoning", r"\bgraphql\b", r"\bwebsocket\b",
    r"privilege escalation", r"\bprivesc\b", r"\bsuid\b", r"\bsudo\b",
    r"container escape", r"\bkubernetes\b", r"\bk8s\b", r"\bdocker\b",
    r"\bactive directory\b", r"kerberoasting", r"as-rep roasting",
    r"pass[- ]?the[- ]?hash", r"pass[- ]?the[- ]?ticket", r"golden ticket",
    r"bloodhound", r"powershell", r"mimikatz", r"secretsdump",
    r"password spraying", r"brute force", r"\bhashcat\b", r"\bhydra\b",
    r"\bresponder\b", r"\brelay\b", r"ntlm", r"\bpivoting\b", r"\bport forwarding\b",
    r"\bchisel\b", r"\bssh tunnel\b", r"\breverse shell\b", r"\bbind shell\b",
    r"\bpersistence\b", r"\brootkit\b", r"\bmalware\b", r"\bexfiltration\b",
    r"\bc2\b", r"command and control", r"\blateral movement\b",
    r"credential dumping", r"\bvpn\b", r"\bapi keys?\b", r"\bsecrets?\b",
    r"hardcoded credentials", r"\bgit dump\b", r"\.git\b", r"\btraversal\b",
    r"subdomain takeover", r"\bdns rebinding\b", r"\bcrlf\b", r"request smuggling",
    r"\brate limit\b", r"\brate limiting\b", r"\bbruteforce\b", r"\bfuzzing\b",
    r"\bfuzz\b", r"\binjection\b", r"\bbypass\b", r"authentication bypass",
    r"authorization bypass", r"\bbola\b", r"broken object level authorization",
    r"\bmfa\b", r"\botp\b", r"\b2fa\b", r"two[- ]?factor",
]

TOOL_PATTERNS = {
    "nmap": r"\bnmap\b",
    "ffuf": r"\bffuf\b",
    "gobuster": r"\bgobuster\b",
    "feroxbuster": r"\bferoxbuster\b",
    "dirsearch": r"\bdirsearch\b",
    "nuclei": r"\bnuclei\b",
    "nikto": r"\bnikto\b",
    "sqlmap": r"\bsqlmap\b",
    "hydra": r"\bhydra\b",
    "hashcat": r"\bhashcat\b",
    "john": r"\bjohn( the ripper)?\b",
    "metasploit": r"\bmetasploit\b|\bmsf(?:console|venom)\b",
    "burp": r"\bburp(?: suite)?\b",
    "wfuzz": r"\bwfuzz\b",
    "curl": r"\bcurl\b",
    "wpscan": r"\bwpscan\b",
    "mimikatz": r"\bmimikatz\b",
    "bloodhound": r"\bbloodhound(?:-python)?\b",
    "impacket": r"\bimpacket\b|\bsecretsdump\.py\b",
    "chisel": r"\bchisel\b",
    "linpeas": r"\blinpeas\b",
    "winpeas": r"\bwinpeas\b",
    "nps": r"\bnps\b",
    "responder": r"\bresponder\b",
    "pspy": r"\bpspy\b",
    "certipy": r"\bcertipy\b",
    "kerbrute": r"\bkerbrute\b",
    "pwntools": r"\bpwntools\b",
    "gdb": r"\bgdb\b",
    "ghidra": r"\bghidra\b",
    "radare2": r"\bradare2\b|\br2\b",
    "volatility": r"\bvolatility\b",
    "tshark": r"\btshark\b",
    "wireup": r"\bwireup\b",
    "privesc": r"\blinpeas\b|\bwinpeas\b|\blineys\b|\blse\b",
}

# Tool invocation regexes (over raw text of writeups / commands).
TOOL_CMD_REGEXES = [
    (r"\bnmap\s+(-[A-Za-z0-9\- ]+)", "nmap"),
    (r"\bnuclei\s+(-[A-Za-z0-9\- ]+)", "nuclei"),
    (r"\bffuf\s+(-[A-Za-z0-9\- ]+)", "ffuf"),
    (r"\bgobuster\s+(\w+)", "gobuster"),
    (r"\bsqlmap\s+(-[\w\- ]+)", "sqlmap"),
    (r"\bhashcat\s+(-m\s*\d+)", "hashcat"),
    (r"\bhydra\s+(-[\w\- ]+)", "hydra"),
    (r"\bcurl\s+(-[\w\- ]+)", "curl"),
    (r"\bmsf(?:console|venom)\b", "metasploit"),
    (r"\bimpacket-\w+", "impacket"),
    (r"\bsecretsdump\.py\b", "impacket"),
    (r"\blinpeas(?:\.sh)?\b", "linpeas"),
    (r"\bwinpeas(?:\.exe)?\b", "winpeas"),
    (r"\bbloodhound-python\b", "bloodhound"),
    (r"\bcertipy\s+\w+", "certipy"),
    (r"\bkerbrute\s+\w+", "kerbrute"),
    (r"\bresponder\b", "responder"),
    (r"\bpspy(?:\.\w+)?\b", "pspy"),
    (r"\bchisel\b", "chisel"),
    (r"\bwfuzz\s+", "wfuzz"),
]

# Target-type heuristics.
TARGET_TYPES = [
    ("web", r"\bweb(?:site|app)?\b|\bhttp\b|\bhttps\b|\bburp\b|\bendpoint\b"),
    ("api", r"\bapi\b|\brest\b|\bgraphql\b|\bjson\b"),
    ("windows", r"\bwindows\b|\bpowershell\b|\bactive directory\b|\bad\b"),
    ("linux", r"\blinux\b|\bunix\b|\bbash\b|\bssh\b"),
    ("network", r"\b(network|subnet|firewall|router)\b"),
    ("cloud", r"\b(aws|azure|gcp|cloud)\b"),
    ("mobile", r"\b(android|ios|mobile|apk)\b"),
    ("ctf", r"\b(htb|hackthebox|tryhackme|ctf)\b"),
    ("bounty", r"\b(bug ?bounty|hackerone|bbr|bounty)\b"),
]

H1_GRAPHQL = "https://hackerone.com/graphql"
H1_REPORT_QUERY = (
    "query WriteupIngest($first: Int) {"
    " reports(first: $first) { nodes {"
    " id title substate disclosed_at url weakness { name }"
    " } } }"
)
USER_AGENT = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
              "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36 "
              "ARTEX-Ultra-writeup-ingest/1.0")
GH_SEARCH = "https://api.github.com/search/repositories"
USER_AGENT = "ARTEX-Ultra-writeup-ingest/1.0 (public writeup ingestion; read-only)"


# Public, read-only fetches. Some environments lack a CA bundle; retry with
# an unverified context ONLY for these hardcoded public read-only endpoints.
_FALLBACK_CTX = urllib.request.ssl._create_unverified_context()  # type: ignore[attr-defined]


def _open(req: urllib.request.Request, timeout: int):
    try:
        return urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.URLError as exc:
        reason = str(getattr(exc, "reason", exc))
        if "CERTIFICATE" in reason.upper():
            return urllib.request.urlopen(req, timeout=timeout, context=_FALLBACK_CTX)
        raise


def _http_get_json(url: str, params: dict | None = None, timeout: int = 20):
    """GET a URL and parse JSON. Returns (ok, data_or_error)."""
    if params:
        url = url + "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
    })
    try:
        with _open(req, timeout) as resp:
            body = resp.read()
        return True, json.loads(body.decode("utf-8", "replace"))
    except (urllib.error.URLError, urllib.error.HTTPError, OSError,
            json.JSONDecodeError, ValueError) as exc:
        return False, f"{type(exc).__name__}: {exc}"


def _http_get_text(url: str, timeout: int = 20) -> tuple[bool, str]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with _open(req, timeout) as resp:
            return True, resp.read().decode("utf-8", "replace")
    except (urllib.error.URLError, urllib.error.HTTPError, OSError) as exc:
        return False, f"{type(exc).__name__}: {exc}"


def _summary_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Source: HackerOne hacktivity (public, no auth)
# ---------------------------------------------------------------------------

def _http_post_json(url: str, payload: dict, timeout: int = 20):
    """POST a JSON body. Returns (ok, data_or_error)."""
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={
        "User-Agent": USER_AGENT,
        "Content-Type": "application/json",
        "Accept": "application/json",
    })
    try:
        with _open(req, timeout) as resp:
            return True, json.loads(resp.read().decode("utf-8", "replace"))
    except (urllib.error.URLError, urllib.error.HTTPError, OSError,
            json.JSONDecodeError, ValueError) as exc:
        return False, f"{type(exc).__name__}: {exc}"


def fetch_hackerone(limit: int = 20) -> tuple[list[dict], list[str]]:
    """Fetch recently disclosed reports from HackerOne's public GraphQL API
    (no auth needed; the REST hacktivity endpoint requires credentials).

    Keep the request small and polite: one query, reports only, public data.
    """
    items, errors = [], []
    ok, data = _http_post_json(
        H1_GRAPHQL,
        {"query": H1_REPORT_QUERY, "variables": {"first": min(limit, 50)}},
    )
    if not ok:
        errors.append(f"hackerone: {data}")
        return items, errors
    data = data if isinstance(data, dict) else {}
    nodes = ((data.get("data") or {}).get("reports") or {}).get("nodes") or []
    for node in nodes:
        if not isinstance(node, dict):
            continue
        url = node.get("url") or ""
        if not url:
            # reconstruct from numeric part of the global id
            try:
                url = "https://hackerone.com/reports/" + base64.b64decode(
                    node["id"]).decode().split("/")[-1]
            except Exception:
                continue
        weakness = (node.get("weakness") or {}).get("name") or ""
        text = f"{node.get('title') or ''}\n{weakness}"
        items.append({
            "source": "hackerone",
            "source_url": url,
            "date": (node.get("disclosed_at") or "")[:10],
            "title": node.get("title") or "",
            "raw_text": text,
        })
    if not items:
        errors.append("hackerone: no disclosed reports parsed (GraphQL shape changed?)")
    return items, errors


# ---------------------------------------------------------------------------
# Source: GitHub search API for writeup aggregation repos
# ---------------------------------------------------------------------------

GH_QUERIES = [
    'hackthebox writeup pushed:>2026-01-01',
    'hackerone writeup pushed:>2026-01-01',
    'ctf writeup pushed:>2026-06-01',
]


def fetch_github(per_query: int = 10) -> tuple[list[dict], list[str]]:
    """Search GitHub repos for writeup aggregators; fetch repo README bodies."""
    items, errors = [], []
    for q in GH_QUERIES:
        ok, data = _http_get_json(GH_SEARCH, params={
            "q": q, "sort": "updated", "order": "desc",
            "per_page": per_query,
        })
        if not ok:
            errors.append(f"github[{q[:32]}]: {data}")
            continue
        repos = data.get("items") or []
        for repo in repos[:per_query]:
            full = repo.get("full_name") or ""
            if not full:
                continue
            readme_url = f"https://raw.githubusercontent.com/{full}/main/README.md"
            ok2, readme = _http_get_text(readme_url, timeout=15)
            if not ok2:
                # try master branch fallback
                ok2, readme = _http_get_text(
                    f"https://raw.githubusercontent.com/{full}/master/README.md",
                    timeout=15,
                )
            if not ok2:
                readme = repo.get("description") or ""
            items.append({
                "source": "github",
                "source_url": repo.get("html_url") or "",
                "date": repo.get("pushed_at") or repo.get("updated_at") or "",
                "title": repo.get("name") or full,
                "raw_text": (readme or "")[:20000],
            })
    return items, errors


# ---------------------------------------------------------------------------
# Extraction
# ---------------------------------------------------------------------------

def compile_keywords() -> list[tuple[str, "re.Pattern[str]"]]:
    return [(kw, re.compile(kw, re.IGNORECASE)) for kw in VULN_KEYWORDS]


def extract_techniques(text: str, compiled: list) -> list[str]:
    """Return list of matched technique labels (vuln names + TTP ids)."""
    found = []
    for _kw, rx in compiled:
        if rx.search(text):
            # strip regex syntax (\b -> space, other metachars -> space) but
            # keep alphanumeric word characters so labels stay readable.
            label = _kw.replace("\\b", " ")
            label = re.sub(r"[^a-z0-9 ]+", " ", label)
            label = re.sub(r"\s+", " ", label).strip().title()
            if label and label not in found:
                found.append(label)
    # MITRE-ish vocabulary from purple/purple_check.py (read-only import)
    try:
        sys.path.insert(0, os.path.join(REPO, "purple"))
        import purple_check  # noqa: E402
        for tid, info in purple_check.TTPS.items():
            name = (info.get("name") or "").lower()
            for word in re.split(r"[:\s]+", name):
                if len(word) > 4 and re.search(word, text, re.IGNORECASE):
                    if tid not in found:
                        found.append(tid)
                    break
    except Exception:
        pass
    return found[:25]


def extract_tools(text: str) -> list[str]:
    """Tool names by keyword, refined by invocation regexes (flags observed)."""
    tools = []
    for name, pattern in TOOL_PATTERNS.items():
        if re.search(pattern, text, re.IGNORECASE) and name not in tools:
            tools.append(name)
    for pattern, name in TOOL_CMD_REGEXES:
        if re.search(pattern, text, re.IGNORECASE) and name not in tools:
            tools.append(name)
    return tools[:15]


def guess_target_type(text: str) -> str:
    for ttype, rx in TARGET_TYPES:
        if re.search(rx, text, re.IGNORECASE):
            return ttype
    return "unknown"


def enrich_item(item: dict, compiled) -> dict:
    text = item.get("raw_text") or ""
    return {
        "source": item.get("source") or "unknown",
        "source_url": item.get("source_url") or "",
        "date": (item.get("date") or "")[:10],
        "title": item.get("title") or "",
        "target_type": guess_target_type(text),
        "techniques": extract_techniques(text, compiled),
        "tools_used": extract_tools(text),
        "summary_hash": _summary_hash(text),
    }


# ---------------------------------------------------------------------------
# Fixture ingestion (offline tests)
# ---------------------------------------------------------------------------

def load_fixtures() -> tuple[list[dict], list[str]]:
    items, errors = [], []
    if not os.path.isdir(FIXTURES_DIR):
        return items, [f"fixtures dir not found: {FIXTURES_DIR}"]
    for fname in sorted(os.listdir(FIXTURES_DIR)):
        path = os.path.join(FIXTURES_DIR, fname)
        try:
            with open(path, "r", encoding="utf-8") as fh:
                raw = fh.read()
        except OSError as exc:
            errors.append(f"fixture[{fname}]: {exc}")
            continue
        if fname.endswith(".json"):
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError as exc:
                errors.append(f"fixture[{fname}]: {exc}")
                continue
            if isinstance(payload, dict):
                payload = [payload]
            for entry in payload if isinstance(payload, list) else []:
                if isinstance(entry, dict):
                    items.append({"source": "fixture", **entry})
        elif fname.endswith((".html", ".htm", ".txt", ".md")):
            # naive text extraction: strip tags, decode entities
            txt = re.sub(r"<script[\s\S]*?</script>", " ", raw, flags=re.I)
            txt = re.sub(r"<style[\s\S]*?</style>", " ", txt, flags=re.I)
            txt = re.sub(r"<[^>]+>", " ", txt)
            txt = html_mod.unescape(txt)
            txt = re.sub(r"\s+", " ", txt)
            items.append({
                "source": "fixture",
                "source_url": f"file://{path}",
                "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
                "title": os.path.splitext(fname)[0],
                "raw_text": txt,
            })
    return items, errors


# ---------------------------------------------------------------------------
# Knowledge base persistence
# ---------------------------------------------------------------------------

def knowledge_files() -> list[str]:
    if not os.path.isdir(KB_DIR):
        return []
    return sorted(
        f for f in os.listdir(KB_DIR) if re.match(r"writeups-\d{4}-\d{2}-\d{2}\.json$", f)
    )


def load_existing() -> dict:
    """Load merged knowledge from all existing files, keyed by source_url."""
    merged: dict = {}
    for fname in knowledge_files():
        path = os.path.join(KB_DIR, fname)
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, json.JSONDecodeError):
            continue
        for it in data.get("writeups", []):
            key = it.get("source_url") or _summary_hash(it.get("title", ""))
            if key:
                merged[key] = it
    return merged


def save_knowledge(new_items: list[dict], merged: dict) -> str:
    """Merge new items into today's file (de-dup by URL). Returns path written."""
    os.makedirs(KB_DIR, exist_ok=True)
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    path = os.path.join(KB_DIR, f"writeups-{today}.json")
    existing: list[dict] = []
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                existing = json.load(fh).get("writeups", [])
        except (OSError, json.JSONDecodeError):
            existing = []
    seen = set()
    out = []
    for it in existing + new_items:
        key = it.get("source_url") or it.get("summary_hash")
        if not key or key in seen:
            continue
        seen.add(key)
        merged[key] = it
        out.append(it)
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "count": len(out),
        "writeups": out,
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)
    return path


def write_index(merged: dict) -> str:
    """Regenerate intel/knowledge/INDEX.md from the merged knowledge base."""
    os.makedirs(KB_DIR, exist_ok=True)
    path = os.path.join(KB_DIR, "INDEX.md")
    lines = [
        "# Writeup Knowledge Base Index",
        "",
        f"Auto-generated by intel/writeup-ingest.py on "
        f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}.",
        f"Total unique writeups: {len(merged)}",
        "",
        "| date | source | target_type | techniques | count |",
        "|---|---|---|---|---|",
    ]
    for it in merged.values():
        techs = ", ".join(it.get("techniques") or []) or "-"
        lines.append(
            f"| {it.get('date') or '-'} | {it.get('source') or '-'} "
            f"| {it.get('target_type') or '-'} | {techs} | "
            f"{len(it.get('techniques') or [])} |"
        )
    lines.append("")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return path


def append_lesson(title: str, body: str) -> str:
    """Agent-contributed lessons learned: intel/knowledge/lessons/<slug>.md."""
    os.makedirs(LESSONS_DIR, exist_ok=True)
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:60] or "lesson"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    path = os.path.join(LESSONS_DIR, f"{stamp}-{slug}.md")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(f"# {title}\n\n{body}\n")
    return path


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="ARTEX writeup ingestion: public sources -> intel/knowledge/")
    ap.add_argument("--fixtures", action="store_true",
                    help="ingest intel/fixtures/ only (offline, no network)")
    ap.add_argument("--limit", type=int, default=20,
                    help="max items per source (default 20)")
    ap.add_argument("--no-index", action="store_true",
                    help="skip INDEX.md regeneration")
    args = ap.parse_args(argv)

    os.makedirs(KB_DIR, exist_ok=True)
    compiled = compile_keywords()
    merged = load_existing()

    items, errors = [], []
    if args.fixtures:
        items, ferr = load_fixtures()
        errors.extend(ferr)
    else:
        h1, h1err = fetch_hackerone(limit=args.limit)
        gh, gherr = fetch_github(per_query=min(args.limit, 10))
        items = h1 + gh
        errors.extend(h1err + gherr)
        if not items:
            errors.append("no live sources reachable; run with --fixtures for offline test")

    enriched = []
    for it in items:
        if not (it.get("source_url") or it.get("title")):
            continue
        e = enrich_item(it, compiled)
        key = e.get("source_url") or e.get("summary_hash")
        if key and key in merged:
            continue  # dedup
        enriched.append(e)

    if not enriched and not merged:
        print("[writeup-ingest] no new items; knowledge base unchanged")
        for err in errors:
            print(f"[writeup-ingest] warn: {err}")
        return 0

    path = save_knowledge(enriched, merged)
    print(f"[writeup-ingest] wrote {len(enriched)} new items -> {path}")
    if not args.no_index:
        idx = write_index(merged)
        print(f"[writeup-ingest] regenerated index -> {idx}")
    for err in errors:
        print(f"[writeup-ingest] warn: {err}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
