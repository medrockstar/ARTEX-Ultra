#!/usr/bin/env python3
"""Metasploit / Exploit-DB fusion: map a CVE (or product+version) to applicable modules.

Mode 1 (offline, preferred): query the LOCAL Metasploit module database via
    msfconsole -q -K -x "search cve:CVE-XXXX-NNNN; exit"   (timeout-guarded)
    Falls back to grepping module source files (Rank = XRanking metadata) if
    msfconsole is missing or times out.

Mode 2 (online): Exploit-DB export CSV (files_exploits.csv) from the official
    offensive-security/exploitdb mirror, cached 7 days in arsenal/cache/.

Output (JSON on stdout):
  {query, cve, product, msf_modules: [{path, name, rank, type}],
   edb_ids: [{id, file, type, platform}], recommended: <module or null>,
   check_cmd}

Usage:
    msf-lookup.py CVE-2024-3400
    msf-lookup.py --product "nginx" --version "1.18"
    msf-lookup.py CVE-2017-0144 --offline-only
    msf-lookup.py --self-test
"""

import argparse
import csv
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request

UA = {"User-Agent": "ARTEX-Ultra arsenal/1.0", "Accept": "text/csv,*/*"}
EDB_CSV_URLS = [
    "https://raw.githubusercontent.com/offensive-security/exploitdb/master/files_exploits.csv",
    "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv",
]
RANKS = {"excellent": 6, "great": 5, "good": 4, "normal": 3, "average": 2, "low": 1, "manual": 0}
RANK_RE = r"excellent|great|good|normal|average|low|manual"
CACHE_DAYS = 7
MSF_TIMEOUT = 120
MSF_DIRS = ["/usr/share/metasploit-framework/modules", os.path.expanduser("~/.msf4/modules")]

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE_DIR = os.path.join(HERE, "..", "cache")
EDB_CSV_CACHE = os.path.join(CACHE_DIR, "files_exploits.csv")
FIXTURE = os.path.join(HERE, "fixtures", "msf-search-sample.txt")

ROW_RE = re.compile(
    r"^\s*\d+\s+(\S+)\s+"                      # module path
    r"(?:(\d{4}-\d{2}-\d{2})\s+)?"             # optional disclosure date
    r"(" + RANK_RE + r")\s+"                   # rank
    r"(Yes\s+|No\s+)?"                         # optional Check column
    r'"?(.*?)"?\s*$', re.IGNORECASE)           # description


def parse_msf_output(text):
    """Parse a `Matching Modules` table from msfconsole search output."""
    modules = []
    in_table = False
    for line in text.splitlines():
        if "Matching Modules" in line or re.match(r"^=\s*$", line):
            in_table = True
            continue
        m = ROW_RE.match(line)
        if not m or not in_table:
            continue
        path = m.group(1)
        desc = m.group(5).strip()
        modules.append({
            "path": path,
            "name": path.rsplit("/", 1)[-1],
            "rank": m.group(3).lower(),
            "type": path.split("/", 1)[0],
            "description": desc,
        })
    # Some msf builds omit the header; accept rows anywhere if nothing matched
    if not modules:
        for line in text.splitlines():
            m = ROW_RE.match(line)
            if m:
                path = m.group(1)
                modules.append({
                    "path": path, "name": path.rsplit("/", 1)[-1],
                    "rank": m.group(3).lower(), "type": path.split("/", 1)[0],
                    "description": m.group(5).strip(),
                })
    return modules


def _rank_pick(modules):
    for rank in ("excellent", "great"):
        for mod in modules:
            if mod["type"] == "exploit" and mod["rank"] == rank:
                return mod
    for mod in modules:
        if mod["type"] == "exploit":
            return mod
    return modules[0] if modules else None


def msf_console_search(term, timeout=MSF_TIMEOUT):
    """Query the local msfconsole database. Returns list of modules."""
    exe = shutil.which("msfconsole")
    if not exe:
        return []
    try:
        proc = subprocess.run(
            [exe, "-q", "-K", "-x", f"search {term}; exit"],
            capture_output=True, text=True, timeout=timeout)
        return parse_msf_output(proc.stdout or "")
    except (subprocess.TimeoutExpired, OSError):
        return []


def grep_local_modules(cve):
    """Fallback: grep module .rb files for the CVE id and extract Rank metadata."""
    if not cve:
        return []
    pat = re.compile(r"\b" + re.escape(cve) + r"\b")
    rank_re = re.compile(r"Rank\s*=\s*(\w+)Ranking")
    found = []
    for base in MSF_DIRS:
        if not os.path.isdir(base):
            continue
        for root, _dirs, files in os.walk(base):
            for fn in files:
                if not fn.endswith(".rb"):
                    continue
                fp = os.path.join(root, fn)
                try:
                    with open(fp, "r", errors="ignore") as fh:
                        text = fh.read()
                except OSError:
                    continue
                if not pat.search(text):
                    continue
                rel = os.path.relpath(fp, base).replace(os.sep, "/")
                rel = rel[: -len(".rb")]
                r = rank_re.search(text)
                found.append({
                    "path": rel, "name": rel.rsplit("/", 1)[-1],
                    "rank": (r.group(1).lower() if r else "normal"),
                    "type": rel.split("/", 1)[0], "description": "",
                })
    return found


def _http_get(url, timeout=30):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def load_edb_csv(cache_days=CACHE_DAYS):
    """Return path to a fresh-enough files_exploits.csv, downloading if needed."""
    if os.path.isfile(EDB_CSV_CACHE):
        age = time.time() - os.path.getmtime(EDB_CSV_CACHE)
        if age <= cache_days * 86400:
            return EDB_CSV_CACHE
    os.makedirs(CACHE_DIR, exist_ok=True)
    for url in EDB_CSV_URLS:
        try:
            raw = _http_get(url)
            if b"id,file,description" in raw[:200].lower():
                with open(EDB_CSV_CACHE, "wb") as fh:
                    fh.write(raw)
                return EDB_CSV_CACHE
        except Exception:  # noqa: BLE001
            continue
    if os.path.isfile(EDB_CSV_CACHE):  # stale copy beats nothing
        return EDB_CSV_CACHE
    return None


def edb_lookup(cve, csv_path=None):
    """Search files_exploits.csv rows whose description/file references the CVE."""
    if not cve:
        return []
    path = csv_path or load_edb_csv()
    if not path:
        return []
    results = []
    pat = re.compile(r"\b" + re.escape(cve) + r"\b", re.IGNORECASE)
    try:
        with open(path, "r", errors="ignore") as fh:
            for row in csv.DictReader(io.StringIO(fh.read())):
                hay = " ".join((row.get("description") or "", row.get("file") or "",
                                row.get("codes") or ""))
                if pat.search(hay):
                    results.append({
                        "id": row.get("id", ""), "file": row.get("file", ""),
                        "type": row.get("type", ""), "platform": row.get("platform", ""),
                    })
    except OSError:
        return []
    return results


def self_test():
    """Parse the bundled mocked msfconsole fixture; exit non-zero on drift."""
    with open(FIXTURE, "r", errors="ignore") as fh:
        mods = parse_msf_output(fh.read())
    ok = (
        len(mods) == 2
        and mods[0]["path"] == "exploit/linux/http/cve_2017_12563"
        and mods[0]["rank"] == "excellent"
        and mods[1]["rank"] == "great"
        and _rank_pick(mods)["name"] == "cve_2017_12563"
    )
    print(json.dumps({"self_test": "ok" if ok else "FAIL", "modules": mods}))
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description="CVE -> Metasploit modules + Exploit-DB entries")
    ap.add_argument("cve", nargs="?", help="CVE id, e.g. CVE-2024-3400")
    ap.add_argument("--product", help="product name when no CVE (e.g. nginx)")
    ap.add_argument("--version", help="product version hint")
    ap.add_argument("--timeout", type=int, default=MSF_TIMEOUT)
    ap.add_argument("--offline-only", action="store_true", help="skip Exploit-DB CSV")
    ap.add_argument("--online-only", action="store_true", help="skip msfconsole")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        return self_test()

    cve = args.cve.strip() if args.cve else None
    if cve and not re.match(r"^CVE-\d{4}-\d{4,7}$", cve, re.IGNORECASE):
        print(json.dumps({"error": f"invalid CVE format: {cve}"}))
        return 2
    if not cve and not args.product:
        ap.error("need a CVE id or --product")

    term = f"cve:{cve}" if cve else f"name:{args.product}"
    modules = (msf_console_search(term, args.timeout) if not args.online_only else [])
    source = "msfconsole" if modules else "none"
    if not modules and cve and not args.online_only:
        modules = grep_local_modules(cve)
        source = "grep-fallback" if modules else source

    edb = [] if args.offline_only else edb_lookup(cve)
    rec = _rank_pick(modules)
    out = {
        "query": term, "cve": cve, "product": args.product,
        "msf_modules": modules, "edb_ids": edb,
        "recommended": rec,
        "check_cmd": (f"msfconsole -q -K -x \"use {rec['path']}; check; exit\""
                      if rec else None),
        "source": source,
    }
    print(json.dumps(out, indent=2))
    return 0 if (modules or edb) else 1


if __name__ == "__main__":
    sys.exit(main())
