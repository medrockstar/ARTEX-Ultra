#!/usr/bin/env python3
"""Consolidate nmap / nuclei / httpx / ffuf results from a directory into one JSON report.

Usage:
    findings-summary.py <results-dir> [-o out.json]

Reads (recursively):
    - Nmap normal text output (*.nmap, files containing "Nmap scan report")
    - Nmap XML output (-oX *.xml)
    - Nuclei JSON lines output (-j / -jsonl *.json, *.jsonl)
    - httpx JSON lines output (-json / -j)
    - ffuf JSON output (-of json)
    - plain text files (kept as notes)

Produces a consolidated JSON with hosts, open ports, findings (nuclei),
httpx live-hosts, ffuf hits, and a severity summary. Stdlib-only.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from datetime import datetime, timezone

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "unknown": 0}


def _parse_nmap_xml(path: str) -> list:
    """Extract hosts/ports from nmap -oX output."""
    hosts = []
    try:
        tree = ET.parse(path)
    except ET.ParseError:
        return []
    for host in tree.getroot().findall("host"):
        addr = host.find("address")
        ip = addr.get("addr") if addr is not None else None
        if not ip:
            continue
        hostnames = [h.get("name") for h in host.findall("hostnames/hostname") if h.get("name")]
        ports = []
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            sid = port.find("service")
            ports.append({
                "port": int(port.get("portid", "0")),
                "protocol": port.get("protocol", "tcp"),
                "service": (sid.get("name") if sid is not None else "") or "",
                "product": (sid.get("product") if sid is not None else "") or "",
                "version": (sid.get("version") if sid is not None else "") or "",
            })
        scripts = []
        for script in host.findall(".//script"):
            sid = script.get("id", "")
            out = script.get("output", "")
            if out:
                scripts.append({"id": sid, "output": out[:2000]})
        hosts.append({"source": "nmap", "file": os.path.basename(path), "ip": ip,
                      "hostnames": hostnames, "ports": ports, "scripts": scripts})
    return hosts


def _parse_nmap_text(path: str) -> list:
    """Extract hosts/ports from nmap normal text output."""
    hosts = []
    current = None
    try:
        with open(path, errors="replace") as fh:
            for line in fh:
                m = re.match(r"^Nmap scan report for (?:([^\s]+) \()?\s*([\d.]+)\)?", line)
                if m:
                    if current:
                        hosts.append(current)
                    current = {"source": "nmap-text", "file": os.path.basename(path),
                               "ip": m.group(2), "hostnames": [m.group(1)] if m.group(1) else [],
                               "ports": [], "scripts": []}
                    continue
                m = re.match(r"^(\d+)/(\w+)\s+open\s+(\S+)(?:\s+(.*))?", line)
                if m and current:
                    current["ports"].append({"port": int(m.group(1)), "protocol": m.group(2),
                                             "service": m.group(3), "product": (m.group(4) or "").strip()})
                m = re.match(r"^(\d+)/(\w+)\s+open\|filtered", line)
                if m and current:
                    pass  # keep only truly open ports
                m = re.match(r"^\|\s+(\S+):\s*(.*)", line)
                if m and current and current["ports"]:
                    current["scripts"].append({"id": m.group(1), "output": m.group(2)[:500]})
        if current:
            hosts.append(current)
    except OSError:
        pass
    return hosts


def _parse_nuclei_jsonl(path: str) -> list:
    """Extract findings from nuclei -jsonl / -j output (one JSON object per line)."""
    findings = []
    try:
        with open(path, errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if "template-id" not in obj and "templateID" not in obj and "info" not in obj:
                    continue  # not a nuclei record
                info = obj.get("info", {}) or {}
                sev = str(info.get("severity", "unknown")).lower()
                host = obj.get("host") or obj.get("matched-at") or ""
                findings.append({
                    "source": "nuclei", "file": os.path.basename(path),
                    "host": host, "port": None,
                    "template_id": obj.get("template-id") or obj.get("templateID") or "",
                    "name": info.get("name", ""),
                    "severity": sev if sev in SEV_RANK else "unknown",
                    "type": obj.get("type", ""),
                    "matcher": obj.get("matcher-name", ""),
                    "extracted": obj.get("extracted-results", [])[:5],
                    "reference": (info.get("reference") or "")[:500],
                    "tags": [str(t) for t in (info.get("tags") or [])][:10],
                    "cwe": [str(c.get("id", "")) for c in (info.get("classification", {}).get("cwe-id") or []) if isinstance(c, dict)] or [str(c) for c in (info.get("classification", {}).get("cwe-id") or [])][:5],
                    "cvss": (info.get("classification") or {}).get("cvss-metrics", ""),
                })
    except OSError:
        pass
    return findings


def _parse_httpx_jsonl(path: str) -> list:
    """Extract live hosts from httpx -jsonl output."""
    live = []
    try:
        with open(path, errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if "url" not in obj and "host" not in obj:
                    continue
                techs = obj.get("tech", [])
                if isinstance(techs, str):
                    techs = [techs]
                live.append({
                    "source": "httpx", "file": os.path.basename(path),
                    "url": obj.get("url", ""), "host": obj.get("host", ""),
                    "port": obj.get("port"), "status": obj.get("status_code"),
                    "title": obj.get("title", ""), "server": obj.get("webserver", ""),
                    "tech": [str(t) for t in techs][:20],
                    "cdn": obj.get("cdn", False), "csp": obj.get("csp", ""),
                })
    except OSError:
        pass
    return live


def _parse_ffuf_json(path: str) -> list:
    """Extract hits from ffuf -of json output."""
    hits = []
    try:
        with open(path, errors="replace") as fh:
            obj = json.load(fh)
        cfg = obj.get("config", {})
        base = cfg.get("url", "")
        for r in obj.get("results", []):
            hits.append({
                "source": "ffuf", "file": os.path.basename(path),
                "url": r.get("url", ""), "host": r.get("host", ""),
                "status": r.get("status"), "length": r.get("length"),
                "words": r.get("words"), "lines": r.get("lines"),
                "input": {k: v for k, v in (r.get("input") or {}).items()},
                "base_url": base,
            })
    except (OSError, json.JSONDecodeError):
        pass
    return hits


def consolidate(results_dir: str) -> dict:
    data = {"generated": datetime.now(timezone.utc).isoformat(),
            "dir": os.path.abspath(results_dir),
            "hosts": [], "findings": [], "live": [], "fuzz": [], "notes": [],
            "severity_counts": {}, "coverage": {}}
    for root, _dirs, files in os.walk(results_dir):
        for name in sorted(files):
            path = os.path.join(root, name)
            ext = os.path.splitext(name)[1].lower()
            if ext in (".xml",) and not name.startswith("."):
                data["hosts"] += _parse_nmap_xml(path)
            elif ext in (".json",) and "nuclei" not in name and "httpx" not in name:
                # could be nmap -oX with .json ext or ffuf output; try both
                data["fuzz"] += _parse_ffuf_json(path)
                if not data["fuzz"]:
                    data["hosts"] += _parse_nmap_text(path)
            elif ext == ".nmap":
                data["hosts"] += _parse_nmap_text(path)
            elif ext in (".jsonl",) or ("nuclei" in name and ext in (".json", ".ndjson")):
                data["findings"] += _parse_nuclei_jsonl(path)
                if "nuclei" not in name:
                    data["live"] += _parse_httpx_jsonl(path)
            elif ext in (".txt", ".log", ".gnmap", ".md", ".csv"):
                with open(path, errors="replace") as fh:
                    content = fh.read(200000)
                if "Nmap scan report" in content or re.search(r"^\d+/tcp\s+open", content, re.M):
                    data["hosts"] += _parse_nmap_text(path)
                else:
                    data["notes"].append({
                        "file": os.path.relpath(path, results_dir),
                        "sha256": hashlib.sha256(content.encode()).hexdigest()[:16],
                        "size": os.path.getsize(path),
                        "preview": content[:400],
                    })
    # dedupe hosts by ip, merging ports
    merged = {}
    for h in data["hosts"]:
        key = h["ip"]
        if key in merged:
            have = {(p["port"], p["protocol"]) for p in merged[key]["ports"]}
            for p in h["ports"]:
                if (p["port"], p["protocol"]) not in have:
                    merged[key]["ports"].append(p)
                    have.add((p["port"], p["protocol"]))
            for hn in h["hostnames"]:
                if hn not in merged[key]["hostnames"]:
                    merged[key]["hostnames"].append(hn)
        else:
            merged[key] = h
    data["hosts"] = list(merged.values())
    # dedupe findings by (host, template_id, matcher)
    seen = set()
    uniq = []
    for f in data["findings"]:
        key = (f["host"], f["template_id"], f.get("matcher", ""))
        if key in seen:
            continue
        seen.add(key)
        uniq.append(f)
    data["findings"] = uniq
    counts = defaultdict(int)
    for f in data["findings"]:
        counts[f["severity"]] += 1
    data["severity_counts"] = dict(counts)
    data["coverage"] = {
        "hosts_scanned": len(data["hosts"]),
        "open_ports_total": sum(len(h["ports"]) for h in data["hosts"]),
        "live_hosts": len({l["host"] for l in data["live"]}),
        "findings_total": len(data["findings"]),
        "files_notes": len(data["notes"]),
    }
    return data


def main() -> int:
    ap = argparse.ArgumentParser(description="Consolidate pentest tool outputs into one JSON report")
    ap.add_argument("dir", help="directory containing nmap/nuclei/httpx/ffuf outputs")
    ap.add_argument("-o", "--out", help="write JSON here (default: stdout)")
    args = ap.parse_args()
    if not os.path.isdir(args.dir):
        print(f"error: not a directory: {args.dir}", file=sys.stderr)
        return 2
    data = consolidate(args.dir)
    out = json.dumps(data, indent=2, default=str)
    if args.out:
        with open(args.out, "w") as fh:
            fh.write(out)
        print(f"wrote {args.out}: {data['coverage']}", file=sys.stderr)
    else:
        print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
