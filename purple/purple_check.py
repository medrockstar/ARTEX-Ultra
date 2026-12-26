#!/usr/bin/env python3
"""Purple teaming helper: TTP selection, detection verification, Sigma rule generation.

Pure Python stdlib (like arsenal/bin/*). Given a MITRE ATT&CK technique
(or free-text description), it:
  1. Resolves the technique against an embedded knowledge base of ~25 common
     enterprise TTPs (credential dumping, lateral movement, log clearing,
     persistence, process injection, ...).
  2. Optionally refreshes the full ATT&CK STIX bundle into purple/data/attack.json
     (--update) and uses it for technique lookup (name/tactics/description).
  3. Queries a configured SIEM (Elastic or Splunk via env vars) to check whether
     existing detections cover the technique. Skipped silently if unconfigured.
  4. Always generates a candidate Sigma rule (YAML) from a local
     TTP -> logsource/detection mapping (Windows Sysmon / Linux auditd).
  5. Writes purple/report.json.

Safety: read-only analysis. The tool never executes offensive TTPs itself;
the agent performs the benign "safety-checked" execution and feeds evidence
back via --executed / --evidence.

Usage:
    purple_check.py --ttp "T1078.003" [--mitre] [--executed] [--evidence "..."] \
        [--update] [--list-ttps] [--out purple/report.json]

Env (optional SIEM integration):
    ARTEX_SIEM_ELASTIC_URL   e.g. https://siem.local:9200
    ARTEX_SIEM_ELASTIC_TOKEN Bearer token (Authorization header)
    ARTEX_SIEM_SPLUNK_URL    e.g. https://siem.local:8089
    ARTEX_SIEM_SPLUNK_TOKEN  Bearer token
"""

import argparse
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(HERE, "data")
ATTACK_JSON = os.path.join(DATA_DIR, "attack.json")
ATTACK_URL = ("https://raw.githubusercontent.com/mitre/cti/master/"
              "enterprise-attack/enterprise-attack.json")

# ---------------------------------------------------------------------------
# Embedded TTP knowledge base: technique id, name, platform, benign reference
# execution (safety-checked), detection fields, and Sigma building blocks.
# ---------------------------------------------------------------------------

TTPS = {
    "T1078.003": dict(
        name="Valid Accounts: Local Accounts", tactic="Defense Evasion",
        platform="linux",
        benign="grep -E '(Accepted|session opened)' /var/log/auth.log | tail -5",
        logsource=dict(product="linux", service="sshd", category="authentication"),
        fields=["user.name", "source.ip", "auth.event"],
        sel={"select_login": "Accepted* | 'session opened'"},
    ),
    "T1003.001": dict(
        name="OS Credential Dumping: LSASS Memory", tactic="Credential Access",
        platform="windows",
        benign="(reference-only) rundll32 comsvcs MiniDump is NOT executed; verify EDR telemetry only",
        logsource=dict(product="windows", service="sysmon", category="process_creation"),
        fields=["Image", "ParentImage", "CommandLine", "TargetImage"],
        sel={"select_lsass_dump":
             "Image|endswith: '\\rundll32.exe' and CommandLine|contains: 'comsvcs.dll' "
             "and CommandLine|contains: 'MiniDump'"},
    ),
    "T1059.001": dict(
        name="Command and Scripting Interpreter: PowerShell", tactic="Execution",
        platform="windows",
        benign="(reference-only) whoami via powershell -c in lab scope only",
        logsource=dict(product="windows", service="sysmon", category="process_creation"),
        fields=["Image", "CommandLine", "ParentImage", "User"],
        sel={"select_ps_encoded":
             "Image|endswith: '\\powershell.exe' and "
             "CommandLine|contains: '-enc' or CommandLine|contains: '-EncodedCommand'"},
    ),
    "T1070.001": dict(
        name="Indicator Removal: Clear Windows Event Logs", tactic="Defense Evasion",
        platform="windows",
        benign="(reference-only) wevtutil cl is NOT executed; detect via event 1102 check",
        logsource=dict(product="windows", service="security", category="system"),
        fields=["EventID", "ComputerName", "SubjectUserName"],
        sel={"select_log_clear": "EventID: 1102"},
    ),
    "T1070.004": dict(
        name="Indicator Removal: File Deletion", tactic="Defense Evasion",
        platform="linux",
        benign="rm /tmp/artex_test_artifact (agent-created file only)",
        logsource=dict(product="linux", service="auditd", category="process_creation"),
        fields=["exe", "comm", "name", "syscall"],
        sel={"select_shred": "comm: 'shred' or CommandLine|contains: ' -u '"},
    ),
    "T1053.003": dict(
        name="Scheduled Task/Job: Cron", tactic="Persistence",
        platform="linux",
        benign="crontab -l (read-only listing)",
        logsource=dict(product="linux", service="auditd", category="file_event"),
        fields=["name", "comm", "key", "path"],
        sel={"select_cron_write": "name|endswith: '/crontab' or name|contains: '/etc/cron'"},
    ),
    "T1543.002": dict(
        name="Create or Modify System Process: Systemd Service", tactic="Persistence",
        platform="linux",
        benign="systemctl list-unit-files --type=service | head -20 (read-only)",
        logsource=dict(product="linux", service="auditd", category="file_event"),
        fields=["name", "comm", "key"],
        sel={"select_service_write":
             "name|endswith: '.service' and name|contains: '/etc/systemd/system'"},
    ),
    "T1547.001": dict(
        name="Boot or Logon Autostart Execution: Registry Run Keys", tactic="Persistence",
        platform="windows",
        benign="(reference-only) reg query is read-only in lab scope",
        logsource=dict(product="windows", service="sysmon", category="registry_set"),
        fields=["TargetObject", "Details", "Image", "EventType"],
        sel={"select_run_key":
             "TargetObject|startswith: 'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' "
             "or TargetObject|startswith: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'"},
    ),
    "T1055": dict(
        name="Process Injection", tactic="Defense Evasion",
        platform="windows",
        benign="(reference-only) injection is NOT executed; review Sysmon 8/10 telemetry",
        logsource=dict(product="windows", service="sysmon", category="create_remote_thread"),
        fields=["TargetImage", "SourceImage", "EventID", "NewThreadId"],
        sel={"select_remote_thread": "EventID: 8 and TargetImage|endswith: '.exe'"},
    ),
    "T1021.002": dict(
        name="Remote Services: SMB/Windows Admin Shares", tactic="Lateral Movement",
        platform="windows",
        benign="(reference-only) net use in lab scope with authorized creds only",
        logsource=dict(product="windows", service="sysmon", category="network_connection"),
        fields=["DestinationPort", "DestinationIp", "Image", "Initiated"],
        sel={"select_smb_admin":
             "DestinationPort: 445 and Image|endswith: '\\cmd.exe'"},
    ),
    "T1046": dict(
        name="Network Service Discovery", tactic="Discovery",
        platform="linux",
        benign="ss -tlnp / arp -a (read-only local discovery)",
        logsource=dict(product="linux", service="auditd", category="process_creation"),
        fields=["exe", "comm", "key", "a0", "a1"],
        sel={"select_nmap_like": "comm: 'nmap' or comm: 'masscan' or comm: 'zmap'"},
    ),
    "T1003.008": dict(
        name="OS Credential Dumping: /etc/passwd and /etc/shadow", tactic="Credential Access",
        platform="linux",
        benign="stat /etc/shadow; test -r /etc/shadow && echo readable (permission check only)",
        logsource=dict(product="linux", service="auditd", category="file_access"),
        fields=["name", "comm", "key", "success"],
        sel={"select_shadow_read": "name: '/etc/shadow' and success: 'no'|endswith: 'yes'"},
    ),
    "T1098": dict(
        name="Account Manipulation", tactic="Persistence",
        platform="linux",
        benign="getent passwd (read-only)",
        logsource=dict(product="linux", service="auditd", category="process_creation"),
        fields=["comm", "key", "exe", "uid"],
        sel={"select_useradd": "comm: 'useradd' or comm: 'adduser' or comm: 'usermod'"},
    ),
    "T1136.001": dict(
        name="Create Account: Local Account", tactic="Persistence",
        platform="windows",
        benign="(reference-only) net user add NOT executed in production scope",
        logsource=dict(product="windows", service="security", category="account_creation"),
        fields=["EventID", "TargetUserName", "SubjectUserName"],
        sel={"select_new_local_user": "EventID: 4720"},
    ),
    "T1552.001": dict(
        name="Unsecured Credentials: Credentials In Files", tactic="Credential Access",
        platform="linux",
        benign="ls -la ~/.ssh (metadata only, never read key material)",
        logsource=dict(product="linux", service="auditd", category="file_access"),
        fields=["name", "comm", "key", "success"],
        sel={"select_key_read": "name|endswith: 'id_rsa' or name|endswith: 'id_ed25519'"},
    ),
    "T1048.003": dict(
        name="Exfiltration Over Alternative Protocol: DNS", tactic="Exfiltration",
        platform="linux",
        benign="(reference-only) tunneling NOT executed; validate DNS logging coverage",
        logsource=dict(product="linux", service="auditd", category="process_creation"),
        fields=["comm", "exe", "key", "argv"],
        sel={"select_dns_tunnel_tools": "comm: 'dnscat2' or comm: 'iodine' or comm: 'dnscat'"},
    ),
    "T1105": dict(
        name="Ingress Tool Transfer", tactic="Command and Control",
        platform="linux",
        benign="curl -s -o /dev/null -w '%{http_code}' https://example.com (no payload)",
        logsource=dict(product="linux", service="auditd", category="process_creation"),
        fields=["comm", "exe", "key", "a0"],
        sel={"select_wget_curl_dl":
             "comm: 'wget' and a0|contains: ' -O' or comm: 'curl' and a0|contains: '-o '"},
    ),
    "T1071.001": dict(
        name="Application Layer Protocol: Web Protocols", tactic="Command and Control",
        platform="windows",
        benign="(reference-only) beaconing NOT executed; verify proxy log coverage",
        logsource=dict(product="windows", service="sysmon", category="network_connection"),
        fields=["DestinationHostname", "DestinationPort", "Image", "Initiated"],
        sel={"select_c2_https": "DestinationPort: 443 and Image|endswith: '\\certutil.exe'"},
    ),
    "T1548.002": dict(
        name="Abuse Elevation Control Mechanism: Bypass UAC", tactic="Privilege Escalation",
        platform="windows",
        benign="(reference-only) UAC bypass NOT executed; detect via event 4688 token check",
        logsource=dict(product="windows", service="security", category="process_creation"),
        fields=["NewProcessName", "TokenElevationType", "CommandLine"],
        sel={"select_uac_bypass_proc":
             "NewProcessName|endswith: '\\fodhelper.exe' or "
             "NewProcessName|endswith: '\\eventvwr.exe'"},
    ),
    "T1505.003": dict(
        name="Server Software Component: Web Shell", tactic="Persistence",
        platform="linux",
        benign="(reference-only) webshell NOT planted; scan existing webroots read-only",
        logsource=dict(product="linux", service="auditd", category="file_event"),
        fields=["name", "comm", "key", "cwd"],
        sel={"select_webshell_write":
             "name|endswith: '.php' and name|contains: '/var/www' and comm: 'bash'"},
    ),
    "T1134.001": dict(
        name="Access Token Manipulation: Token Impersonation/Theft", tactic="Defense Evasion",
        platform="windows",
        benign="(reference-only) token theft NOT executed; review Sysmon 1 make-token chains",
        logsource=dict(product="windows", service="security", category="process_creation"),
        fields=["EventID", "NewProcessName", "SubjectLogonId", "TokenElevationType"],
        sel={"select_token_manip": "EventID: 4672 and NewProcessName|endswith: '\\cmd.exe'"},
    ),
    "T1202": dict(
        name="Indirect Command Execution", tactic="Defense Evasion",
        platform="windows",
        benign="(reference-only) forfiles/p scriptrunner are NOT executed",
        logsource=dict(product="windows", service="sysmon", category="process_creation"),
        fields=["Image", "CommandLine", "ParentImage"],
        sel={"select_indirect_exec":
             "ParentImage|endswith: '\\forfiles.exe' or ParentImage|endswith: '\\pcalua.exe'"},
    ),
    "T1110.003": dict(
        name="Brute Force: Password Spraying", tactic="Credential Access",
        platform="windows",
        benign="(reference-only) spraying NOT executed; verify 4625 logging volume",
        logsource=dict(product="windows", service="security", category="authentication"),
        fields=["EventID", "TargetUserName", "IpAddress", "WorkstationName"],
        sel={"select_many_failures": "EventID: 4625 | count by TargetUserName > 20"},
    ),
    "T1016": dict(
        name="System Network Configuration Discovery", tactic="Discovery",
        platform="windows",
        benign="ipconfig /all, arp -a (read-only)",
        logsource=dict(product="windows", service="sysmon", category="process_creation"),
        fields=["Image", "CommandLine", "User"],
        sel={"select_net_discovery":
             "CommandLine|contains: 'ipconfig' and CommandLine|contains: '/all'"},
    ),
    "T1087": dict(
        name="Account Discovery", tactic="Discovery",
        platform="windows",
        benign="net user (read-only)",
        logsource=dict(product="windows", service="sysmon", category="process_creation"),
        fields=["Image", "CommandLine", "ParentImage"],
        sel={"select_account_disc":
             "CommandLine|contains: 'net user' or CommandLine|contains: 'net group'"},
    ),
}

# Map technique id -> ATT&CK data when available in cached attack.json
ATTACK_CACHE = {}


def load_attack_cache():
    if os.path.isfile(ATTACK_JSON):
        try:
            with open(ATTACK_JSON, "r", encoding="utf-8") as fh:
                ATTACK_CACHE.update(json.load(fh))
        except Exception as exc:  # noqa: BLE001 - report and continue
            print(f"[!] failed to load {ATTACK_JSON}: {exc}", file=sys.stderr)


def update_attack_cache():
    """Download the MITRE CTI enterprise bundle and keep only technique entries (dedup)."""
    os.makedirs(DATA_DIR, exist_ok=True)
    print(f"[*] downloading {ATTACK_URL} ...")
    with urllib.request.urlopen(ATTACK_URL, timeout=120) as resp:
        raw = json.load(resp)
    techniques = {}
    for obj in raw.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        ext = next((e for e in obj.get("external_references", [])
                    if e.get("source_name") == "mitre-attack" and "external_id" in e), None)
        if not ext:
            continue
        tid = ext["external_id"]
        if tid in techniques:  # dedup: keep first occurrence
            continue
        techniques[tid] = {
            "id": tid,
            "name": obj.get("name", ""),
            "description": (obj.get("description") or "")[:800],
            "tactics": obj.get("kill_chain_phases", []),
            "platforms": obj.get("x_mitre_platforms", []),
            "revoked": bool(obj.get("revoked", False)),
        }
    with open(ATTACK_JSON, "w", encoding="utf-8") as fh:
        json.dump(techniques, fh, ensure_ascii=False)
    ATTACK_CACHE.update(techniques)
    print(f"[+] cached {len(techniques)} techniques -> {ATTACK_JSON}")


# ---------------------------------------------------------------------------
# SIEM probing (Elastic / Splunk) - best effort, skipped when unconfigured
# ---------------------------------------------------------------------------

def siem_probe(query, timeout=10):
    """Return (platform, hits, status_msg) or (None, None, reason) when unconfigured."""
    eurl, etok = os.environ.get("ARTEX_SIEM_ELASTIC_URL"), os.environ.get("ARTEX_SIEM_ELASTIC_TOKEN")
    surl, stok = os.environ.get("ARTEX_SIEM_SPLUNK_URL"), os.environ.get("ARTEX_SIEM_SPLUNK_TOKEN")
    if eurl:
        try:
            body = json.dumps({"size": 0, "query": {"query_string": {"query": query}}}).encode()
            req = urllib.request.Request(eurl.rstrip("/") + "/_search", data=body, method="POST")
            req.add_header("Content-Type", "application/json")
            if etok:
                req.add_header("Authorization", f"Bearer {etok}")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.load(resp)
            hits = data.get("hits", {}).get("total", {})
            return "elastic", hits.get("value", hits if isinstance(hits, int) else 0), "ok"
        except Exception as exc:  # noqa: BLE001
            return "elastic", None, f"error: {exc}"
    if surl:
        try:
            body = urllib.parse.urlencode({"search": query, "output_mode": "json"}).encode()
            req = urllib.request.Request(surl.rstrip("/") + "/services/search/jobs?exec_mode=oneshot",
                                         data=body, method="POST")
            if stok:
                req.add_header("Authorization", f"Bearer {stok}")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.load(resp)
            return "splunk", len(data) if isinstance(data, list) else 0, "ok"
        except Exception as exc:  # noqa: BLE001
            return "splunk", None, f"error: {exc}"
    return None, None, "no SIEM configured (ARTEX_SIEM_ELASTIC_URL / ARTEX_SIEM_SPLUNK_URL)"


# ---------------------------------------------------------------------------
# Sigma rule generation from the embedded mapping
# ---------------------------------------------------------------------------

def sigma_rule(ttp_id, info):
    """Build a minimal-but-realistic Sigma YAML without a yaml library."""
    ls = info["logsource"]
    selection_lines = []
    for name, expr in info["sel"].items():
        # expr is either 'k: v' style or a field-contains pseudo DSL we serialize plainly
        selection_lines.append(f"  {name}:")
        selection_lines.append(f"      - {expr}")
    conds = list(info["sel"].keys())
    detection = " or ".join(conds)
    return f"""title: ARTEX Candidate - {info['name']} ({ttp_id})
id: {ttp_id.lower().replace('.', '-').replace('/', '-')}
status: experimental
description: >
  Candidate detection rule generated by ARTEX purple_check.py for MITRE ATT&CK
  {ttp_id} ({info['name']}). Validate in your environment before deploying.
author: ARTEX (automated purple teaming)
date: {datetime.now(timezone.utc).strftime('%Y-%m-%d')}
references:
  - https://attack.mitre.org/techniques/{ttp_id.replace('.', '/')}/
tags:
  - attack.{info['tactic'].lower().replace(' ', '_')}
  - attack.{ttp_id}
logsource:
  product: {ls['product']}
  service: {ls['service']}
  category: {ls['category']}
detection:
  selection:
{chr(10).join(selection_lines)}
  condition: {detection}
falsepositives:
  - Administrative tooling (verify before tuning)
  - Legitimate operators using the same commands
level: high
"""


def resolve_ttp(args):
    """Return (ttp_id, info, attack_meta) for the given --ttp input."""
    raw = (args.ttp or "").strip()
    load_attack_cache()
    # direct id hit in KB
    if raw.upper() in TTPS:
        tid = raw.upper()
        return tid, TTPS[tid], ATTACK_CACHE.get(tid)
    # try to find the technique inside the cached full ATT&CK bundle first
    up = raw.upper()
    if up in ATTACK_CACHE:
        meta = ATTACK_CACHE[up]
        info = TTPS.get(up) or dict(
            name=meta.get("name") or up, tactic=(meta.get("tactics") or [{}])[0].get("phase_name", "unknown"),
            platform=(meta.get("platforms") or ["unknown"])[0].lower() if meta.get("platforms") else "unknown",
            benign="(reference-only) benign execution pattern not pre-mapped; "
                   "design a read-only validation command before running anything",
            logsource=dict(product="linux" if "linux" in str(meta.get("platforms", "")).lower() else "windows",
                           service="auditd" if "linux" in str(meta.get("platforms", "")).lower() else "sysmon",
                           category="process_creation"),
            fields=["comm", "exe", "key"], sel={"select_generic": f"comm: '{(meta.get('name') or 'unknown').split()[0].lower()}'"},
        )
        return up, info, meta
    # fuzzy match on the embedded KB names / free-text description
    needle = raw.lower()
    for tid, info in TTPS.items():
        hay = f"{info['name']} {info['tactic']}".lower()
        if needle in hay or any(w in hay for w in needle.split() if len(w) > 3):
            return tid, info, ATTACK_CACHE.get(tid)
    return None, None, None


def main(argv=None):
    ap = argparse.ArgumentParser(description="ARTEX purple teaming: TTP -> detection verification + Sigma candidate")
    ap.add_argument("--ttp", help="MITRE technique id (e.g. T1078.003) or free-text description")
    ap.add_argument("--mitre", action="store_true", help="consult the cached MITRE ATT&CK bundle for metadata")
    ap.add_argument("--update", action="store_true", help="refresh purple/data/attack.json from MITRE CTI")
    ap.add_argument("--list-ttps", action="store_true", help="list embedded TTPs and exit")
    ap.add_argument("--executed", action="store_true", help="the agent already executed the (benign) TTP")
    ap.add_argument("--evidence", default="", help="evidence snippet from execution (stdout, event id, log line)")
    ap.add_argument("--out", default=os.path.join(HERE, "report.json"), help="report output path")
    ap.add_argument("--siem-query", default="", help="override the generated SIEM query")
    args = ap.parse_args(argv)

    if args.update:
        update_attack_cache()

    if args.list_ttps:
        for tid, info in sorted(TTPS.items()):
            print(f"{tid:12} {info['tactic']:20} [{info['platform']:8}] {info['name']}")
        return 0

    if not args.ttp:
        ap.error("--ttp is required (or use --list-ttps)")

    ttp_id, info, meta = resolve_ttp(args)
    if not ttp_id:
        print(f"[!] no mapping found for: {args.ttp!r} (use --update then retry, "
              f"or --list-ttps for the embedded base)", file=sys.stderr)
        return 2

    detected = None
    siem = {"platform": None, "status": "skipped"}
    query = args.siem_query or f'"{ttp_id}" OR "{info["name"]}"'
    platform, hits, status = siem_probe(query)
    if platform is None:
        siem["status"] = status
    else:
        siem.update({"platform": platform, "status": status})
        if hits is not None:
            detected = hits > 0
            siem["hits"] = hits

    sigma_yaml = sigma_rule(ttp_id, info)
    report = {
        "ttp": ttp_id,
        "technique": info["name"],
        "executed": bool(args.executed),
        "detected": detected,
        "evidence": args.evidence,
        "sigma_rule_yaml": sigma_yaml,
        "detection_gap": bool(args.executed) and detected is not True,
        "siem": siem,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
    if args.mitre and meta:
        report["mitre"] = {k: meta.get(k) for k in ("id", "name", "description", "platforms")}

    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)
    print(f"[+] technique: {ttp_id} - {info['name']} ({info['tactic']})")
    print(f"[+] executed: {report['executed']} | detected: {detected} | gap: {report['detection_gap']}")
    print(f"[+] sigma candidate -> {args.out}")
    if not args.executed:
        print("[i] run the benign execution first (see --executed / --evidence)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
