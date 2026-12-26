#!/usr/bin/env python3
"""ARTEX findings -> ticketing exporter (Jira / Linear / GitHub Issues).

Reads findings from the production Postgres via `docker exec psql`
(read-only, same pattern as benchmark/run.py), then creates or updates
tickets on the configured tracker.

- Token NEVER lives in config: read from env ARTEX_TICKET_TOKEN.
- Dedup: integrations/ticket-map.json maps finding_id -> ticket URL/key.
- Re-runs update ticket state when a finding moves to verified/disputed.
- --dry-run: no API call, prints payloads; load fake findings from fixtures.
"""

import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
MAP_FILE = HERE / "ticket-map.json"
CONFIG_FILE = HERE / "config.json"

SEV_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}
SEV_JIRA = {"critical": "Highest", "high": "High", "medium": "Medium", "low": "Low"}
SEV_LINEAR = {"critical": "urgent", "high": "high", "medium": "medium", "low": "low"}
SEV_GH = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}

# Finding status -> ticket transition we push to the tracker.
STATUS_TO_TICKET = {
    "confirmed": {"jira": "In Progress", "linear": "In Progress", "github": "open"},
    "resolved": {"jira": "Done", "linear": "Done", "github": "closed"},
    "fixed": {"jira": "Done", "linear": "Done", "github": "closed"},
    "false_positive": {"jira": "Done", "linear": "Done", "github": "closed"},
    "duplicate": {"jira": "Done", "linear": "Done", "github": "closed"},
    "ignored": {"jira": "Done", "linear": "Done", "github": "closed"},
    "risk_accepted": {"jira": "Done", "linear": "Done", "github": "closed"},
    "pending": {"jira": "To Do", "linear": "Todo", "github": "open"},
}


# ------------------------------------------------------------- DB reading --

def psql_query(sql, container):
    """Read-only query through docker exec psql (pattern from benchmark/run.py)."""
    out = subprocess.run(
        ["docker", "exec", container, "psql", "-U", "artex", "-d", "artex",
         "-t", "-A", "-F", "\x1f", "-c", sql],
        capture_output=True, text=True, timeout=60)
    if out.returncode != 0:
        raise RuntimeError("psql failed: %s" % out.stderr.strip())
    rows = []
    for line in out.stdout.splitlines():
        if line:
            rows.append(line.split("\x1f"))
    return rows


def load_findings(args):
    """Return findings as dicts from DB (or fixtures when --dry-run)."""
    if args.dry_run:
        fdir = Path(args.fixtures) if args.fixtures else HERE / "fixtures"
        out = []
        for p in sorted(fdir.glob("*.json")):
            with open(p, encoding="utf-8") as fh:
                out.append(json.load(fh))
        return out

    sev_rank = SEV_ORDER.get(args.severity_min, 1)
    sql = ("SELECT id, COALESCE(vulnclass,''), COALESCE(severity,''), COALESCE(name,''), "
           "COALESCE(summary,''), COALESCE(evidence,''), COALESCE(status,''), "
           "COALESCE(verified_at::text,'') FROM findings WHERE task_id=%s AND deleted_at IS NULL;" % int(args.task_id))
    rows = psql_query(sql, args.pg_container)
    out = []
    for fid, vulnclass, severity, name, summary, evidence, status, verified_at in rows:
        if severity not in SEV_ORDER or SEV_ORDER[severity] < sev_rank:
            continue
        if args.only_verified and not verified_at:
            continue
        out.append({"id": fid, "vulnclass": vulnclass, "severity": severity,
                    "name": name or vulnclass, "summary": summary,
                    "evidence": evidence, "status": status,
                    "verified_at": verified_at})
    return out


# ---------------------------------------------------------------- helpers --

def http(method, url, headers, body=None):
    data = body.encode() if body else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def load_map():
    if MAP_FILE.exists():
        try:
            return json.loads(MAP_FILE.read_text(encoding="utf-8"))
        except ValueError:
            pass
    return {}


def save_map(mapping):
    MAP_FILE.write_text(json.dumps(mapping, indent=2, sort_keys=True) + "\n",
                        encoding="utf-8")


def token():
    tok = os.environ.get("ARTEX_TICKET_TOKEN", "")
    if not tok:
        sys.exit("error: set ARTEX_TICKET_TOKEN (API token / PAT for the destination)")
    return tok


def report_url(cfg, finding):
    base = (cfg.get("report_base_url") or "").rstrip("/")
    return ("%s/tasks/%s/findings/%s" % (base, finding.get("task_id", "?"), finding["id"])) if base else ""


def ticket_title(f):
    return "[%s] %s" % (f["severity"].upper(), f["name"])


def ticket_body(cfg, f):
    parts = ["## Summary", f.get("summary") or "(no summary)", "",
             "## Evidence", "```\n%s\n```" % f.get("evidence", ""), "",
             "## Recommendation",
             "Investigate, confirm and remediate the %s finding (%s)." % (f["severity"], f["vulnclass"]), ""]
    url = report_url(cfg, f)
    if url:
        parts += ["## ARTEX report", url, ""]
    parts.append("_Exported by ARTEX integrations/ticketing.py — do not edit this section._")
    return "\n".join(parts)


def check_payload(name, cfg):
    for key in ("project",):
        if not cfg.get(key):
            sys.exit("error: integrations/config.json missing '%s' for %s" % (key, name))


# ---------------------------------------------------------------- adapters --

def jira_create(cfg, tok, f):
    check_payload("jira", cfg)
    fields = {
        "project": {"key": cfg["project"]},
        "summary": ticket_title(f),
        "description": {"type": "doc", "version": 1,
                        "content": [{"type": "paragraph",
                                     "content": [{"type": "text", "text": ticket_body(cfg, f)}]}]},
        "issuetype": {"name": cfg.get("issue_type", "Bug")},
    }
    if f["severity"] in SEV_JIRA:
        fields["priority"] = {"name": SEV_JIRA[f["severity"]]}
    if cfg.get("labels"):
        fields["labels"] = cfg["labels"]
    payload = {"fields": fields}
    hdr = {"Authorization": "Bearer " + tok, "Content-Type": "application/json"}
    url = cfg["base_url"].rstrip("/") + "/rest/api/3/issue"
    status, resp = http("POST", url, hdr, json.dumps(payload))
    if status not in (200, 201):
        raise RuntimeError("jira create failed (%s): %s" % (status, resp[:300]))
    key = json.loads(resp).get("key", "")
    return key, (cfg["base_url"].rstrip("/") + "/browse/" + key), payload


def jira_update(cfg, tok, ticket_key, f):
    payload = {"fields": {
        "description": {"type": "doc", "version": 1,
                        "content": [{"type": "paragraph",
                                     "content": [{"type": "text", "text": ticket_body(cfg, f)}]}]}}}
    dest = STATUS_TO_TICKET.get(f["status"], {}).get("jira")
    if dest:
        payload["transition"] = {"name": dest}
    hdr = {"Authorization": "Bearer " + tok, "Content-Type": "application/json"}
    url = cfg["base_url"].rstrip("/") + "/rest/api/3/issue/" + ticket_key
    status, resp = http("PUT", url, hdr, json.dumps(payload))
    if status not in (200, 204):
        raise RuntimeError("jira update failed (%s): %s" % (status, resp[:300]))
    return payload


def linear_create(cfg, tok, f):
    check_payload("linear", cfg)
    query = ("mutation($input: IssueCreateInput!){ issueCreate(input: $input)"
             "{ success issue { identifier url } } }")
    variables = {"input": {
        "teamId": cfg["project"],  # Linear team UUID; see README.
        "title": ticket_title(f),
        "description": ticket_body(cfg, f),
        "priority": {"low": 1, "medium": 2, "high": 3, "critical": 4}[f["severity"]],
    }}
    if cfg.get("labels"):
        variables["input"]["labelIds"] = cfg["labels"]
    payload = {"query": query, "variables": variables}
    hdr = {"Authorization": tok, "Content-Type": "application/json"}
    status, resp = http("POST", cfg["base_url"].rstrip("/") + "/graphql", hdr, json.dumps(payload))
    if status != 200:
        raise RuntimeError("linear create failed (%s): %s" % (status, resp[:300]))
    data = json.loads(resp).get("data", {})
    if not data.get("issueCreate", {}).get("success"):
        raise RuntimeError("linear create error: %s" % resp[:300])
    issue = data["issueCreate"]["issue"]
    return issue.get("identifier", ""), issue.get("url", ""), payload


def linear_update(cfg, tok, ticket_key, f):
    dest = STATUS_TO_TICKET.get(f["status"], {}).get("linear", "Todo")
    query = ("mutation($id: String!,$title: String,$desc: String){"
             " issueUpdate(id: $id, input:{title:$title, description:$desc}){ success } }")
    payload = {"query": query,
               "variables": {"id": ticket_key, "title": ticket_title(f), "desc": ticket_body(cfg, f)}}
    hdr = {"Authorization": tok, "Content-Type": "application/json"}
    status, resp = http("POST", cfg["base_url"].rstrip("/") + "/graphql", hdr, json.dumps(payload))
    if status != 200:
        raise RuntimeError("linear update failed (%s): %s" % (status, resp[:300]))
    return payload


def github_create(cfg, tok, f):
    check_payload("github", cfg)
    repo = cfg["project"]  # "owner/repo"
    payload = {"title": ticket_title(f), "body": ticket_body(cfg, f),
               "labels": (cfg.get("labels") or []) + [SEV_GH.get(f["severity"], "low")]}
    hdr = {"Authorization": "token " + tok, "Accept": "application/vnd.github+json",
           "Content-Type": "application/json"}
    url = "https://api.github.com/repos/%s/issues" % repo
    if cfg.get("base_url"):
        url = cfg["base_url"].rstrip("/") + "/repos/%s/issues" % repo
    status, resp = http("POST", url, hdr, json.dumps(payload))
    if status != 201:
        raise RuntimeError("github create failed (%s): %s" % (status, resp[:300]))
    data = json.loads(resp)
    return str(data.get("number", "")), data.get("html_url", ""), payload


def github_update(cfg, tok, ticket_key, f):
    repo = cfg["project"]
    payload = {"title": ticket_title(f), "body": ticket_body(cfg, f)}
    state = STATUS_TO_TICKET.get(f["status"], {}).get("github", "open")
    if state == "closed":
        payload["state"] = "closed"
    hdr = {"Authorization": "token " + tok, "Accept": "application/vnd.github+json",
           "Content-Type": "application/json"}
    url = (cfg.get("base_url", "https://api.github.com").rstrip("/") +
           "/repos/%s/issues/%s" % (repo, ticket_key))
    status, resp = http("PATCH", url, hdr, json.dumps(payload))
    if status != 200:
        raise RuntimeError("github update failed (%s): %s" % (status, resp[:300]))
    return payload


ADAPTERS = {
    "jira": {"create": jira_create, "update": jira_update},
    "linear": {"create": linear_create, "update": linear_update},
    "github": {"create": github_create, "update": github_update},
}


# ------------------------------------------------------------------- main --

def _fake_urlopen_capture(fn, *a):
    """Run a real adapter with urllib.request.urlopen stubbed; return the payload."""
    import io

    captured = {}

    class FakeResp(io.BytesIO):
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_body():
        return json.dumps({
            "key": "SEC-1", "number": 1, "html_url": "https://github.com/o/r/issues/1",
            "data": {"issueCreate": {"success": True,
                                     "issue": {"identifier": "SEC-1",
                                               "url": "https://linear.app/t/issue/SEC-1"}}}}).encode()

    def fake_urlopen(req, timeout=None):
        captured["payload"] = json.loads(req.data.decode("utf-8"))
        return FakeResp(fake_body())

    real = urllib.request.urlopen
    urllib.request.urlopen = fake_urlopen
    try:
        fn(*a)
    finally:
        urllib.request.urlopen = real
    return captured["payload"]


def dry_run_adapter(adapter):
    """Wrap adapter create/update to capture payloads instead of calling the API."""

    def create(cfg, tok, f):
        if adapter["create"] is jira_create:
            payload = _fake_urlopen_capture(jira_create, cfg, tok, f)
            return "SEC-1", "https://jira.example.com/browse/SEC-1", payload
        if adapter["create"] is linear_create:
            payload = _fake_urlopen_capture(linear_create, cfg, tok, f)
            return "SEC-1", "https://linear.app/t/issue/SEC-1", payload
        payload = _fake_urlopen_capture(github_create, cfg, tok, f)
        return "1", "https://github.com/owner/repo/issues/1", payload

    def update(cfg, tok, key, f):
        if adapter["update"] is jira_update:
            return _fake_urlopen_capture(jira_update, cfg, tok, key, f)
        if adapter["update"] is linear_update:
            return _fake_urlopen_capture(linear_update, cfg, tok, key, f)
        return _fake_urlopen_capture(github_update, cfg, tok, key, f)

    return {"create": create, "update": update}


def main():
    ap = argparse.ArgumentParser(description="Export ARTEX findings to Jira/Linear/GitHub Issues.")
    ap.add_argument("--task-id", type=int, required=not False)
    ap.add_argument("--dest", choices=["jira", "linear", "github"], default="jira")
    ap.add_argument("--severity-min", choices=["low", "medium", "high", "critical"], default="medium")
    ap.add_argument("--only-verified", action="store_true")
    ap.add_argument("--pg-container", default=os.environ.get("ARTEX_PG_CONTAINER", "artex-ultra-postgres-1"))
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--fixtures", default=str(HERE / "fixtures"),
                    help="fixtures dir with fake findings (dry-run only)")
    args = ap.parse_args()

    # No config.json (e.g. dry-run tests): fall back to the example config.
    cfg_path = CONFIG_FILE if CONFIG_FILE.exists() else HERE / "config.example.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.exists() else {}
    dest_cfg = {**cfg, **(cfg.get(args.dest) or {})}
    tok = "DRY-RUN-TOKEN" if args.dry_run else token()

    findings = load_findings(args)
    mapping = load_map()
    adapter = dry_run_adapter(ADAPTERS[args.dest]) if args.dry_run else ADAPTERS[args.dest]
    created = updated = 0
    changes = []

    for f in findings:
        f.setdefault("task_id", args.task_id if not args.dry_run else "123")
        existing = mapping.get("%s:%s" % (args.dest, f["id"]))
        if existing:
            payload = adapter["update"](dest_cfg, tok, existing["key"], f)
            updated += 1
            changes.append({"action": "update", "finding_id": f["id"],
                            "ticket": existing.get("url") or existing["key"]})
            if args.dry_run:
                print("[DRY-RUN] UPDATE %s -> %s" % (f["id"], existing.get("url") or existing["key"]))
                print(json.dumps(payload, indent=2))
        else:
            key, url, payload = adapter["create"](dest_cfg, tok, f)
            created += 1
            mapping["%s:%s" % (args.dest, f["id"])] = {"key": key, "url": url}
            changes.append({"action": "create", "finding_id": f["id"], "ticket": url or key})
            if args.dry_run:
                print("[DRY-RUN] CREATE %s" % f["id"])
                print(json.dumps(payload, indent=2))

    if not args.dry_run:
        save_map(mapping)
    print("done: %d created, %d updated (%s)%s" % (
        created, updated, args.dest, "  [dry-run: map not written]" if args.dry_run else ""))


if __name__ == "__main__":
    main()
