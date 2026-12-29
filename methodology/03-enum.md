# Phase 3 — Enumeration

## Purpose
Turn the recon picture into concrete hosts, services, versions, directories,
users, and share/app inventories — the raw material every later phase consumes.

## Key activities checklist
- [ ] Port/service scan every in-scope host with version detection.
- [ ] Web: directory/file brute-force, tech fingerprinting, API surface (docs,
      versioned paths), parameter-rich endpoints, auth pages.
- [ ] AD/SMB/LDAP (if in scope): share listing, user enumeration, null sessions,
      DNS zone info, Kerberos user enum.
- [ ] Mail/SMTP, databases, message brokers, admin panels: identify versions and
      default/auth-less endpoints.
- [ ] Record everything as assets and facts — enumeration output that isn't
      persisted is lost for the next phase.

## Tools to prefer
- `nmap` full TCP sweep (`-sV --top-ports`, safe scripts only; `-sC` is fine,
  avoid `--script vuln` here) plus UDP for top talkers when in scope.
- `httpx` for web liveness, then directory brute-forcing and tech detection.
- `netexec` (successor of crackmapexec) for SMB/WinRM/MSSQL banner + share
  enumeration with null/anonymous sessions.
- `certipy` for AD certificate services discovery when AD is in scope.
- `bloodhound-ce` collection (read-only collectors) once any domain creds exist
  — even low-priv creds reveal the domain graph.

## Exit criteria
**Phase is done when:** every in-scope host has a service inventory, web apps
have directory/tech/version notes, AD or directory environments have a
user/share picture, and the inventory is persisted (assets + facts) for
vuln-analysis to consume.

## RoE reminders
- Enumeration is the loudest phase — stick to the agreed windows and rates.
- Do not run exploit-matching nmap scripts (`--script vuln/exploit`) yet.
- Credentialed enumeration needs creds you were given or already obtained.

## MITRE ATT&CK mapping
Tactics: **Reconnaissance (TA0043)** / **Discovery (TA0007)**.
- T1595.001 Scanning IP Blocks · T1595.002 Vulnerability Scanning
- T1046 Network Service Discovery · T1087 Account Discovery
