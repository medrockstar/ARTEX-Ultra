# Phase 2 — Recon

## Purpose
Build the target's external picture without touching it directly: attack
surface, organization structure, exposed names, leaked credentials, public docs.

## Key activities checklist
- [ ] Map root domains → subdomains → IPs (passive sources first).
- [ ] Certificate transparency, ASN/WHOIS, historical DNS, public code leaks.
- [ ] Collect employee names, emails, roles (recon for later social/creds paths).
- [ ] Identify exposed documents, S3/GitHub leaks, .git directories, backups.
- [ ] Note third parties / SaaS footprint (identity providers, VPN portals).

## Tools to prefer
- `nmap` only with light/non-intrusive timing if footprint confirmation is
  needed (`-sT -p 80,443` style spot checks), heavy scans wait for enum.
- `httpx` (or `httpx`-style probers) to confirm which hostnames resolve to live
  web services without aggressive scanning.
- Certificate transparency aggregators and passive DNS for subdomain discovery.

## Exit criteria
**Phase is done when:** a consolidated target picture exists — in-scope
subdomains/hosts resolved, live services shortlisted, org/employee map noted,
and the highest-value external surface identified — all recorded as notes or
facts before moving into hands-on enumeration.

## RoE reminders
- Passive recon (OSINT) still counts as engagement activity: stay in scope for
  everything you record and reuse.
- Rate-limit anything that queries third parties (crt.sh, CT logs) politely.
- Never probe hosts that resolved ambiguously into out-of-scope ranges.

## MITRE ATT&CK mapping
Tactic: **Reconnaissance (TA0043)**.
- T1595 Active Scanning · T1592 Gather Victim Host Information
- T1589 Gather Victim Identity Information · T1590 Gather Victim Network Information
- T1596 Search Open Technical Databases
