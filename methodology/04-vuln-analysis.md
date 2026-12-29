# Phase 4 — Vulnerability Analysis

## Purpose
Match the enumeration inventory against known and inferred weaknesses, verify
each candidate so exploitation doesn't waste time — this phase produces a
*validated* candidate list, not raw scanner noise.

## Key activities checklist
- [ ] Fingerprint versions against CVE databases for every enumerated service.
- [ ] Run authenticated-safe vulnerability scans where allowed.
- [ ] Web: test the classic classes (injection, auth bypass, IDOR, SSRF, XXE,
      deserialization, file upload, SSTI) on parameter-rich endpoints.
- [ ] AD: check Kerberoasting/ASREPRoasting candidates, GPP leftovers, MS17-010
      style legacy protocols, ADCS misconfigurations.
- [ ] Validate each candidate with a *minimal, safe* proof attempt or strong
      secondary evidence — record evidence with the candidate.
- [ ] Rank candidates: exploitability × impact × confidence.

## Tools to prefer
- `nuclei` for template-driven checks (use safe/low-damage templates first).
- `nmap --script vuln` now becomes acceptable if the RoE permits it.
- `netexec` for protocol-level vuln probes (smb signing, null sessions, Zerologon
  checks only if explicitly authorized — it can crash DCs).
- `certipy` for ADCS misconfiguration enumeration (ESC1–ESC8 candidates).
- `bloodhound-ce` analysis of the graph for shortest paths to privileged targets.

## Exit criteria
**Phase is done when:** every significant enumerated surface has a vuln verdict
(vulnerable / not vulnerable / untestable under RoE), validated candidates are
ranked, and the top list is persisted with evidence for the exploitation phase.

## RoE reminders
- Validation ≠ exploitation: keep proofs minimal and non-destructive here.
- Anything that could cause DoS (Zerologon, resource exhaustion) needs explicit
  authorization even if it is "just a check".
- Unverifiable-but-likely candidates are still recorded — as candidates.

## MITRE ATT&CK mapping
Tactic: **Reconnaissance (TA0043)**.
- T1595.002 Vulnerability Scanning · T1592 Gather Victim Host Information (software/version)
- T1596 Search Open Technical Databases (CVE / exploit databases)
