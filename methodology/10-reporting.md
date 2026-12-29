# Phase 10 — Reporting

## Purpose
Convert the engagement into remediation value: findings with evidence and impact,
clear reproduction steps, prioritized fixes — plus a clean hand-back of the
target environment.

## Key activities checklist
- [ ] Consolidate every finding (deduplicated, verified) with: severity, asset,
      evidence, reproduction steps, business impact, remediation.
- [ ] Structure by severity and by kill chain (link chains of findings into the
      attack narrative where they formed one).
- [ ] Include the executive summary: scope, what was achieved, top risks.
- [ ] Attach the phase timeline (task_phases) as the engagement's audit trail.
- [ ] Clean up: remove payloads/agents/sessions per RoE; document every change
      made to the environment (accounts, tickets, files).
- [ ] Hand-back note: what the customer must rotate/reset (any creds touched).

## Tools to prefer
- The platform's own finding/report tools (report_finding, chains) — the report
  pipeline consumes structured findings, not prose notes.
- `bloodhound-ce` graph exports as appendix evidence for AD findings.
- Timeline exports from the phase engine for the audit trail.

## Exit criteria
**Phase is done when:** every verified finding is written with evidence and
remediation, the executive summary and audit trail exist, cleanup is confirmed
documented, and the engagement is formally closed.

## RoE reminders
- Reports go to the authorized recipients only — never to anyone else.
- Sensitive evidence (creds, dumps) stays in the agreed secure storage or is
  referenced, not embedded.
- The report is the engagement's legacy: inaccurate claims in it outlast the
  pain of double-checking them now.

## MITRE ATT&CK mapping
Reporting is not adversary behaviour, so it has no ATT&CK coverage. Map each
confirmed finding to the technique(s) of the phase it was proven in (see that
phase doc) so the client report carries ATT&CK technique IDs.
