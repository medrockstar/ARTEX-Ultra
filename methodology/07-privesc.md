# Phase 7 — Privilege Escalation

## Purpose
Escalate local privileges on each compromised host (user → SYSTEM / root /
domain-privileged) to unlock host-level secrets and the paths that lateral
movement depends on.

## Key activities checklist
- [ ] Local: kernel versions, misconfigured services, writable paths, scheduled
      tasks, Docker/container escapes, SUID/capabilities on Linux; services,
      tokens, AlwaysInstallElevated, UAC-bypass candidates on Windows.
- [ ] Domain: Kerberoastable SPNs, ASREPRoastable users, delegation
      misconfigurations, ADCS templates (ESC1–ESC8), GPP leftovers.
- [ ] Validate each path is actually exploitable here (versions/patches).
- [ ] Execute the safest working path; record before/after identity.
- [ ] Immediately harvest what the new level unlocks (LSA/DKIM secrets, SAM,
      LSASS, /etc/shadow, keytabs) — stage for looting/lateral.

## Tools to prefer
- `netexec` for Kerberoasting/ASREPRoasting/ADCS abuse from a domain foothold.
- `certipy` for ESC1–ESC8 exploitation to domain-level identity.
- `bloodhound-ce` to find the shortest path from current identity to targets.
- `msf` local exploit suggesters, Linux privesc checklists (linpeas-class logic)
  when local checks are appropriate.

## Exit criteria
**Phase is done when:** every reachable privilege level has been attempted with
the recorded result — escalated (with proof) or explicitly not possible (with
the reason). Harvested high-value creds/secrets are staged for the next phases.
If no foothold exists at all, this phase is legitimately skipped with that note.

## RoE reminders
- Escalation exploits that can crash the host (kernel exploits) need explicit
  authorization; prefer safe-config exploits first.
- Credential dumping is allowed only to the extent the RoE and data-handling
  rules permit — dump what you need, prove what you dumped, don't warehouse it.

## MITRE ATT&CK mapping
Tactic: **Privilege Escalation (TA0004)**.
- T1068 Exploitation for Privilege Escalation · T1078 Valid Accounts
- T1548 Abuse Elevation Control Mechanism · T1055 Process Injection
