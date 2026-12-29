# Phase 8 — Lateral Movement

## Purpose
Use credentials, sessions, and pivots to expand from the initial foothold toward
the objectives: more hosts, higher-value zones, the crown-jewel network.

## Key activities checklist
- [ ] Choose targets from the pivot map: DCs, file servers, CI/CD, backup
      servers, management planes (they unlock everything else).
- [ ] Reuse identities appropriately: pass-the-hash, pass-the-ticket, Kerberos
      delegation, SSH keys, service account creds — pick per-protocol.
- [ ] Pivot through firewalled segments via socks/relay tunnels when needed.
- [ ] Track every hop: from where, to where, with which identity, how proven.
- [ ] Watch for reuse of the same cred — map the blast radius honestly.
- [ ] Reach domain dominance or objective-host access if authorized.

## Tools to prefer
- `netexec` for SMB/WinRM/MSSQL/RDP auth attempts with captured credentials
  (careful with account lockouts; single-attempt per cred unless authorized).
- `certipy` for ADCS-based identity escalation across domains.
- `bloodhound-ce` re-collected from the new vantage point — the graph changes
  as you move; stale graphs send you the wrong way.
- `msf` route/socks modules for pivoting and relayed sessions.
- Native remote-execution primitives (schtasks / WMI / systemd units) where
  tools would drop files and trip EDR.

## Exit criteria
**Phase is done when:** the reachable network is either fully explored to the
extent the RoE allows, the objective/target zone is reached (or definitively
unreachable with reasons), and the hop map + credential-use map are recorded.

## RoE reminders
- Credential spraying and lockout risk: one attempt per credential per protocol
  unless the RoE explicitly authorizes spray.
- Never move through third-party/shared infrastructure not in scope.
- Every hop is a footprint — keep them minimal and documented.

## MITRE ATT&CK mapping
Tactic: **Lateral Movement (TA0008)**.
- T1021 Remote Services · T1550 Use Alternate Authentication Material
- T1210 Exploitation of Remote Services · T1570 Lateral Tool Transfer
