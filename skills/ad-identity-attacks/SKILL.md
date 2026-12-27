---
name: ad-identity-attacks
description: Active Directory / identity attack paths for authorized engagements - Kerberoasting, AS-REP roast, DCSync, delegation abuse, GPO/SYSVOL, LDAP/NTLM misconfig, tiering review. Load when the target is a Windows domain environment (lab or authorized pentest) and initial foothold or domain creds are available.
---

# Active Directory / Identity Attacks

Only for **lab/CTF or explicitly authorized** AD environments with a signed RoE. Requires existing domain context (creds, a joined machine, or network reachability to a DC).

---

## Scope & Authorization reminder

| Rule | Detail |
|---|---|
| Authorized domains only | Only the domain/forest named in the engagement. Never touch production DCs outside scope. |
| No destructive AD ops | No password resets, no group membership changes, no GPO edits, no account lockouts. Read + enumerate + demonstrate paths. |
| No data exfil beyond proof | Extract 1–3 hashes/TGTs as proof of path; do NOT dump full NTDS.dit, never export all credentials. |
| Stealth | Prefer read-only LDAP/Kerberos queries; avoid noisy scans (mass SMB/445 sweeps, password spray) unless authorized. |
| Cleanup | Remove temp files/staging dirs created on hosts you control; note them in the report. |

---

## Methodology

### Phase 1 — Recon (read-only)
1. Domain info: `Get-Domain` (PowerView), `netexec ldap <dc> --users/--groups` (credentialed, or anonymous where permitted), `ldapsearch` on 389/636.
2. Enumerate: users, groups, GPOs, OUs, trusts, SPNs (`Get-DomainSPNTickets`), AS-REP roastable accounts (`Get-DomainUser -UACFilter DONT_REQ_PREAUTH`).
3. BloodHound: run a collector from an authorized host only if the RoE covers AD enumeration (`SharpHound.exe -c All` or `bloodhound-python`); analyze graphs offline.

### Phase 2 — Credential attacks (proof-of-path, not dumping)
1. **Kerberoasting** : request TGS for SPN accounts (`GetUserSPNs.py -request`), crack offline only if the task allows; capture one crackable hash as proof.
2. **AS-REP roasting** : request AS-REP for pre-auth-disabled accounts (`GetNPUsers.py`), same rules.
3. **DCSync** : verify the right exists (`Get-DomainObjectACL -ResolveGUIDs` showing DS-Replication rights) and demonstrate on a lab DC only if explicitly authorized; prefer single-user proof (`--just-dc-user <one user>`).

### Phase 3 — Delegation abuse
1. Enumerate: `Get-DomainUser -TrustedToAuth` (constrained w/ protocol transition), unconstrained (`-AllowDelegation`), RBCD candidates (ACLs showing `GenericAll`/`WriteDACL` on a computer object).
2. Demonstrate the weakest sufficient proof: forwardable TGT via constrained delegation (`getST.py -impersonate`), or set RBCD on a lab machine you control.
3. Never keep stolen tickets long-term; discard after proof and note the technique.

### Phase 4 — GPO/SYSVOL/ACL abuse
1. GPP passwords in SYSVOL (`Get-GPPPassword`), readable SYSVOL scripts/tasks with embedded creds, logon scripts pointing to attacker-controllable paths.
2. ACL abuse paths: `GenericAll`/`GenericWrite`/`WriteOwner`/`WriteDACL` on privileged objects; `AddMember` on groups; `AllExtendedRights`/`User-Force-Change-Password`.
3. Misconfig: unconstrained delegation on Tier-0, LAPS not deployed (legacy admin password reuse), gMSA readable by broad groups.

### Phase 5 — Hardening review (blue-team deliverable)
Report each path with: MITRE ATT&CK ref, preconditions, evidence (tool output excerpt), remediation (Protected Users group, gMSA, LAPS, tiering, "Account is sensitive").

## Tools cheat-sheet
| Purpose | Tool |
|---|---|
| Enum (credentialed) | PowerView, netexec (`ldap`, `smb`), ldapsearch |
| Kerberos attacks | GetUserSPNs.py, GetNPUsers.py, getST.py (Impacket) |
| Graph analysis | BloodHound + SharpHound / bloodhound-python |
| Secrets in SYSVOL | Get-GPPPassword (PowerSploit) |
