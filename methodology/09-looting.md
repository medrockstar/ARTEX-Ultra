# Phase 9 — Looting

## Purpose
Demonstrate real business impact from the access achieved: show exactly what an
attacker at this stage could take, per the RoE's data-handling rules — proof,
not theft.

## Key activities checklist
- [ ] Identify the highest-impact data/objects reachable (databases, source code,
      backups, key vaults, mail, credentials stores, domain dumps).
- [ ] Extract *minimal proof samples*: a few rows, one file, one secret — never
      bulk exfiltration unless explicitly authorized in the RoE.
- [ ] For AD dominance: demonstrate the path (DA/shadow admin, DCSync proof) and
      hash/credential disclosure per the RoE's permitted depth.
- [ ] Screenshot/hash/record evidence of each loot item: what, where, when, how
      it was reached (link to the exploitation chain).
- [ ] Quantify impact for the report: affected users/systems, data classes,
      regulatory exposure if relevant.

## Tools to prefer
- `netexec` / `secretsdump`-class tooling for AD credential material when
  authorized (DCSync proof).
- Native DB clients / API calls for data proof (keep the footprint tiny).
- `bloodhound-ce` output as impact narrative (paths to DA, to secrets).
- `nuclei`/known PoCs only for proof-of-access to data stores, not bulk pulls.

## Exit criteria
**Phase is done when:** the impact story is complete — for each objective: what
was reachable, what was proven (with evidence), what an attacker could realistically
take beyond the proof sample — and all evidence is packaged for reporting.

## RoE reminders
- Data handling rules apply hard here: encrypt, minimize, delete on schedule.
- Never modify or delete production data; looting is read-only by default.
- Anything discovered that looks like an *incident in progress* (not your doing)
  goes straight to the customer contact — stop and escalate.

## MITRE ATT&CK mapping
Tactics: **Collection (TA0009)** / **Credential Access (TA0006)** / **Exfiltration (TA0010)**.
- T1005 Data from Local System · T1119 Automated Collection
- T1003 OS Credential Dumping · T1552 Unsecured Credentials
- T1041 Exfiltration Over C2 Channel
