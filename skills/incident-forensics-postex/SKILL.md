---
name: incident-forensics-postex
description: Post-exploitation discipline and evidence handling - persistence mapping, exfiltration path analysis, log/timeline review, evidence preservation with chain-of-custody for RoE-compliant reporting. Load after initial access in an authorized engagement, or when the task asks for DFIR-flavored deliverables.
---

# Post-Exploitation & Forensic Discipline

After initial access on an **authorized** machine: demonstrate deeper impact while preserving evidence quality. The goal is a defensible report — every claim reproducible, every artifact traceable, nothing destroyed.

---

## Scope & Authorization reminder

| Rule | Detail |
|---|---|
| Authorized hosts only | Only systems in the engagement scope. Cleanup or restore anything changed; document every change. |
| Evidence-first | Capture before acting: full command output, file hashes, timestamps, screenshots. Never overwrite logs or artifacts. |
| No anti-forensics | Never delete logs, wipe history, tamper timestamps. (Standing policy: anti-forensics/untraceability is refused.) |
| Minimal persistence | Demonstrate persistence concepts only if explicitly authorized; prefer documentation over implantation, and remove anything created. |
| No exfiltration beyond proof | Copy 1–3 sample files as evidence; never bulk exfiltrate. |

---

## Methodology

### Phase 1 — Post-exploitation impact mapping
1. Privilege: current user context (`whoami /priv`, `sudo -l`), what the access enables (data reach, network position).
2. Data reach: enumerate accessible shares/DBs/filesystems read-only; identify 1–3 files proving sensitive-data access (config with creds masked, sample PII row).
3. Network position: routing from the foothold (internal subnets reachable, proxies, segmented vs flat) — feeds lateral-movement.

### Phase 2 — Persistence concepts (documentation over implantation)
1. Identify viable persistence: cron/systemd units, Run keys/scheduled tasks (Windows), SSH keys, service accounts, container sidecars.
2. Report as "attacker could install X" with the exact command and where it would land — install only if the task explicitly asks, then remove and log the removal.

### Phase 3 — Exfiltration path analysis
1. Map egress: which protocols leave the network (HTTPS proxy, DNS, SMTP), bandwidth available, DLP/CASB controls observed.
2. Demonstrate a minimal egress proof (e.g. one small file to an authorized collection endpoint) only if the RoE allows; otherwise document the path statically.

### Phase 4 — Timeline & evidence chain-of-custody
1. Chronology: order every action with timestamps (tool output, artifact mtimes) — this becomes the report timeline.
2. Hash every artifact (`sha256sum`) at capture time; store originals untouched; work on copies.
3. Chain of custody: for each artifact record when/where/how it was captured and by whom (tool + command). Keep sensitive values masked in the report but note their location.

### Phase 5 — Log/timeline review (DFIR-flavored)
1. On hosts you control or where review is in scope: read (never modify) auth logs, shell history, scheduled tasks, startup items to understand detection opportunities.
2. Identify what the blue team would see (EDR alerts, auth failures, new processes) — include "detection opportunities" in the report: what a defender should alert on.

### Report
Structure: initial access → privilege → persistence options (documented) → data reach evidence → egress path → detection opportunities → cleanup log (everything changed and restored). Every claim paired with artifact + hash.
