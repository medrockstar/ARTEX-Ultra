---
name: purple-team
description: Automated purple teaming - select a MITRE ATT&CK TTP in scope, execute a benign safety-checked version of it, verify whether the SIEM/EDR detected it, generate the missing Sigma detection rule, and report the gap with evidence. Use when the engagement includes detection engineering, purple team validation, "test our detections", "are we monitored for X", control validation, or attack simulation with feedback.
---

# Purple Team (Offense + Defense, Unified)

Controlled execution of adversarial techniques against an **authorized** scope
to measure and improve detection coverage. This skill explicitly requires a
signed Rules of Engagement (RoE) before any execution — purple teaming is
*not* stealthy red teaming; the defenders are notified partners.

---

## Scope & Authorization (MANDATORY before any action)

| Scope | Allowed | Forbidden |
|---|---|---|
| Execution | Benign, safety-checked variants of a TTP (read-only commands, simulated log lines, lab VMs) | Any destructive action, real exfiltration, real credential theft, production data modification |
| Coordination | Purple exercise with explicit client agreement and agreed time windows | Unannounced execution, exceeding RoE scope or time window |
| Data | Metadata, log lines, event IDs, non-sensitive evidence | Reading credentials/PII/secrets (even to "test" — use placeholders) |
| Output | Detections, Sigma rules, gap reports | Sharing customer logs outside the engagement |

**Hard rules:**
1. No RoE = no execution. Analysis-only mode is still allowed (phase 3-5 with
   `--executed` omitted).
2. Every TTP execution must use the *benign* reference command from
   `purple/purple_check.py` (or an equivalent read-only variant). Never run
   the offensive primitive in production.
3. If the exercise touches real credentials, tokens, or data beyond metadata:
   **stop and ask the user.**

---

## Methodology (5 phases)

### Phase 1 — TTP Selection (MITRE ATT&CK mapping)

1. Align candidate techniques with the RoE scope (assets, OS, log sources
   actually deployed: Sysmon? auditd? EDR?).
2. Prioritize techniques matching the client's crown jewels (credential access,
   persistence, lateral movement over generic discovery).
3. Resolve the technique:
   ```bash
   python3 purple/purple_check.py --list-ttps
   python3 purple/purple_check.py --ttp T1078.003 --mitre    # metadata from cached ATT&CK bundle
   python3 purple/purple_check.py --update                   # refresh purple/data/attack.json (dedup)
   ```

### Phase 2 — Controlled Execution (benign only)

1. Use the `benign` reference command of the mapped TTP (read-only: e.g.
   T1078.003 → `grep auth.log`, T1053.003 → `crontab -l`, T1087 → `net user`).
2. Never execute the real offensive primitive (`mimikatz`, `wevtutil cl`,
   process injection...) — those are listed as *reference-only* in the KB.
3. Capture stdout / event IDs / log lines as **evidence** for phase 3.
4. Time-box inside the RoE window; log start/stop.

### Phase 3 — Detection Verification

```bash
python3 purple/purple_check.py --ttp T1078.003 --executed \
    --evidence "session opened for user backup on auth.log" \
    --out purple/report.json
```
- If `ARTEX_SIEM_ELASTIC_URL` / `ARTEX_SIEM_SPLUNK_URL` are configured, the tool
  queries the SIEM for existing coverage of the technique.
- If no SIEM is configured, verification is "prepared" — the Sigma candidate is
  the deliverable and the human analyst confirms coverage manually.

### Phase 4 — Gap Analysis + Remediation (the deliverable)

- `detection_gap: true` → the TTP executed but no existing rule fired.
- Deliver the generated `sigma_rule_yaml` (from `purple/report.json`) as the
  candidate rule for the client to tune and deploy.
- Validate the candidate:
  ```bash
  python3 purple/sigma-scaffold.py purple/report.json
  ```
- Suggest tuning: falsepositive sources, target SIEM field names, and one
  concrete next technique to test.

### Phase 5 — Report

`purple/report.json` contains: ttp, technique, executed, detected, evidence,
sigma_rule_yaml, detection_gap. Summarize as a table:

| TTP | Executed | Detected | Gap | Sigma delivered |
|---|---|---|---|---|
| T1078.003 | yes | no | yes | yes (experimental) |

---

## Verification

- `purple/purple_check.py --list-ttps` lists the embedded TTP base.
- `--mitre` consults the cached ATT&CK bundle (`purple/data/attack.json`); run
  `--update` first if the cache is empty.
- SIEM probe only runs when env vars are set; otherwise status is "skipped"
  and `detected` stays `null` (unknown ≠ not-detected — say so in the report).
- Every generated Sigma rule passes `sigma-scaffold.py` with zero errors.

## Common failures

- **No mapping found** → technique not in the 25-TTP base; run `--update` and
  retry, or keep analysis-only mode.
- **SIEM unreachable / 401** → check `ARTEX_SIEM_*_URL` and token; the tool
  reports the error and continues without detection verification.
- **Execution outside RoE window** → stop, mark the TTP as not executed, do not
  fabricate evidence.
- **Rule validated but never fires in SIEM** → field names differ per source;
  map Sigma fields to the client's actual schema (ECS, auditd keys) before deploy.

## Definition of done

- [ ] RoE confirmed (or analysis-only mode explicitly stated)
- [ ] ≥1 TTP resolved, benignly executed with evidence captured
- [ ] Detection status recorded (detected / not detected / null-unknown)
- [ ] Sigma candidate generated and validated by sigma-scaffold.py
- [ ] purple/report.json written with detection_gap computed
- [ ] Gap table delivered with one prioritized remediation
