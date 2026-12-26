---
name: target-sensitivity
description: Adaptive rate limiting — profile target sensitivity (WAF, rate limiting, honeypot) BEFORE any aggressive scan, then auto-tune tool concurrency and delay (ffuf, nmap, nuclei, sqlmap) to match. Use before fuzzing, brute force, directory scanning, or any high-volume probing of an authorized target.
---

# Target Sensitivity (Adaptive Rate Limiting)

Before any aggressive scan, profile the target: **is there a WAF? Is there rate limiting? Is it a honeypot?** Then tune every tool to match. Never DoS the client's own infrastructure.

---

## Scope & Authorization (RoE)

| Rule | Detail |
|---|---|
| Authorized targets only | Profile only hosts explicitly in scope. Never probe adjacent/partner/out-of-scope domains. |
| Benign probes only | WAF detection uses classic benign trigger strings (XSS/SQLi/LFI-shaped). No exploitation, no payload delivery, no destructive requests. |
| Low volume by design | This profiling phase is ≤ ~20 HTTP requests + ≤ ~15 TCP connects. If a host cannot tolerate that, stop. |
| No bypass work here | Detecting a WAF is in scope; bypassing it is a separate, explicitly-authorized step. |
| Record everything | Save the verdict JSON and every tool config derived from it. |

---

## Roadmap

```
Phase 1 Probe (target-sensitivity.py) → verdict JSON
  → Phase 2 Read verdict (sensitivity / waf / ratelimit / honeypot)
  → Phase 3 Tune tools (ffuf, nmap, nuclei, sqlmap) from recommendations
  → Phase 4 Guardrails (WAF → stealth; honeypot → STOP)
```

---

## Phase 1 — Probe

```bash
python3 arsenal/bin/target-sensitivity.py https://<target> \
  -p 22,80,443,8080,8443 -r 6 -i 1.5 -o recon/sensitivity.json
```

- `-r`/`-i`: number of benign rate-limit probes and spacing (keep ≥1.5s spacing by default).
- The probe sends: (a) benign trigger-shaped payloads to surface WAF blocks, (b) spaced benign GETs to detect 429/throttle/captcha, (c) TCP banner checks for honeypot signatures.
- **STOP and ask the user if the target is not confirmed in scope.**

## Phase 2 — Read the verdict

```json
{"sensitivity": "high|medium|low", "waf": "Cloudflare|null", "ratelimit": "detected|none",
 "honeypot": "suspected|no", "recommended_concurrency": 4, "recommended_delay_ms": 800}
```

| Signal | Meaning |
|---|---|
| `sensitivity: high` | WAF present or honeypot suspected — maximum caution. |
| `sensitivity: medium` | Rate limiting detected — stay under the observed threshold. |
| `sensitivity: low` | No protections observed — still keep normal scan hygiene. |
| `waf` | Named engine (ModSecurity/Cloudflare/AWS WAF/Imperva) or `unknown-block` (403s with no signature). |

## Phase 3 — Tune tools

Map the recommendations onto every tool you run afterward:

| Tool | Flag | Use |
|---|---|---|
| ffuf | `-rate <req/s> -t <concurrency>` | `recommended_concurrency` for `-t`; derive `-rate` ≈ `concurrency * 1000 / delay_ms` |
| nmap | `--max-rate <r> --max-retries <n>` | Derive rate from delay; drop retries to 1–2 on high sensitivity |
| nuclei | `-rl <rps> -c <concurrency> -bs <bulk>` | `-c` = `recommended_concurrency`; `-rl` from delay |
| sqlmap | `--delay=<s> --threads=<n>` | `--threads` ≤ `recommended_concurrency`; `--delay` = delay_ms/1000 (min 0.5) |
| httpx / dirsearch / feroxbuster | `-rate-limit`, `-t`, `-s` | Same mapping |

Worked example for verdict `{"recommended_concurrency": 4, "recommended_delay_ms": 800}`:

```bash
ffuf -u https://t/FUZZ -w wordlist.txt -t 4 -rate 5        # ≈ 4*1000/800
nmap  --max-rate 5 --max-retries 1 <target>
nuclei -l urls.txt -rl 5 -c 4
sqlmap -u "https://t/x?id=1" --delay=1 --threads=4
```

Apply the recommendation to **every** subsequent tool run against this host — one untuned fuzzer undoes the whole profile.

## Phase 4 — Guardrails

| Condition | Action |
|---|---|
| `waf` is not null | Switch to stealth mode: slow rates, custom UA rotation, prefer passive recon, avoid noisy dir-brute. |
| `honeypot: suspected` | **STOP all activity. Alert the user immediately.** A honeypot means the environment may be adversarial or misattributed; do not proceed to exploitation. |
| `sensitivity: high` | Halve the recommendation before starting; re-profile after any 429/403 burst. |
| New 429/403 observed mid-scan | Abort the current tool, re-run Phase 1, retune before resuming. |
| Verdict says `unknown-block` | Treat as WAF present (high sensitivity) until proven otherwise. |

---

## Verification

- [ ] `python3 -m py_compile arsenal/bin/target-sensitivity.py` passes
- [ ] `python3 arsenal/bin/target-sensitivity.py --help` exits 0
- [ ] `python3 arsenal/bin/test_target_sensitivity.py` passes (WAF fixtures parsed correctly)
- [ ] Verdict JSON contains all six required keys before any tool tuning
- [ ] Every subsequent tool command includes the tuned rate/concurrency flags
- [ ] Honeypot suspicion halted all activity and was surfaced to the user

## Common failures

| Symptom | Fix |
|---|---|
| `error: base_url must be http(s)://host[:port]` | Pass a full URL with scheme, not a bare hostname. |
| All probes return status 0 | DNS/egress blocked or target down; do not conclude "low sensitivity" from zero data. |
| WAF = `unknown-block` | 403s present but no vendor signature; treat as WAF, try one more benign probe class before escalating. |
| Rate-limit probe flips verdict mid-engagement | Throttles are often dynamic; re-profile after bursts and lower rates. |
| Banner grab empty on all ports | TCP egress filtered — honeypot check is inconclusive, do not claim "no honeypot". |

## Definition of done

- [ ] Verdict JSON produced, saved, and read by the agent before any aggressive scan
- [ ] Tools retuned per Phase 3 mapping and the tuning recorded with the scan commands
- [ ] Guardrails honored (WAF → stealth; honeypot → STOP + user alert)
- [ ] Tests green: py_compile + `--help` + unit tests on WAF/ratelimit/verdict parsing
- [ ] Client infrastructure not degraded at any point (no 5xx storm, no DoS)
