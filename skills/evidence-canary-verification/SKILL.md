---
name: evidence-canary-verification
description: Prove IDOR/access-control/XSS/SSRF/SQLi findings with deterministic canaries - dual test accounts, owner-only private values, replay-as-anonymous, one-time callbacks. Load when verifying a suspected authz or injection finding before reporting it, so the claim is reproducible evidence rather than model inference.
---

# Canary-Based Evidence Verification

A finding is only real when a **deterministic check** confirms it. Do not trust the model's reading of a response — construct an experiment whose outcome (a canary value) the model could not have guessed.

---

## Scope & Authorization reminder

| Rule | Detail |
|---|---|
| Test accounts only | Use the engagement's test accounts (or operator-provided accounts). Never verify against a real user's data. |
| Restore on change | If verification writes a field, restore it immediately and log the before/after values. |
| One-time payloads | SSRF callbacks and XSS canaries: single-use, harmless (no payloads that persist or alert third parties). |
| No data hoarding | Match 1 canary value, not whole datasets. |

---

## Methodology

### Principle: canary = value only the experiment could produce
1. Before the exploit, obtain or inject a **unique marker** (random token, generated username, unique email, injected numeric value) that the response would only contain if the bug is real.
2. The verification check is: *canary present in result?* — a binary the agent cannot confabulate.

### IDOR / access control (the strongest pattern)
1. **Account A (owner)** : create/own an object containing a canary value (e.g. note body, profile field, order id + generated secret).
2. **Account B (attacker)** : request A's object by ID. Check: does B's response contain A's canary?
3. **Anonymous** : replay the same request with no session. Anonymous should fail — if it succeeds, severity jumps.
4. **Negative control** : B requests a *nonexistent* ID — confirm the endpoint distinguishes (404 vs 200-with-empty), so the canary match is not a listing leak.
5. If the bug requires a state change to prove (e.g. role update), write a harmless field, re-test, then **restore** and log both values.

### XSS (stored/reflected)
1. Payload with a unique canary: `<img src=x onerror="fetch('/x?c=UNIQ')">` where UNIQ is agent-generated.
2. Verify in a headless browser (playwright tool) — check the outbound request with `?c=UNIQ` arrived. The console/exec output alone is weaker evidence; the canary round-trip is the proof.

### SSRF
1. Run a one-time listener (local HTTP server or the operator's webhook endpoint in scope).
2. Trigger the fetch with URL `http://<listener>/<UNIQ>`. Proof = listener received exactly one hit carrying UNIQ.
3. For internal-only SSRF: canary = metadata API header value or internal service banner — document it, don't exfiltrate secrets.

### SQLi / command injection
1. **Boolean/timed canary** : craft two queries identical except one condition (e.g. `AND 1=1` vs `AND 1=2`), compare responses; for time-based use a fixed sleep and repeat 2–3×.
2. **Data canary** : extract ONE value that should be secret (e.g. admin email hash, one table name via error) — never the whole table.
3. **Command injection** : payload computes `$(echo UNIQ)` or concatenates two agent-chosen numbers — the arithmetic result in output proves execution, not echo.

### Report format (per finding)
```
Claim: <one sentence>
Canary: <what value, how generated>
Experiment: A→B replay / anon replay / headless exec / listener hit / timed diff
Expected if bug: <canary appears>
Observed: <evidence excerpt + request/response IDs>
Controls run: <negative control, restore log>
```

### When verification fails
A failed verification downgrades the finding to "suspected" in the report — say so explicitly. Never inflate confidence without the canary round-trip.
