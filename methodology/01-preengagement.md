# Phase 1 — Pre-engagement

## Purpose
Lock down scope, authorization, and rules of engagement before a single packet
is sent. Nothing in later phases is defensible without this one.

## Key activities checklist
- [ ] Confirm the written authorization (SOW / engagement letter) covers every
      target in scope, with dates and emergency contacts.
- [ ] Enumerate scope: which domains, IP ranges, hosts, and apps are in — and
      explicitly what is OUT of scope.
- [ ] Record rules of engagement: permitted attack times/windows, forbidden
      techniques (e.g. no DoS, no social engineering, no physical), data
      handling rules for anything sensitive that is touched.
- [ ] Identify target owner / security contact and escalation path.
- [ ] Verify detection notification requirements (should the SOC be warned?).
- [ ] Set up working notes: what the engagement's goals and success criteria are.

## Tools to prefer
Mostly paperwork; from the arsenal, only light verification:
- `nmap` with `-sL` (list scan) to sanity-check the scope's IP/hostname lists.
- WHOIS / DNS lookups to confirm the customer actually controls the in-scope
  domains (avoids testing a look-alike domain by accident).

## Exit criteria
**Phase is done when:** written authorization is confirmed, scope is recorded
with explicit exclusions, RoE is captured, and the kickoff contact is known.
Write all of this into the exit note — it is the engagement's mandate.

## RoE reminders
- Never test anything outside the recorded scope — no exceptions, "it looked
  abandoned" is not authorization.
- If scope is ambiguous, STOP and ask; do not interpret in your own favor.
- Destructive or availability-affecting techniques need explicit written opt-in.

## MITRE ATT&CK mapping
Pre-engagement precedes adversary behaviour — scoping, authorization, RoE — so
it has no ATT&CK coverage. Record the authorization and scope, not techniques.
