---
name: recon-ownership-attribution
description: Attribute discovered domains/hosts to the target organization - crt.sh, RIPEstat/ASN, Shodan, wildcard-forgery detection, open-lead bookkeeping. Load during recon when many subdomains/domains appear and you must decide which belong to the target (scope validation) before testing anything.
---

# Recon Ownership Attribution

During recon you collect dozens of hostnames. Before any testing, decide **which belong to the target** — testing a neighbor's host is out-of-scope by definition. This skill structures attribution with public data and detects scope forgeries (wildcard DNS pointing at unrelated infrastructure).

---

## Scope & Authorization reminder

| Rule | Detail |
|---|---|
| Attribution ≠ authorization | A hostname belonging to the target is testable only if the engagement covers it. Attribute first, then check scope. |
| Public data only | All sources here are public/pasve. No brute-forcing the target itself in this phase. |
| Never test unattributed hosts | If ownership is ambiguous, list it as "open lead" for operator confirmation. |

---

## Methodology

### Phase 1 — Passive attribution sources
1. **Certificate transparency** : `crt.sh?q=%.<domain>` — issuer, SANs, issuance dates group subdomains to the org.
2. **ASN/IP ownership** : resolve hosts, check the netblock owner (RIPEstat/whois) — the org's ASN range attributes whole IP clusters.
3. **Shodan/Censys org fields** : `org:` filter on the company name surfaces banners and certificates tied to the org.
4. **Reverse hints** : rDNS PTR records, MX/SPF records revealing mail providers and internal hostnames.

### Phase 2 — Wildcard-forgery detection
1. Send a request to a **bogus subdomain** (`random-UNIQ.<target>.com`).
2. If it resolves/returns content, the zone has a wildcard (or a parker/catch-all).
3. Compare: fingerprint (page hash, cert, server header) of the bogus host vs candidate subdomains. Identical fingerprint = wildcard artifact, not a real service — exclude from findings.
4. Same check for certificates: a cert SAN list that includes the bogus name is a wildcard cert, not per-host proof.

### Phase 3 — Third-party vs first-party
1. Classify each host: first-party (target ASN/cert/corportate DNS) vs vendor (SaaS: status pages, helpdesks, mail gateways) vs parked.
2. Vendors may be in scope only if the RoE covers third-party-hosted assets — flag them for the operator rather than testing.

### Phase 4 — Open-lead bookkeeping
1. Keep a table: `host | attribution_evidence | first-party? | in-scope? | tested?`.
2. Hosts with weak attribution (recent CT log entry, unknown ASN) go to "open leads" for operator confirmation — never silently tested.
3. Feed confirmed hosts into recon-deep/web-exploit; feed attribution evidence into the report (shows rigor and prevents false-scope findings).

### Report format
```
Attribution summary: N hosts found, M first-party, K vendor, J parked/forged
Evidence per host: CT log ID / ASN / cert SAN
Open leads: hosts needing operator confirmation
Excluded: wildcard-forgery evidence (bogus-UNIQ fingerprint match)
```
