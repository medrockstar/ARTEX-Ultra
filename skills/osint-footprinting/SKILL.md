---
name: osint-footprinting
description: Passive OSINT and footprinting for authorized targets - DNS enumeration, subdomain discovery, employee enumeration, breach/credential exposure checks, social media presence, tech fingerprinting. Load at the start of an engagement to enrich recon-deep with non-intrusive intelligence.
---

# OSINT & Footprinting (passive)

Collect open-source intelligence on **authorized** targets with zero (or near-zero) target interaction. Passive-first: this skill never sends attack traffic, only public-data queries and harmless HTTP HEAD/GET on public pages.

---

## Scope & Authorization reminder

| Rule | Detail |
|---|---|
| Authorized targets only | Only enumerate intelligence about hosts/domains/people named in the engagement scope. |
| Passive-first | Prefer public data (DNS, cert transparency, search engines). No port scans, no bruteforce, no fuzzing here — that is recon-deep's job. |
| No personal data hoarding | Collect employee info only as it relates to the engagement (emails for phishing awareness in-scope). Never store sensitive personal data beyond the engagement. |
| Respect third-party ToS | Respect rate limits and terms of the data sources used (crt.sh, Shodan, etc.). |

---

## Methodology

### Phase 1 — Domain & infrastructure map
1. WHOIS/RDAP: registrar, creation date, nameservers, contacts (org email patterns).
2. DNS: A/AAAA/MX/TXT/NS/SOA/CNAME enumeration; zone transfer attempt (AXFR — usually refused, but worth one try); reverse DNS on netblocks in scope.
3. Subdomain discovery (passive): certificate transparency (`crt.sh`, `censys`), search-engine dorking (`site:target.com -www`), DNS datasets (`dnstwist` for typosquatting), third-party passive DNS.
4. Tech fingerprinting: `whatweb`, response headers, favicon hash (Shodan `http.favicon.hash`), public S3/GitHub pages exposed on subdomains.

### Phase 2 — People & organization
1. Email patterns: derive from public contacts (`john.doe@`, `j.doe@`), verify format against public sources (no verification sends — passive format inference only).
2. Key roles: engineering/IT/security staff from public profiles (LinkedIn public pages, conference talks, GitHub orgs) — for awareness/report context, not for unauthorized contact.
3. Org structure: offices, subsidiaries, acquisitions — these expand the DNS/ASN footprint to map in later phases.

### Phase 3 — Exposure & leaks (passive)
1. Credential exposure: check breach datasets (DeHashed/HIBP style) only for authorized in-scope domains, only to confirm exposure exists — never to obtain working passwords beyond a hash/entropy hint.
2. Code leakage: GitHub/GitLab/Gitee dorking (`"target.com" password`, `api_key` + org name), public gists, exposed .git on subdomains (harmless GET only).
3. Documents: public PDFs/docs metadata (authors, internal hostnames), Google dorks (`filetype:xlsx site:target.com`), archive.org Wayback snapshots of removed pages.
4. Cloud storage: public buckets hinted by DNS (S3 CNAMEs, Azure blob endpoints) — confirm public listing with one harmless request, record as evidence.

### Phase 4 — Report enrichment
1. Feed findings into the engagement: target-sensitivity context (crown-jewel hints from job posts/press releases), attack-surface map (newly found subdomains → recon-deep), credential-exposure risk note (→ web-exploit/auth-attacks for authorized testing only).
2. Evidence: screenshot of each public source, exact query used, timestamp. Cite sources in the report.
