---
name: recon-deep
description: Advanced reconnaissance - subdomain enumeration (amass/subfinder + permutations), port scan strategy, service fingerprinting, light OSINT, tech detection.
---

# Deep Reconnaissance

Build the most complete target picture possible — attack surface first, always within scope.

---

## Scope & Authorization reminder

| Rule | Detail |
|---|---|
| Authorized targets only | Enumerate only domains/hosts/IPs in the authorized scope. Do not resolve or probe adjacent companies, partner domains, or out-of-scope subdomains. |
| Light OSINT only | Passive OSINT (certificates, wayback, public repos) is fine; no social engineering, no credential dumps usage, no scraping behind logins. |
| GitHub dorks | Only against repos owned by the in-scope organization. Never use leaked credentials found this way. |
| No aggressive scans | Keep port scanning rate reasonable; no DoS, no mass DNS queries against authoritative servers. |
| Record everything | Log every source, query, and result for reproducibility. |

---

## Roadmap

```
Phase 0 Seed + scope inventory
  → Phase 1 Subdomain enumeration (passive → active → permutation → brute)
  → Phase 2 Port scanning strategy
  → Phase 3 Service fingerprinting
  → Phase 4 Technology detection
  → Phase 5 Light OSINT (certs, wayback, github)
  → Phase 6 Consolidate + verify
```

---

## Phase 0 — Seed + scope inventory

```bash
# What is authorized? Collect domains, IPs, CIDRs from the engagement doc
mkdir -p /tmp/recon && cd /tmp/recon
echo "<authorized-domain>" > scope.txt
echo "<authorized-CIDR>" >> scope.txt

# Resolve the root domain to seed IPs
dig +short <domain> A
dig +short <domain> NS
```

Confirm: are wildcards in play? Does `*.domain` resolve to one IP (means brute-force subdomains are noisy)? Test:

```bash
dig +short random-does-not-exist-123.<domain>
```

If it resolves, wildcard detection is required later (filter out these IPs).

---

## Phase 1 — Subdomain enumeration

Run in this order; combine results at the end.

### 1.1 Passive sources (fast, no target touching)

```bash
subfinder -d <domain> -all -recursive -o subfinder.txt 2>/dev/null
amass enum -passive -d <domain> -o amass.txt 2>/dev/null
# Certificate transparency
curl -s "https://crt.sh/?q=%25.<domain>&output=json" | jq -r '.[].name_value' | sort -u > crt.txt
# DNS dump sites
curl -s "https://api.hackertarget.com/hostsearch/?q=<domain>" | head -30
```

### 1.2 Active enumeration (resolves + probes)

```bash
# Resolve candidates, check liveness
cat subfinder.txt amass.txt crt.txt | sort -u > subs_raw.txt
dnsx -l subs_raw.txt -a -resp -o subs_resolved.txt 2>/dev/null
# HTTP liveness
httpx -l subs_resolved.txt -status-code -title -tech-detect -follow-redirects -o alive.txt
```

### 1.3 Permutation & mutation

```bash
# Generate permutations from known subs (dev-, staging-, api-, admin-, etc.)
altdns -i subs_raw.txt -o perm_words.txt -w /usr/share/seclists/Discovery/DNS/deep-scan-subdomains.txt -s 20
shuffledns -d <domain> -w perm_words.txt -r /etc/resolv.conf -o perm_resolved.txt
```

### 1.4 DNS brute force

```bash
# Only if wildcard is not in play, or filtered properly
gobuster dns -d <domain> -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt -t 30 -o gobuster_dns.txt
```

### 1.5 Merge & dedupe

```bash
cat subfinder.txt amass.txt crt.txt perm_resolved.txt gobuster_dns.txt 2>/dev/null | sort -u > all_subs.txt
wc -l all_subs.txt
```

---

## Phase 2 — Port scan strategy

Choose timing and approach based on what you know:

| Situation | Strategy |
|---|---|
| First contact, unknown network | Top 1000 ports, `-T4 --min-rate 2000`, then refine |
| Time available, need full coverage | All 65535 TCP, `-p- -T4 --min-rate 5000` |
| Firewall-heavy / stealth needed | `-sS` (SYN), fragments `-f`, decoys `-D`, slow timing `-T2` |
| UDP services | Top 100 UDP `sudo nmap -sU --top-ports 100` — slow, run overnight or in parallel |
| Many hosts (CIDR) | Masscan for speed, then nmap for detail on open ports |

```bash
# Quick pass
nmap -sS -sV -T4 --min-rate 3000 --top-ports 1000 -oN nmap_top.txt <target>
# Deep pass on open ports only
nmap -sS -sV -sC -p <ports-from-top> -T4 -oN nmap_detail.txt <target>
# Firewall-evasion (authorized only)
sudo nmap -sS -f -D 10.0.0.1,10.0.0.2 -T2 -p- -oN nmap_stealth.txt <target>
```

Record for each host: open ports, service versions, and any banners.

---

## Phase 3 — Service fingerprinting

For each open port, identify the service precisely:

```bash
# nmap service detection already gives banners; go deeper for HTTP/SSL
nmap --script=banner -p <port> <target>
# For HTTPS: certificate info reveals hostnames/SANs
openssl s_client -connect <target>:443 -servername <domain> 2>/dev/null | openssl x509 -noout -text | grep -A2 "Subject Alternative"
# For SMB
nmap --script=smb-os-discovery -p 445 <target>
# For SSH
nc <target> 22   # read banner
# For MySQL/PostgreSQL/Redis
nmap --script=info -p 3306,5432,6379 <target>
```

Classify: is this service internet-facing or internal-only? Does it have a known vuln class (auth, deserialization, RCE)?

---

## Phase 4 — Technology detection

```bash
# httpx tech-detect (Wappalyzer signatures)
httpx -l alive.txt -tech-detect -status-code -title -tech-detect -o tech.txt
# nuclei technology templates
nuclei -l alive.txt -t technologies/ -silent | head -40
# Manual: check response headers, meta tags, JS bundles
curl -sI "http://<host>/" | grep -iE "server|x-powered|x-aspnet|x-generator"
curl -s "http://<host>/" | grep -iE "wp-content|drupal|joomla|react|vue|next" | head -5
```

Map versions from JS bundles (`grep -rE "version|buildNumber" js/*.js`) — version pinning often leaks in `/static/js/main.*.js.map`.

---

## Phase 5 — Light OSINT

### 5.1 Certificate transparency

```bash
curl -s "https://crt.sh/?q=<domain>&output=json" | jq -r '.[].name_value' | sort -u | head -50
# Filter for interesting subs (dev, staging, admin, test, internal)
grep -iE "dev|stag|admin|test|internal|uat|preprod" crt.txt
```

### 5.2 Wayback machine

```bash
# Pull historical URLs
curl -s "http://web.archive.org/cdx/search/cdx?url=*.domain&output=text&fl=original&collapse=urlkey" | sort -u > wayback.txt
# Filter for interesting paths (admin, api, backup, config, .git, .env)
grep -iE "admin|api|backup|config|\.env|\.git|\.sql|\.bak" wayback.txt | head -30
```

### 5.3 GitHub dorks (organization-owned repos only)

```bash
# Search the org's public repos for secrets/configs — use the GitHub API with a token, or browser
# Never use leaked credentials; report them as findings
# Common dorks (via github.com/search):
# org:<org> filename:.env
# org:<org> password
# org:<org> api_key
# org:<org> jdbc:mysql
```

If a secret is found: **do not use it**. Record the finding (repo, file, secret type) and report.

### 5.4 Google dorks

```
site:<domain> filetype:env
site:<domain> inurl:admin
site:<domain> intitle:"index of"
```

---

## Phase 6 — Consolidate + verify

```bash
# Merge all subdomain sources, dedupe, confirm liveness
cat all_subs.txt | sort -u > final_subs.txt
httpx -l final_subs.txt -status-code -title -tech-detect -o final_alive.txt
# Summarize per host
cat final_alive.txt | awk '{print $1}' | sort -u
```

Produce a report: total subdomains discovered, live hosts, tech stack, interesting endpoints, and OSINT findings. This becomes the input to [web-exploit](../web-exploit/SKILL.md) and other attack skills.

---

## Verification

- [ ] Subdomain count is realistic (not inflated by wildcards).
- [ ] At least one new host/endpoint found that wasn't in the initial scope list.
- [ ] Port scan covered all 65535 TCP ports at least once on key hosts.
- [ ] Technology stack identified for each live host.
- [ ] OSINT findings recorded but never used as credentials.

---

## Common failures

| Failure | Fix / alternative |
|---|---|
| Wildcard DNS pollutes results | Filter out the wildcard IP before counting; use `-nw` flag in amass or compare against a random subdomain probe |
| subfinder/amass return nothing | Domain may be small; fall back to brute force + permutation; check for different domain formats (e.g. `.co.uk` vs `.co`) |
| DNS brute force too slow | Reduce thread count; use a smaller wordlist; use UDP DNS resolver to avoid rate limits |
| Port scan blocked (firewall/IDS) | Use fragment `-f`, decoys, slow timing; or ask user if scan was authorized from this IP |
| httpx shows no live hosts | Check for HTTP/HTTPS difference, non-standard ports, or 403-forced responses — add `-mc 200,301,302,403,401` |
| crt.sh times out | Use alternative CT log searchers (censys, shodan, certspotter) or retry later |
| Wayback returns nothing | Check for non-standard URL patterns; try with and without scheme; try specific subdomains |
| Too many results to process | Prioritize by tech stack (e.g. only test hosts with admin panels) and by recency (newest subs) |

---

## Definition of done

- [ ] Subdomain enumeration completed (passive + active + permutation at minimum).
- [ ] Full TCP port scan performed on at least the primary host.
- [ ] Service and tech fingerprint for each live host.
- [ ] OSINT findings recorded; no secrets used.
- [ ] Consolidated recon report produced as input for the exploitation phase.
