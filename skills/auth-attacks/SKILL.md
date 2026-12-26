---
name: auth-attacks
description: Methodical auth attacks on authorized targets - auth bypass, lockout-aware brute force, JWT/OAuth attacks, session fixation. Detect lockout before spraying.
---

# Authentication Attacks

Attack **authorized** authentication flows methodically: bypass where possible, brute force only after lockout detection, abuse JWT/OAuth/session flaws.

---

## Scope & Authorization reminder

| Rule | Detail |
|---|---|
| Authorized targets only | Only the auth endpoints of in-scope hosts. Do not test third-party SSO providers. |
| No lockout storms | **Detect lockout policy FIRST** (Phase 1). Never hammer a real user's account. Password spraying: max 1–2 attempts per user per cycle. |
| No real credential theft | Never steal/guess credentials of real users beyond your own test accounts. Use test accounts when provided. |
| No destructive ops | No account deletion, no email-injection to spam real users, no DoS on login endpoint. |
| Record everything | Log every attempt (user, password, result, timestamp) — needed for the report and to stop before lockout. |

If the user has not provided test credentials, default to unauthenticated attack classes only (JWT, OAuth flaws, session fixation, auth bypass) and ask before any brute force.

---

## Roadmap

```
Phase 0 Recon auth surface
  → Phase 1 Lockout policy detection (MANDATORY before any brute force)
  → Phase 2 Auth bypass (logic flaws, forgot-password, 2FA, default creds)
  → Phase 3 Brute force / password spraying (only if lockout-safe or authorized)
  → Phase 4 JWT attacks
  → Phase 5 OAuth pitfalls
  → Phase 6 Session fixation
  → Phase 7 Verify + report
```

---

## Phase 0 — Recon auth surface

```bash
# Find login/register/forgot/2FA endpoints
ffuf -u "http://target/FUZZ" -w /usr/share/seclists/Discovery/Web-Content/quickhits.txt \
  -mc 200,301,302,403 -t 10 -rate 50 -o /tmp/ffuf_auth.json
# Or via existing recon artifacts (api-recon skill)

# Inspect the login POST request: which fields, what response codes?
curl -s -i -X POST "http://target/login" -d "username=testuser&password=testpass" | head -25

# Response-based user enumeration
for u in admin testuser nonexistentuser123; do
  code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "http://target/login" -d "username=$u&password=wrongpass")
  echo "$u => $code"
done
```

Note: is auth cookie- or token-based? Is there a 2FA step? Is there rate limiting already (429s)?

---

## Phase 1 — Lockout policy detection (MANDATORY)

**Never** brute force before this step. Run against a single test account (yours, or a benign probe):

```bash
# Send ~15 bad attempts and watch for lockout signals
for i in $(seq 1 15); do
  resp=$(curl -s -o /tmp/lockout.html -w "%{http_code}" -X POST "http://target/login" \
    -d "username=testuser&password=wrongpass$i")
  echo "attempt $i => $resp $(grep -ioE 'locked|blocked|too many|temporarily disabled' /tmp/lockout.html | head -1)"
  sleep 1
done
```

| Signal | Meaning | Brute force allowed? |
|---|---|---|
| No 429/lockout after 15 attempts, no Captcha/2FA kick-in | Weak rate limiting | Yes, but keep rate ≤ 5/s and stop at ~30 attempts before confirming |
| 429 / "too many attempts" message | Aggressive rate limit | Password spray only, ≤ 1–2 passwords per user, slow pace |
| Account locked / disabled message | Hard lockout | NO brute force. Report the lockout as a DoS risk on legitimate users. |
| CAPTCHA / MFA after N failures | Progressive defense | NO automated brute force. Report CAPTCHA bypass vectors if any. |

Record the policy in the working notes; it drives every subsequent phase.

---

## Phase 2 — Auth bypass (logic flaws)

Try in order — these are usually higher-value than brute force:

1. **Parameter manipulation**: change `user_id`, `admin=true`, `role=user` → `role=admin` in profile/registration endpoints.
2. **Response tampering**: intercept a failed login → alter `{"success": false}` → `true` in response; some clients trust it.
3. **Direct access**: try `/admin`, `/admin/dashboard` without auth; try `X-Original-URL`, `X-Rewrite-URL` headers.
4. **Forgot/Reset flaws**:
   ```bash
   # Reset token prediction / reuse / missing validation
   curl -s -X POST "http://target/forgot" -d "email=admin@target.com" | head -10
   # Try reusing an old/expired token; try the token without change; try short numeric tokens
   ```
5. **2FA bypass**: change `otp=` to `otp=000000` or brute-force 4-digit codes IF rate-limited and you have your own test account. Try `otp=` parameter omission, race conditions (send many requests concurrently), or 2FA step skipping by direct navigation to post-auth URLs.
6. **Default / weak creds**: try `admin:admin`, `admin:password`, service names as passwords — max a handful of tries, only if lockout is safe.

---

## Phase 3 — Brute force / password spraying

Only if Phase 1 showed safe conditions AND the user explicitly approved brute force.

```bash
# Hydra: HTTP POST form (use --verbose to debug)
hydra -l admin -P /usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-1000.txt \
  target.com http-post-form "/login:user=^USER^&pass=^PASS^:F=incorrect" -t 4 -w 3 -f -V

# ffuf: API-based auth
ffuf -u "http://target/api/login" -X POST -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"FUZZ"}' \
  -w /usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-1000.txt \
  -t 3 -rate 10 -fr "incorrect" -mc 200 -o /tmp/ffuf_bf.json
```

**Password spraying rules** (across many users, one common password at a time):

- Build user list from recon (api-recon / scope enumeration) — use **realistic usernames only** from OSINT, never generated names.
- One password per cycle, then `sleep 300` before the next cycle.
- Cap total attempts: `#users × #cycles ≤ 60` per engagement unless authorized otherwise.
- Never spray with passwords from the top-100 list — they trigger lockouts fast; use company-themed guesses from OSINT (e.g. `Company2024!`).
- Track per-user attempt count in a notes file; stop for any user who hits 3 failed sprays.

```bash
# Spray example (2 users, 1 password, safe pace)
for u in alice bob; do
  curl -s -o /dev/null -w "$u %{http_code}\n" -X POST "http://target/login" \
    -d "username=$u&password=Summer2024!"
done
```

---

## Phase 4 — JWT attacks

```bash
# Grab a JWT from a login response or cookie header
# jwt-cli / jwt_tool preferred
pip install pyjwt  # fallback if jwt_tool not available

# Decode and inspect
echo "eyJhbGciOi..." | base64 -d 2>/dev/null | head -5
jwt_tool "eyJhbGciOi..." -M   # if jwt_tool installed; lists all known attack vectors
```

Key attacks (in order of likelihood):

1. **`alg: none`** — sign with no algorithm, set `alg` to `none`, replay.
2. **Weak secret bruteforce** — `jwt_tool` `crack` mode, or `hashcat -m 16500` against a small wordlist (rockyou head 10k).
3. **`kid` injection** — if `kid` is user-controlled, try path traversal (`../../dev/null`) or SQLi in the `kid` value.
4. **Key confusion (RS256→HS256)** — grab the public key, sign with HMAC using it as the secret.
5. **`jku` / `jwk` header injection** — point `jku` to your controlled host's JWKS.

```bash
# Sign with none / HS256 using public key
jwt_tool "token" -I -pc name -pv admin -S none
jwt_tool "token" -I -pc role -pv admin -S hs256 -pk /tmp/pub.pem
# Verify: replay the forged JWT against a protected endpoint
curl -s -H "Authorization: Bearer eyJ..." "http://target/api/user" | head -10
```

---

## Phase 5 — OAuth pitfalls

Check the OAuth flow for these (only when the target exposes an OAuth client):

| Flaw | Test |
|---|---|
| Open redirect in `redirect_uri` | Replace `redirect_uri` with your controlled domain; see if the code flows there |
| `state` missing/unused | Check if `state` is absent or unused → CSRF on the OAuth flow |
| PKCE missing | Check `code_challenge` absence; exploit with a stolen `code` |
| Authorization code reuse | Reuse the same `code` twice; if accepted, report |
| Implicit flow in use | Detect `response_type=token`; report as deprecated flow |
| `scope` escalation | Send a wider `scope` than requested; see if honored |

Use a browser (playwright-cli) to follow the OAuth redirect flow manually — curl-only misses the UI steps.

---

## Phase 6 — Session fixation

1. Obtain a session ID pre-auth (from a fresh request).
2. Authenticate with that session ID present.
3. Check if the server issues a **new** session ID post-auth (correct behavior) or keeps the old one (vulnerable).
4. Test concurrent sessions: login from two tabs; check if one invalidates the other.
5. Test cookie flags: `Secure`, `HttpOnly`, `SameSite` presence in `Set-Cookie`.

---

## Verification

For every finding, capture reproducible proof:

| Finding | Minimum evidence |
|---|---|
| Auth bypass | Exact request (before/after) + response showing admin access or protected data |
| Brute force success | Request + response with logged-in session (screenshot), password not disclosed in report (say "compromised") |
| Password spray | Number of valid creds found, not the list itself; report only in-scope accounts |
| JWT forgery | Original token vs forged token + response of a protected endpoint |
| OAuth flaw | The exact parameter tampering + a browser trace/screenshot |
| Session fixation | Pre-auth session ID + post-auth session ID (same) + proof it grants access |

**Never** paste real user passwords or personal data in the report — mask with `REDACTED`.

---

## Common failures

| Failure | Fix / alternative |
|---|---|
| Login response identical for all users | Compare response **body length** or timing, not just status; or try different HTTP verbs (GET vs POST) |
| 429 immediately on brute force | Slow to 1 req/s; reduce thread count; try `--delay 1` in hydra; or switch to password spraying |
| Lockout triggered on real users | Stop immediately, note the time, report the lockout policy as a DoS finding |
| JWT `alg:none` rejected | Try `alg: HS256` with public-key confusion, `kid` injection, or `jku` host poisoning |
| CAPTCHA on login | Look for a bypass (CAPTCHA in a token, rate-limit key based on cookie, missing on some routes); or report CAPTCHA as a control and move on |
| No lockout observed but no password found | Confirm you had the right user list; consider password reuse via exposed repos (see recon-deep OSINT) |
| Cookie not accepted after replay | Check for `HttpOnly`, device binding, or IP validation; try replaying full `Set-Cookie` headers |
| Stuck ≥ 3 attempts | Stop and switch approach; brute force rarely rewards persistence — it rewards the right user list |

---

## Definition of done

- [ ] Lockout policy documented (Phase 1 completed before any brute force).
- [ ] At least one auth flow assessed for bypass (logic, JWT, OAuth, or session).
- [ ] All credential attempts logged; no lockout triggered on real users.
- [ ] Any successful auth has hard evidence (request + response + proof of access).
- [ ] No credential theft beyond authorized scope; all findings masked in the report.
