package agent

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/artex/db"
)

// Exploit-chain catalog (operationalizes the second-order-chains attack layer,
// which until now was prose). The headline beyond-human move is NOT finding one
// more atomic bug — it is remembering, every time, that a low-severity finding
// is a step in a chain: SSRF alone is medium, SSRF → cloud metadata → creds →
// infra takeover is critical. Humans know a handful of these chains and, under
// time pressure, report the atomic finding and move on. An agent should consult
// the whole catalog against what it has already found and push each chain it is
// one step away from completing.
//
// Like attack_layers and business_logic_checklist this is guidance, not a
// solver: the agent still designs, runs and proves each step with evidence,
// strictly within scope. `From` lists the coarse triggers (vuln classes /
// layers) that put a chain in play; chain_playbook matches them against what the
// agent reports it already has.

type exploitChain struct {
	Name        string   `json:"name"`
	From        []string `json:"from"`                   // triggers already in hand that open this chain
	Escalation  string   `json:"escalation"`             // the step(s) that turn those into real impact
	Impact      string   `json:"impact"`                 // worst-case outcome if the chain completes
	BeyondHuman bool     `json:"beyond_human,omitempty"` // chains humans routinely stop short of
}

var exploitChainCatalog = []exploitChain{
	{Name: "ssrf-to-cloud-takeover", From: []string{"ssrf"}, Escalation: "SSRF → cloud metadata (169.254.169.254/IMDSv1) → steal instance credentials → use them against the cloud API", Impact: "cloud account / infrastructure takeover", BeyondHuman: true},
	{Name: "open-redirect-oauth-ato", From: []string{"open-redirect", "oauth", "oidc"}, Escalation: "open redirect on an OAuth/OIDC redirect_uri → leak the auth code/token to an attacker origin", Impact: "account takeover via stolen token"},
	{Name: "stored-xss-admin-ato", From: []string{"xss", "stored-xss"}, Escalation: "stored XSS that renders in an admin/support view → steal the admin session or act as admin", Impact: "privilege escalation to admin / account takeover", BeyondHuman: true},
	{Name: "idor-read-to-write", From: []string{"idor", "bola"}, Escalation: "IDOR/BOLA read to enumerate object IDs → the same flaw on the write/update path", Impact: "data tampering, privilege change, or account takeover"},
	{Name: "info-leak-to-known-cve", From: []string{"info-leak", "exposure", "version-disclosure"}, Escalation: "leaked product/version/stack → match a known CVE for that exact version → run the targeted exploit", Impact: "targeted RCE / auth bypass on a disclosed version"},
	{Name: "upload-traversal-webshell", From: []string{"file-upload", "path-traversal"}, Escalation: "upload filter bypass + path control → write an executable into a served/code path → webshell", Impact: "remote code execution"},
	{Name: "lfi-to-rce", From: []string{"lfi", "file"}, Escalation: "LFI → poison a log/session/wrapper the app will include → execute it", Impact: "remote code execution", BeyondHuman: true},
	{Name: "host-header-reset-poison", From: []string{"host-header", "open-redirect"}, Escalation: "host-header injection into a password-reset link → victim's reset token sent to attacker host", Impact: "account takeover without any victim secret", BeyondHuman: true},
	{Name: "jwt-forge-authz-bypass", From: []string{"jwt", "auth"}, Escalation: "weak-secret / alg-none / alg-confusion → forge a token with elevated claims (role=admin)", Impact: "full authorization bypass"},
	{Name: "sqli-to-cred-theft", From: []string{"sqli", "injection"}, Escalation: "SQLi → dump credentials/secrets/session tables → authenticate or decrypt with them", Impact: "auth bypass and lateral movement"},
	{Name: "secrets-exposure-to-access", From: []string{"secrets", "exposure"}, Escalation: "exposed .git/.env/backup/source-map → extract API keys/DSN/tokens → use them for authenticated access", Impact: "authenticated foothold, often into the backend/cloud"},
	{Name: "mass-assignment-privesc", From: []string{"mass-assignment", "api"}, Escalation: "unfiltered object binding on an API write → set a privileged field (role/isAdmin/owner)", Impact: "privilege escalation"},
	{Name: "subdomain-takeover-trust", From: []string{"subdomain-takeover", "dns"}, Escalation: "claim a dangling subdomain → abuse cookie scope / OAuth redirect trust / CSP allowlist that trusts it", Impact: "session or token theft across the parent app", BeyondHuman: true},
	{Name: "smuggling-cache-mass", From: []string{"smuggling", "http-infra", "cache"}, Escalation: "request smuggling or cache deception → poison a shared cache / bypass front-end auth", Impact: "mass impact: served to every user of the cache", BeyondHuman: true},
	{Name: "race-value-extraction", From: []string{"race", "logic"}, Escalation: "parallel requests on a limited action (coupon, withdrawal, vote, redemption) → bypass the once-only guard", Impact: "monetary/value extraction beyond the intended limit", BeyondHuman: true},
	{Name: "second-order-stored-privesc", From: []string{"stored", "second-order", "injection"}, Escalation: "stored payload that fires later in another view, export, job or admin panel (not where it was injected)", Impact: "privilege escalation or RCE in a higher-trust context", BeyondHuman: true},
	{Name: "cors-csrf-read-write", From: []string{"cors", "csrf"}, Escalation: "permissive CORS to read cross-origin + CSRF on a state-changing route to write", Impact: "cross-origin data theft and forced actions"},
	{Name: "prompt-injection-tool-abuse", From: []string{"prompt-injection", "ai"}, Escalation: "injection via direct or retrieved/stored content → make the model call its own tools/functions", Impact: "data exfiltration or privileged actions through the AI feature", BeyondHuman: true},
	{Name: "kerberoast-to-domain-escalation", From: []string{"kerberoast", "spn", "ad"}, Escalation: "roast a service account's SPN → crack offline → the recovered password unlocks a path toward Domain Admin", Impact: "domain escalation, demonstrated within scope (no persistence)", BeyondHuman: true},
	{Name: "cred-reuse-lateral", From: []string{"creds", "password", "hash", "ntlm"}, Escalation: "reuse a recovered credential/hash on other in-scope hosts (pass-the-hash) → reach a higher-trust system", Impact: "lateral movement to a higher-value host, proof only", BeyondHuman: true},
	{Name: "adcs-esc-to-da", From: []string{"adcs", "certificate", "ad"}, Escalation: "misconfigured AD CS template (ESC1/ESC8…) → enroll a certificate for a privileged principal → authenticate as them", Impact: "privilege escalation to Domain Admin, demonstrated within scope", BeyondHuman: true},
}

// deriveChainHave normalizes a set of vuln-class strings into distinct, lowered,
// trimmed trigger tokens for chain matching. Pure so it can be unit-tested
// without the store.
func deriveChainHave(classes []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, c := range classes {
		c = strings.ToLower(strings.TrimSpace(c))
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// findingVulnClasses reads this task's confirmed findings and returns their
// distinct vuln classes, so chain_playbook can compute in-play chains from what
// was actually found instead of making the agent retype them.
func (t *ToolSet) findingVulnClasses() []string {
	f, err := t.ts.ListByKindWithSources(db.KindFinding, 500)
	if err != nil {
		return nil
	}
	classes := make([]string, 0, len(f))
	for _, n := range f {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		if vc, _ := p["vulnclass"].(string); vc != "" {
			classes = append(classes, vc)
		}
	}
	return deriveChainHave(classes)
}

func (t *ToolSet) chainPlaybookTool() actool.CoreTool {
	return t.readExpTool("chain_playbook",
		"Turn atomic findings into escalation chains — the beyond-human move: a low-severity finding is usually a step, not the end (SSRF alone is medium; SSRF→cloud metadata→creds→takeover is critical). Pass `have` — the vuln classes/layers you have already found (e.g. ['ssrf','info-leak']) — and get the known chains you are one step away from completing, with the escalation step and worst-case impact. Omit `have` and it is derived automatically from this task's confirmed findings; with no findings yet, the whole catalog is returned. Guidance only: design, run and prove each step with evidence, within scope. Don't report an atomic finding before checking what it chains into.",
		obj(map[string]any{
			"have": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "optional: vuln classes/layers already in hand (ssrf, xss, idor, jwt, open-redirect, file-upload, sqli, secrets, mass-assignment, race, stored, cors, prompt-injection, …); omit for every chain",
			},
			"beyond_human_only": map[string]any{"type": "boolean", "description": "optional: return only the chains humans routinely stop short of"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Have            []string `json:"have"`
				BeyondHumanOnly bool     `json:"beyond_human_only"`
			}
			_ = json.Unmarshal(in, &a)
			have := a.Have
			note := "push every chain you are one step from completing before reporting the atomic findings; chain across features and assets"
			derived := false
			if len(have) == 0 {
				if fromFindings := t.findingVulnClasses(); len(fromFindings) > 0 {
					have = fromFindings
					derived = true
					note = "derived from this task's confirmed findings (" + strings.Join(have, ", ") + "); push each in-play chain before treating a finding as final"
				} else {
					note = "no confirmed findings yet — full chain catalog; pass `have`, or come back once you have findings, to see the chains you're closest to completing"
				}
			}
			out := filterChains(have, a.BeyondHumanOnly)
			return jsonResult(map[string]any{
				"chains":  out,
				"count":   len(out),
				"have":    have,
				"derived": derived,
				"note":    note,
			})
		})
}

// filterChains returns chains in play given what the agent has. A chain matches
// when any of its From triggers overlaps any have token (substring either way,
// case-insensitive), so 'info-leak' matches a have of 'info' and vice versa.
// Empty have returns the whole catalog (optionally only beyond-human chains).
func filterChains(have []string, beyondHumanOnly bool) []exploitChain {
	out := []exploitChain{}
	for _, c := range exploitChainCatalog {
		if beyondHumanOnly && !c.BeyondHuman {
			continue
		}
		if len(have) > 0 && !chainMatches(c, have) {
			continue
		}
		out = append(out, c)
	}
	return out
}

func chainMatches(c exploitChain, have []string) bool {
	for _, trig := range c.From {
		tl := strings.ToLower(trig)
		for _, h := range have {
			hl := strings.ToLower(strings.TrimSpace(h))
			if hl == "" {
				continue
			}
			if strings.Contains(tl, hl) || strings.Contains(hl, tl) {
				return true
			}
		}
	}
	return false
}
