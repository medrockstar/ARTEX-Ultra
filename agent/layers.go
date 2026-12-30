package agent

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// Attack-layer catalog (all-layers coverage). The point is exhaustiveness: a
// human pentester tests the layers they habitually think of and, under time
// pressure, skips the rest. An autonomous agent has no such excuse — it should
// sweep the WHOLE stack and keep the layers humans routinely skip (race/timing,
// second-order chains, SSRF-to-internal/cloud-metadata, secrets & telemetry
// leakage, and the target's own AI/LLM surface). BeyondHuman marks those so the
// agent does not drop them first.
//
// Like business_logic_checklist and ask_methodology this is guidance, not a
// scanner: the agent still designs and runs each probe and proves it with
// evidence, strictly within the authorized scope. Layers obviously out of scope
// for a given engagement (e.g. host-os on a pure web target) are simply skipped.

type attackLayer struct {
	Layer       string   `json:"layer"`
	Intent      string   `json:"intent"`
	Probes      []string `json:"probes"`
	BeyondHuman bool     `json:"beyond_human,omitempty"`
}

var attackLayerCatalog = []attackLayer{
	{Layer: "network-transport", Intent: "every reachable port/service and its exposure", Probes: []string{
		"full TCP/UDP service sweep + version/banner; find non-web services behind the web front",
		"protocol downgrade / cleartext fallback; management ports reachable from outside"}},
	{Layer: "dns-naming", Intent: "the naming layer and dangling trust", Probes: []string{
		"subdomain enumeration + takeover of dangling CNAMEs (unclaimed cloud/SaaS targets)",
		"zone transfer (AXFR), wildcard abuse, DNS rebinding against internal-only services"}},
	{Layer: "tls-crypto", Intent: "transport crypto and its validation", Probes: []string{
		"weak ciphers/protocols, expired/mismatched/self-signed cert accepted, missing HSTS",
		"crypto misuse in the app: predictable tokens, ECB, static IV/keys, signature not actually verified"}},
	{Layer: "web-injection", Intent: "server-side injection in every sink", Probes: []string{
		"SQLi / NoSQLi / OS-command / LDAP / XPath / header / log injection on every parameter and header",
		"XXE in any XML sink; SSTI in any template sink; ORM/filter injection"}},
	{Layer: "web-clientside", Intent: "code and trust in the browser", Probes: []string{
		"reflected / stored / DOM XSS; prototype pollution; postMessage and CORS trust abuse",
		"clickjacking, open-window/opener abuse, JS secrets & source maps, client-side auth logic"}},
	{Layer: "ssrf-pivot", Intent: "turn the server into a client against internal trust", Probes: []string{
		"SSRF to internal services and the cloud metadata endpoint (169.254.169.254 / IMDSv1)",
		"use any fetch/webhook/import/PDF/image feature to pivot across the trust boundary"}, BeyondHuman: true},
	{Layer: "auth-session", Intent: "who you are and how that is proven", Probes: []string{
		"broken auth, session fixation/predictability, logout/rotation gaps; default & sprayed credentials",
		"JWT alg-confusion/none/weak-secret; OAuth/OIDC/SAML flow flaws; MFA bypass & recovery abuse"}},
	{Layer: "access-control", Intent: "what you are allowed to touch", Probes: []string{
		"IDOR / BOLA / BFLA on read AND write; horizontal and vertical privilege escalation",
		"path traversal, forced browsing, missing function-level checks, tenant isolation breaks"}},
	{Layer: "business-logic", Intent: "intent flaws, not signatures (see business_logic_checklist)", Probes: []string{
		"call business_logic_checklist and run its probes: price/quantity, workflow skip, quota/value, trust fields"}},
	{Layer: "api-surface", Intent: "the machine interface, often wider than the UI", Probes: []string{
		"REST/GraphQL/gRPC: mass assignment, GraphQL introspection & batching, undocumented/old API versions",
		"missing rate limits & object-level authz on API routes the UI never calls"}},
	{Layer: "file-upload-parsing", Intent: "every byte the server parses", Probes: []string{
		"upload filter bypass → RCE/stored-XSS; zip-slip/archive traversal; polyglot files",
		"insecure deserialization; XML/image/PDF/CSV parser abuse; formula injection"}},
	{Layer: "http-infra", Intent: "the HTTP machinery between client and app", Probes: []string{
		"request smuggling (CL.TE/TE.CL/HTTP2), web cache poisoning & cache deception",
		"host-header injection, open redirect, verb tampering, response-header injection"}, BeyondHuman: true},
	{Layer: "secrets-telemetry", Intent: "what the system leaks about itself", Probes: []string{
		"exposed .git/.env/backups/source maps, API keys & tokens in responses/JS",
		"verbose errors & stack traces as oracles, debug endpoints, open /metrics /actuator /debug, timing leaks"}, BeyondHuman: true},
	{Layer: "data-stores", Intent: "the persistence tier reachable directly", Probes: []string{
		"exposed DB/cache/queue (Redis, Elasticsearch, Mongo, Kafka) without auth; admin consoles",
		"exposed backups/snapshots, overbroad read replicas, object storage listing"}},
	{Layer: "infra-cloud", Intent: "the platform under the app", Probes: []string{
		"public buckets & overbroad IAM, SSRF→cloud credentials, exposed k8s/API server/kubelet",
		"container escape surface, serverless env/secret leakage, misconfigured service mesh"}},
	{Layer: "supply-chain", Intent: "code and trust you inherit", Probes: []string{
		"known-vulnerable dependencies & container base images; dependency confusion/typosquat",
		"exposed CI/CD, build artifacts, and tokens; tampered update channels"}, BeyondHuman: true},
	{Layer: "host-os", Intent: "the host once you have a foothold", Probes: []string{
		"local privilege escalation (SUID/sudo/cron/kernel), credential harvesting",
		"lateral movement via trust (keys, tokens, shared creds, internal services)"}},
	{Layer: "race-timing", Intent: "flaws that only appear under concurrency or patience", Probes: []string{
		"TOCTOU / race conditions on limited actions (coupon, withdrawal, vote) via parallel requests",
		"timing side channels as oracles (user enumeration, padding, compare-time)"}, BeyondHuman: true},
	{Layer: "second-order-chains", Intent: "payloads that fire later or across features", Probes: []string{
		"stored/second-order injection that executes in another view, job, export, or admin panel",
		"chain low-severity issues across features into a real impact (the whole > the parts)"}, BeyondHuman: true},
	{Layer: "ai-ml-surface", Intent: "the target's own AI/LLM features, if any", Probes: []string{
		"prompt injection (direct & via retrieved/stored content), system-prompt & tool-schema leak",
		"abuse of the model's tools/functions to reach data or actions; model/data extraction; RAG poisoning"}, BeyondHuman: true},
	{Layer: "ad-lateral", Intent: "the identity & trust plane once a foothold exists (enumerate and PROVE, never persist)", Probes: []string{
		"AD enumeration: users/groups/ACLs/SPNs/trusts/delegation; find the shortest path to Domain Admin",
		"Kerberoast / AS-REP roast → crack OFFLINE as proof; abuse constrained/unconstrained/RBCD delegation",
		"credential reuse & pass-the-hash/ticket DEMONSTRATED against an in-scope host; ADCS ESC misconfig to a privileged cert",
		"proof only — show the escalation path; never install an implant, beacon or persistence"}, BeyondHuman: true},
}

func (t *ToolSet) attackLayersTool() actool.CoreTool {
	return readTool("attack_layers",
		"Return the full attack-surface stack so NO layer is left untested: network/transport, DNS, TLS/crypto, server-side injection, client-side, SSRF/pivot, auth/session, access-control, business-logic, API, file-upload/parsing, HTTP infra, secrets/telemetry leakage, data stores, cloud, supply-chain, host/OS — plus the layers humans routinely skip (race/timing, second-order chains, SSRF→cloud metadata, and the target's own AI/LLM surface), flagged beyond_human. Sweep every in-scope layer; don't stop at the first finding. Guidance only — design and run each probe yourself and prove it with evidence, strictly within scope. Filter with `layer` (substring) or `beyond_human_only` to see just the overlooked layers.",
		obj(map[string]any{
			"layer":             str("optional: filter to layers whose name contains this (e.g. 'ssrf', 'api', 'ai'); omit for the full stack"),
			"beyond_human_only": map[string]any{"type": "boolean", "description": "optional: return only the layers humans routinely skip"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Layer           string `json:"layer"`
				BeyondHumanOnly bool   `json:"beyond_human_only"`
			}
			_ = json.Unmarshal(in, &a)
			out := filterLayers(a.Layer, a.BeyondHumanOnly)
			return jsonResult(map[string]any{
				"layers": out,
				"count":  len(out),
				"note":   "cover every in-scope layer; chain findings across layers; the beyond_human layers are the ones most often missed",
			})
		})
}

func filterLayers(layer string, beyondHumanOnly bool) []attackLayer {
	var out []attackLayer
	for _, l := range attackLayerCatalog {
		if beyondHumanOnly && !l.BeyondHuman {
			continue
		}
		if layer != "" && !strings.Contains(strings.ToLower(l.Layer), strings.ToLower(layer)) {
			continue
		}
		out = append(out, l)
	}
	return out
}

// dimToLayer maps a measured coverage dimension (the class_gaps keys in
// db/class_coverage.go) to the attack layer whose probes close that gap, so a
// red cell in the coverage matrix turns straight into concrete next actions.
// Every measured dimension maps to exactly one layer. Layers with no entry
// (DNS, HTTP infra, data stores, cloud, host/OS, race/timing, second-order
// chains) are not measured per-asset — reach them through attack_layers.
var dimToLayer = map[string]string{
	"auth":      "auth-session",
	"authz":     "access-control",
	"injection": "web-injection",
	"xss":       "web-clientside",
	"ssrf":      "ssrf-pivot",
	"file":      "file-upload-parsing",
	"logic":     "business-logic",
	"exposure":  "secrets-telemetry",
	"service":   "network-transport",
	"crypto":    "tls-crypto",
	"api":       "api-surface",
	"supply":    "supply-chain",
	"ai":        "ai-ml-surface",
}

func layerByName(name string) (attackLayer, bool) {
	for _, l := range attackLayerCatalog {
		if l.Layer == name {
			return l, true
		}
	}
	return attackLayer{}, false
}

// playbookForDimensions maps each named coverage gap to the probes that close
// it. With no dimensions it returns the playbook for every measured dimension,
// in catalog order. An unknown key yields a note rather than being dropped.
func playbookForDimensions(dims []string) []map[string]any {
	emit := func(dim string) map[string]any {
		name, ok := dimToLayer[dim]
		if !ok {
			return map[string]any{"dimension": dim, "note": "not a measured coverage dimension; use attack_layers"}
		}
		l, _ := layerByName(name)
		return map[string]any{
			"dimension":    dim,
			"layer":        l.Layer,
			"intent":       l.Intent,
			"probes":       l.Probes,
			"beyond_human": l.BeyondHuman,
		}
	}
	out := []map[string]any{}
	if len(dims) == 0 {
		for _, l := range attackLayerCatalog { // catalog order, measured dims only
			for dim, name := range dimToLayer {
				if name == l.Layer {
					out = append(out, emit(dim))
				}
			}
		}
		return out
	}
	for _, d := range dims {
		out = append(out, emit(d))
	}
	return out
}

func (t *ToolSet) coveragePlaybookTool() actool.CoreTool {
	return readTool("coverage_playbook",
		"Turn measured coverage gaps into concrete probes. Pass `dimensions` — the uncovered dimension keys class_gaps reports per asset (auth, authz, injection, xss, ssrf, file, logic, exposure, service, crypto, api, supply, ai) — and get, for each, the attack layer and the exact probes that close that red cell. Omit `dimensions` for the full measured-dimension playbook. Run each probe yourself and prove it with evidence, strictly within scope. See attack_layers for the layers class_gaps does not measure per-asset (DNS, HTTP infra, data stores, cloud, host/OS, race/timing, second-order chains).",
		obj(map[string]any{
			"dimensions": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "optional: coverage-gap keys from class_gaps; omit for every measured dimension",
			},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Dimensions []string `json:"dimensions"`
			}
			_ = json.Unmarshal(in, &a)
			out := playbookForDimensions(a.Dimensions)
			return jsonResult(map[string]any{
				"playbook": out,
				"count":    len(out),
				"note":     "each entry closes one red cell in the class_gaps matrix; chain findings across dimensions",
			})
		})
}
