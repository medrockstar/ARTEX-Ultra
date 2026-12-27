// Package scope implements egress-scope RoE (rules-of-engagement) enforcement:
// a deny-by-default, per-task network scope. Once a task's targets are known,
// agent tools must not reach out-of-scope destinations. This is a best-effort
// guard at the tool boundary — it inspects commands, not packets — and is not
// a firewall: unparseable destinations are allowed through by design.
package scope

import (
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
)

// EnforceEnv disables enforcement entirely when set to "off" (case-insensitive).
// It is the explicit operator escape hatch for local development.
const EnforceEnv = "ARTEX_SCOPE_ENFORCE"

// DeniedReason is returned by Check for a denied host.
const DeniedReason = "SCOPE DENIED: host not in engagement scope"

// enforcementOff reports whether enforcement was explicitly disabled via the
// ARTEX_SCOPE_ENFORCE environment variable. Read per call (not cached): tests
// flip it per-case, and operators may unset it without a process restart.
func enforcementOff() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv(EnforceEnv)), "off")
}

// taskScope is the resolved allow-set for one task: exact hosts (lowercase,
// port stripped), exact IPs and CIDR nets. RFC1918 space is never implicitly
// allowed — a private address passes only when it was explicitly targeted.
type taskScope struct {
	hosts map[string]struct{}
	ips   map[string]struct{} // net.IP.String() canonical form
	cidrs []*net.IPNet
}

// Manager holds per-task scopes plus the process-wide LLM endpoint, which is
// always reachable (agents must keep talking to their gateway under any RoE).
type Manager struct {
	mu          sync.RWMutex
	scopes      map[int64]*taskScope
	llmEndpoint string // lowercase host, no port
}

var def = &Manager{scopes: map[int64]*taskScope{}}

// Default returns the process-wide scope manager.
func Default() *Manager { return def }

// SetTaskScope replaces the allow-set for a task. Targets may be hostnames,
// bare IPs, CIDRs or URLs (scheme and port are stripped). An empty target list
// clears the task's scope: every non-loopback destination is then denied
// (fail closed). Best-effort entries that do not parse are ignored.
func (m *Manager) SetTaskScope(taskID int64, targets []string) {
	ts := &taskScope{hosts: map[string]struct{}{}, ips: map[string]struct{}{}}
	for _, raw := range targets {
		h := NormalizeHost(raw)
		if h == "" {
			continue
		}
		if strings.Contains(h, "/") {
			if _, ipnet, err := net.ParseCIDR(h); err == nil {
				ts.cidrs = append(ts.cidrs, ipnet)
			}
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			ts.ips[ip.String()] = struct{}{}
			continue
		}
		ts.hosts[h] = struct{}{}
	}
	m.mu.Lock()
	m.scopes[taskID] = ts
	m.mu.Unlock()
}

// SetLLMEndpoint records the LLM gateway host so Check can whitelist it with
// the "llm-endpoint" reason.
func (m *Manager) SetLLMEndpoint(host string) {
	m.mu.Lock()
	m.llmEndpoint = NormalizeHost(host)
	m.mu.Unlock()
}

// Check reports whether host may be reached from taskID, with the reason:
// "target", "loopback", "llm-endpoint", or DeniedReason. TaskID 0 (non-task
// runs such as chat sessions) has no RoE context and is allowed. Tasks with
// no scope set fail closed for non-loopback hosts.
func (m *Manager) Check(taskID int64, host string) (bool, string) {
	if enforcementOff() {
		return true, "scope-enforcement-off"
	}
	h := NormalizeHost(host)
	if h == "" {
		return true, "empty-host"
	}
	if isLoopback(h) {
		return true, "loopback"
	}
	m.mu.RLock()
	llm := m.llmEndpoint
	ts := m.scopes[taskID]
	m.mu.RUnlock()
	if llm != "" && h == llm {
		return true, "llm-endpoint"
	}
	if taskID == 0 {
		return true, "non-task-run"
	}
	if ts == nil {
		return false, DeniedReason
	}
	// A CIDR candidate in a command: allow only when the candidate net is fully
	// contained in an allowed net — a broad candidate could cover out-of-scope
	// hosts, so containment is required, not overlap.
	if strings.Contains(h, "/") {
		_, candNet, err := net.ParseCIDR(h)
		if err != nil {
			return false, DeniedReason
		}
		first, last := networkBounds(candNet)
		for _, allowed := range ts.cidrs {
			if allowed.Contains(first) && allowed.Contains(last) {
				return true, "target"
			}
		}
		return false, DeniedReason
	}
	if _, ok := ts.hosts[h]; ok {
		return true, "target"
	}
	if ip := net.ParseIP(h); ip != nil {
		if _, ok := ts.ips[ip.String()]; ok {
			return true, "target"
		}
		for _, allowed := range ts.cidrs {
			if allowed.Contains(ip) {
				return true, "target"
			}
		}
	}
	return false, DeniedReason
}

// networkBounds returns the first and last address of a CIDR block.
func networkBounds(n *net.IPNet) (net.IP, net.IP) {
	first := n.IP.Mask(n.Mask)
	last := make(net.IP, len(first))
	for i := range first {
		last[i] = first[i] | ^n.Mask[i]
	}
	return first, last
}

// isLoopback recognizes loopback by name or address: localhost, *.localhost,
// 127.0.0.0/8 and ::1.
func isLoopback(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// NormalizeHost lowercases and strips scheme, brackets and :port from a host
// string. "https://Target.example:8443", "target.example:80",
// "[::1]:8080" and "10.0.0.0/8" all reduce to their comparable form.
func NormalizeHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	if h == "" {
		return ""
	}
	if i := strings.IndexAny(h, "\"'"); i >= 0 {
		h = h[:i]
	}
	if strings.Contains(h, "://") {
		if u, err := url.Parse(h); err == nil {
			h = u.Hostname()
		}
	}
	if strings.Contains(h, "]") {
		if hp, _, err := net.SplitHostPort(h); err == nil {
			h = hp
		}
		h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	} else if hp, _, err := net.SplitHostPort(h); err == nil {
		h = hp
	}
	return strings.TrimSpace(strings.ToLower(h))
}

// urlRe extracts destinations written as http(s) URLs anywhere in a command.
var urlRe = regexp.MustCompile(`(?i)\bhttps?://[^\s'"<>()\[\]{},|\\]+`)

// netTools are the common networking CLIs; host-looking positional tokens
// after one of these are treated as destination candidates.
var netTools = map[string]bool{
	"nmap": true, "masscan": true, "nc": true, "ncat": true, "netcat": true,
	"socat": true, "curl": true, "wget": true, "httpx": true, "nuclei": true,
	"whatweb": true, "dig": true, "host": true, "whois": true, "openssl": true,
	"telnet": true, "ftp": true, "ssh": true, "smbclient": true, "enum4linux": true,
	"nikto": true, "gobuster": true, "ffuf": true, "dirsearch": true, "feroxbuster": true,
	"subfinder": true, "amass": true, "dnsenum": true, "dnsrecon": true,
}

// ExtractHosts pulls destination candidates out of a shell command. It is a
// pragmatic text scan, not a parser: after each networking tool, every
// host-looking positional token is taken; URLs anywhere in the command are
// taken too (including as flag values, e.g. "httpx -u https://x"). Consumed
// flag values are skipped only for flags that actually take a separate value
// (single-char "-p 80", long "--option value"); bundled flags ("-vz", "-T4",
// "-target") do not consume the next token, so their following operand is
// still considered. Duplicates are removed; results are normalized.
func ExtractHosts(command string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(h string) {
		n := NormalizeHost(h)
		if n == "" || seen[n] {
			return
		}
		seen[n] = true
		out = append(out, n)
	}
	tokens := tokenize(command)
	for i, tok := range tokens {
		tool := strings.ToLower(strings.TrimLeft(strings.Trim(tok, "\"'"), "-"))
		if !netTools[tool] {
			continue
		}
		consumesNext := false
		for j := i + 1; j < len(tokens); j++ {
			t := strings.Trim(tokens[j], "\"';,|&")
			if consumesNext {
				consumesNext = false
				// A consumed value can still be a URL destination (e.g.
				// "-u https://scanme.sh"); plain values are skipped.
				if strings.Contains(t, "://") {
					if u, err := url.Parse(t); err == nil && u.Hostname() != "" {
						add(u.Hostname())
					}
				}
				continue
			}
			if strings.HasPrefix(t, "-") {
				bare := strings.TrimLeft(t, "-")
				consumesNext = (t == "-"+bare && len(bare) == 1) ||
					(strings.HasPrefix(t, "--") && !strings.Contains(t, "="))
				continue
			}
			if h, ok := hostLike(t); ok {
				add(h)
			}
		}
	}
	// URLs outside any recognized tool context (echo, env, redirects...) are
	// still network destinations: scan them last so tool-adjacent hosts keep
	// their original order.
	for _, m := range urlRe.FindAllString(command, -1) {
		if u, err := url.Parse(m); err == nil && u.Hostname() != "" {
			add(u.Hostname())
		}
	}
	return out
}

// hostLike reports whether a token plausibly names a network destination and
// returns its normalized form: a URL, an IP, a CIDR, or a dotted name with at
// least one letter. Bare numbers, port ranges ("80,443", "1-65535") and tool
// paths ("nuclei/http") are not hosts. "user@host" reduces to host.
func hostLike(t string) (string, bool) {
	if strings.Contains(t, "://") {
		if u, err := url.Parse(t); err == nil && u.Hostname() != "" {
			return u.Hostname(), true
		}
		return "", false
	}
	if strings.Contains(t, "@") {
		t = t[strings.LastIndex(t, "@")+1:]
		if t == "" {
			return "", false
		}
	}
	if _, _, err := net.ParseCIDR(t); err == nil && strings.Contains(t, "/") {
		return t, true
	}
	if ip := net.ParseIP(t); ip != nil {
		return t, true
	}
	hasLetter := strings.IndexFunc(t, func(r rune) bool {
		return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
	}) >= 0
	if hasLetter && strings.ContainsRune(t, '.') {
		return t, true
	}
	return "", false
}

// tokenize is strings.Fields that also splits "word=value" forms, so
// "curl --url=https://x" yields the URL as its own token.
func tokenize(s string) []string {
	fields := strings.Fields(s)
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if strings.Contains(f, "=") && !strings.Contains(f, `"`) && !strings.Contains(f, "'") {
			out = append(out, strings.SplitN(f, "=", 2)...)
		} else {
			out = append(out, f)
		}
	}
	return out
}
