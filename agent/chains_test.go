package agent

import "testing"

func TestExploitChainCatalogComplete(t *testing.T) {
	if len(exploitChainCatalog) < 12 {
		t.Fatalf("expected a broad chain catalog, got %d", len(exploitChainCatalog))
	}
	seen := map[string]bool{}
	beyond := 0
	for _, c := range exploitChainCatalog {
		if c.Name == "" || len(c.From) == 0 || c.Escalation == "" || c.Impact == "" {
			t.Errorf("incomplete chain: %+v", c)
		}
		if seen[c.Name] {
			t.Errorf("duplicate chain %q", c.Name)
		}
		seen[c.Name] = true
		if c.BeyondHuman {
			beyond++
		}
	}
	if !seen["ssrf-to-cloud-takeover"] {
		t.Errorf("missing the canonical SSRF→cloud chain")
	}
	if !seen["kerberoast-to-domain-escalation"] {
		t.Errorf("missing the AD/lateral escalation chain")
	}
	if beyond < 4 {
		t.Errorf("expected several beyond_human chains, got %d", beyond)
	}
}

func TestFilterChains(t *testing.T) {
	// No filter returns everything.
	if got := filterChains(nil, false); len(got) != len(exploitChainCatalog) {
		t.Errorf("no filter should return all, got %d", len(got))
	}
	// Having SSRF surfaces the cloud-takeover chain and not, say, the JWT one.
	got := filterChains([]string{"ssrf"}, false)
	names := map[string]bool{}
	for _, c := range got {
		names[c.Name] = true
	}
	if !names["ssrf-to-cloud-takeover"] {
		t.Errorf("have=ssrf should surface ssrf-to-cloud-takeover, got %+v", names)
	}
	if names["jwt-forge-authz-bypass"] {
		t.Errorf("have=ssrf should not surface the JWT chain")
	}
	// Substring match both ways: 'info' matches the 'info-leak' trigger.
	if got := filterChains([]string{"info"}, false); len(got) == 0 {
		t.Errorf("have=info should match the info-leak chain via substring")
	}
	// Blank tokens never match.
	if got := filterChains([]string{"  "}, false); len(got) != 0 {
		t.Errorf("blank have should match nothing, got %d", len(got))
	}
	// beyond_human_only returns only beyond-human chains.
	for _, c := range filterChains(nil, true) {
		if !c.BeyondHuman {
			t.Errorf("beyond_human_only returned a normal chain: %s", c.Name)
		}
	}
}

func TestDeriveChainHave(t *testing.T) {
	got := deriveChainHave([]string{"SSRF", " ssrf ", "", "Info-Leak", "sqli"})
	want := []string{"info-leak", "sqli", "ssrf"} // deduped, lowered, trimmed, sorted
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	if len(deriveChainHave(nil)) != 0 || len(deriveChainHave([]string{"  ", ""})) != 0 {
		t.Errorf("empty/blank input should derive nothing")
	}
	// Derived classes must actually drive the filter: having SSRF surfaces the cloud chain.
	if got := filterChains(deriveChainHave([]string{"SSRF"}), false); len(got) == 0 {
		t.Errorf("derived ssrf should surface at least the cloud-takeover chain")
	}
}
