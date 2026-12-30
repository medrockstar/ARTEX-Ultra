package agent

import "testing"

func TestAttackLayerCatalogComplete(t *testing.T) {
	if len(attackLayerCatalog) < 15 {
		t.Fatalf("expected a broad stack, got %d layers", len(attackLayerCatalog))
	}
	seen := map[string]bool{}
	beyond := 0
	for _, l := range attackLayerCatalog {
		if l.Layer == "" || l.Intent == "" || len(l.Probes) == 0 {
			t.Errorf("incomplete layer: %+v", l)
		}
		if seen[l.Layer] {
			t.Errorf("duplicate layer %q", l.Layer)
		}
		seen[l.Layer] = true
		if l.BeyondHuman {
			beyond++
		}
	}
	// The whole point: the overlooked layers must be present.
	for _, must := range []string{"ssrf-pivot", "race-timing", "second-order-chains", "ai-ml-surface", "ad-lateral"} {
		if !seen[must] {
			t.Errorf("missing beyond-human layer %q", must)
		}
	}
	if beyond < 4 {
		t.Errorf("expected several beyond_human layers, got %d", beyond)
	}
}

func TestFilterLayers(t *testing.T) {
	if got := filterLayers("", false); len(got) != len(attackLayerCatalog) {
		t.Errorf("no filter should return all")
	}
	if got := filterLayers("ai-ml", false); len(got) != 1 || got[0].Layer != "ai-ml-surface" {
		t.Errorf("ai-ml filter should match the AI layer, got %+v", got)
	}
	for _, l := range filterLayers("", true) {
		if !l.BeyondHuman {
			t.Errorf("beyond_human_only returned a normal layer: %s", l.Layer)
		}
	}
}

func TestDimToLayerResolves(t *testing.T) {
	// Every measured class_gaps dimension (db/class_coverage.go) must map to a
	// real catalog layer, or a red cell has no probes to close it.
	measured := []string{"auth", "authz", "injection", "xss", "ssrf", "file",
		"logic", "exposure", "service", "crypto", "api", "supply", "ai"}
	for _, d := range measured {
		name, ok := dimToLayer[d]
		if !ok {
			t.Errorf("measured dimension %q has no attack layer", d)
			continue
		}
		if _, ok := layerByName(name); !ok {
			t.Errorf("dimension %q maps to unknown layer %q", d, name)
		}
	}
	if len(dimToLayer) != len(measured) {
		t.Errorf("dimToLayer has %d entries, measured dimensions %d — keep them in step", len(dimToLayer), len(measured))
	}
}

func TestPlaybookForDimensions(t *testing.T) {
	// A specific gap returns its probes.
	got := playbookForDimensions([]string{"crypto"})
	if len(got) != 1 || got[0]["layer"] != "tls-crypto" || got[0]["dimension"] != "crypto" {
		t.Fatalf("crypto gap should map to tls-crypto, got %+v", got)
	}
	if ps, _ := got[0]["probes"].([]string); len(ps) == 0 {
		t.Errorf("crypto playbook has no probes")
	}
	// An unknown key is kept with a note, not dropped.
	un := playbookForDimensions([]string{"nope"})
	if len(un) != 1 || un[0]["note"] == nil {
		t.Errorf("unknown dimension should return a note, got %+v", un)
	}
	// No dimensions returns every measured dimension exactly once.
	all := playbookForDimensions(nil)
	if len(all) != len(dimToLayer) {
		t.Errorf("empty request should cover all %d measured dimensions, got %d", len(dimToLayer), len(all))
	}
}
