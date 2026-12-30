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
	for _, must := range []string{"ssrf-pivot", "race-timing", "second-order-chains", "ai-ml-surface"} {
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
