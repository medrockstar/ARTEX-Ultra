package agent

import "testing"

func TestBusinessLogicCatalogNonEmpty(t *testing.T) {
	if len(businessLogicCatalog) == 0 {
		t.Fatal("catalog must not be empty")
	}
	for _, p := range businessLogicCatalog {
		if p.Class == "" || p.Intent == "" || len(p.Probes) == 0 {
			t.Errorf("incomplete entry: %+v", p)
		}
	}
}

func TestFilterBLCatalog(t *testing.T) {
	if got := filterBLCatalog(""); len(got) != len(businessLogicCatalog) {
		t.Errorf("empty filter should return all: %d vs %d", len(got), len(businessLogicCatalog))
	}
	got := filterBLCatalog("PRICE")
	if len(got) != 1 || got[0].Class != "price/quantity tampering" {
		t.Errorf("price filter should match one class, got %+v", got)
	}
	if got := filterBLCatalog("nonexistent"); len(got) != 0 {
		t.Errorf("unknown filter should match nothing, got %+v", got)
	}
}
