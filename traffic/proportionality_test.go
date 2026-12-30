package traffic

import (
	"strings"
	"testing"
)

func TestProportionalityPerHostCaps(t *testing.T) {
	tr := &Traffic{}
	tr.SetProportionalityLimits(3, 100)

	// Request cap: first 3 pass, 4th is blocked; a different host is unaffected.
	for i := 0; i < 3; i++ {
		if b := tr.proportionalityBlock("a"); b != "" {
			t.Fatalf("request %d blocked early: %s", i+1, b)
		}
	}
	if b := tr.proportionalityBlock("a"); !strings.Contains(b, "request cap") {
		t.Fatalf("4th request not blocked for request cap: %q", b)
	}
	if b := tr.proportionalityBlock("b"); b != "" {
		t.Fatalf("unrelated host blocked: %s", b)
	}

	// Byte cap: accrue to the ceiling, then the next request to that host is blocked.
	tr.SetProportionalityLimits(0, 100) // byte cap only; resets counters
	tr.addResponseBytes("a", 100)
	if b := tr.proportionalityBlock("a"); !strings.Contains(b, "response-volume cap") {
		t.Fatalf("byte cap not enforced: %q", b)
	}

	// Reset clears usage.
	tr.resetProportionality()
	if b := tr.proportionalityBlock("a"); b != "" {
		t.Fatalf("reset did not clear usage: %s", b)
	}

	// Both caps 0 = unlimited.
	tr.SetProportionalityLimits(0, 0)
	for i := 0; i < 10000; i++ {
		if b := tr.proportionalityBlock("a"); b != "" {
			t.Fatalf("blocked while unlimited: %s", b)
		}
	}
}
