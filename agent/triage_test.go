package agent

import "testing"

func TestTriageFindingsOrder(t *testing.T) {
	in := []findingView{
		{ID: 1, Severity: "low", EvidenceLen: 10},                     // low conf, low impact
		{ID: 2, Severity: "critical", EvidenceLen: 5},                 // low conf (thin), high impact
		{ID: 3, Severity: "medium", EvidenceLen: 100, TrafficCount: 2}, // high conf, medium impact
		{ID: 4, Severity: "high", EvidenceLen: 80},                    // medium conf, high impact
	}
	got := triageFindings(in)
	order := []int64{}
	for _, g := range got {
		order = append(order, g.ID)
	}
	// 4 (high×medium=1.8) > 3 (medium×high=2.0?) check: 3 priority = 2*1.0=2.0; 4 = 3*0.6=1.8;
	// 2 = 4*0.25=1.0; 1 = 1*0.25=0.25. Expected order by priority: 3,4,2,1.
	want := []int64{3, 4, 2, 1}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("order = %v, want %v", order, want)
		}
	}
}

func TestScoreFindingConfidence(t *testing.T) {
	if b := scoreFinding(findingView{Severity: "high", TrafficCount: 1, EvidenceLen: 5}).Confidence; b != "high" {
		t.Errorf("bound traffic should be high, got %s", b)
	}
	if b := scoreFinding(findingView{Severity: "high", EvidenceLen: 60}).Confidence; b != "medium" {
		t.Errorf("substantive evidence should be medium, got %s", b)
	}
	if b := scoreFinding(findingView{Severity: "high", EvidenceLen: 3}).Confidence; b != "low" {
		t.Errorf("thin evidence should be low, got %s", b)
	}
}
