package agent

import "testing"

func TestAssessDifficulty(t *testing.T) {
	cases := []struct {
		name string
		sig  difficultySignals
		want string
	}{
		{"near win pursued despite being stuck", difficultySignals{Horizon: 20, EvidenceConfidence: 0.8, RoundsSinceProgress: 9, ContextLoad: 0.9}, "pursue"},
		{"no progress -> abandon", difficultySignals{Horizon: 5, EvidenceConfidence: 0.2, RoundsSinceProgress: 4}, "abandon"},
		{"context exhausted -> abandon", difficultySignals{Horizon: 3, EvidenceConfidence: 0.3, RoundsSinceProgress: 1, ContextLoad: 0.9}, "abandon"},
		{"long low-yield -> deprioritize", difficultySignals{Horizon: 15, EvidenceConfidence: 0.1, HistoricalSuccess: 0.1, RoundsSinceProgress: 1}, "deprioritize"},
		{"fresh promising -> pursue", difficultySignals{Horizon: 2, EvidenceConfidence: 0.5, RoundsSinceProgress: 0, ContextLoad: 0.2}, "pursue"},
	}
	for _, c := range cases {
		got := assessDifficulty(c.sig)
		if got.Verdict != c.want {
			t.Errorf("%s: got %q (%s), want %q", c.name, got.Verdict, got.Reason, c.want)
		}
		if got.Reason == "" {
			t.Errorf("%s: empty reason", c.name)
		}
	}
}

func TestAssessDifficultyScoreOrders(t *testing.T) {
	// A promising fresh branch must outscore a stuck, over-budget one.
	good := assessDifficulty(difficultySignals{Horizon: 2, EvidenceConfidence: 0.6, HistoricalSuccess: 0.5, RoundsSinceProgress: 0, ContextLoad: 0.1})
	bad := assessDifficulty(difficultySignals{Horizon: 15, EvidenceConfidence: 0.05, HistoricalSuccess: 0.05, RoundsSinceProgress: 5, ContextLoad: 0.95})
	if good.Score <= bad.Score {
		t.Errorf("expected good.Score (%.3f) > bad.Score (%.3f)", good.Score, bad.Score)
	}
}
