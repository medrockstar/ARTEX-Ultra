package agent

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/artex/db"
)

// Finding triage (A2 confidence + A7 ranking). Research (Peng et al.,
// arXiv:2604.05719) names the headline failure of LLM pentest: "breadth
// without judgment is noise" — a long findings list where half are thin or
// hallucinated buries the few that matter. This orders a task's findings by
// impact × confidence and flags the low-confidence ones so the reporter (and
// the human) see the real findings first and the noise last.
//
// Confidence is a proxy from signals each finding already carries (findings
// always have evidence since B4-1, so evidence presence can't rank them —
// bound verified traffic and evidence substance do). It does not re-run the
// PoC; verify_finding already does that and remains the ground truth.

type findingView struct {
	ID           int64
	VulnClass    string
	Severity     string
	EvidenceLen  int
	TrafficCount int
	State        string
}

type findingScore struct {
	ID         int64   `json:"id"`
	VulnClass  string  `json:"vulnclass,omitempty"`
	Severity   string  `json:"severity,omitempty"`
	Confidence string  `json:"confidence"` // high | medium | low
	Impact     int     `json:"impact"`     // 1..4 from severity
	Priority   float64 `json:"priority"`   // impact × confidence weight, sort key
	Why        string  `json:"why"`
}

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func confidenceWeight(band string) float64 {
	switch band {
	case "high":
		return 1.0
	case "medium":
		return 0.6
	default:
		return 0.25
	}
}

// scoreFinding bands confidence and computes the sort priority for one finding.
func scoreFinding(f findingView) findingScore {
	var band, why string
	switch {
	case f.TrafficCount > 0:
		band = "high"
		why = "HTTP traffic bound as proof — reproducible"
	case f.EvidenceLen >= 40:
		band = "medium"
		why = "substantive evidence, no bound traffic — verify_finding to confirm"
	default:
		band = "low"
		why = "thin evidence and no bound traffic — likely unproven; re-test or drop before reporting"
	}
	impact := severityRank(f.Severity)
	return findingScore{
		ID:         f.ID,
		VulnClass:  f.VulnClass,
		Severity:   f.Severity,
		Confidence: band,
		Impact:     impact,
		Priority:   float64(impact) * confidenceWeight(band),
		Why:        why,
	}
}

// triageFindings scores and ranks a finding set, highest priority first; ties
// break on raw impact so a critical never sorts below a low of equal priority.
func triageFindings(fs []findingView) []findingScore {
	out := make([]findingScore, 0, len(fs))
	for _, f := range fs {
		out = append(out, scoreFinding(f))
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority > out[j].Priority
		}
		return out[i].Impact > out[j].Impact
	})
	return out
}

func (t *ToolSet) triageFindingsTool() actool.CoreTool {
	return t.readExpTool("triage_findings",
		"Triage this task's confirmed findings: returns them ranked by impact × confidence, highest first, with a confidence band (high/medium/low) and why. Use it before writing the report (or when the list is long) so real findings lead and thin/unproven ones are flagged — breadth without judgment is noise. Confidence is a proxy from bound traffic and evidence substance; it does not replace verify_finding (the ground truth for reproduction).",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			f, _ := t.ts.ListByKindWithSources(db.KindFinding, 500)
			if err := t.ts.PopulateFindingTrafficIDs(f); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			views := make([]findingView, 0, len(f))
			for _, n := range f {
				var p map[string]any
				_ = json.Unmarshal(n.Payload, &p)
				ev, _ := p["evidence"].(string)
				vc, _ := p["vulnclass"].(string)
				sv, _ := p["severity"].(string)
				views = append(views, findingView{
					ID:           n.ID,
					VulnClass:    vc,
					Severity:     sv,
					EvidenceLen:  len(strings.TrimSpace(ev)),
					TrafficCount: n.TrafficCount,
					State:        n.State,
				})
			}
			ranked := triageFindings(views)
			counts := map[string]int{"high": 0, "medium": 0, "low": 0}
			for _, r := range ranked {
				counts[r.Confidence]++
			}
			return jsonResult(map[string]any{
				"ranked":        ranked,
				"total":         len(ranked),
				"by_confidence": counts,
				"note":          "report high/medium first; re-test or drop the low-confidence ones so they don't bury the real findings",
			})
		})
}
