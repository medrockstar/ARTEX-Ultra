package agent

import (
	"context"

	"github.com/Autumn-27/artex/db"
)

// FindingRecorder is injected by the host; agents never synthesize or copy
// evidence bodies themselves. Its implementation owns the atomic write.
type FindingRecorder interface {
	Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error)
}

// Tool-use guidance is appended without replacing the user's editable prompt.
// It does not require capture or claim that unavailable traffic tools exist.
const findingTrafficGuidance = "\n\n**Finding traffic evidence (optional)**: when reporting a finding via report_finding, if there are HTTP requests/responses you have already reviewed and confirmed to support the finding, use traffic_refs to bind their real IDs in reproduction order; domains and timestamps are only candidate filters and do not imply attribution. For non-HTTP findings (e.g. TCP), when nothing was captured, or without an exact match, omit or pass [], keep command output, logs and other verifiable evidence in evidence, and ideally state why nothing was bound. Never guess IDs, and never re-probe just to collect packets."

func (t *ToolSet) SetFindingRecorder(r FindingRecorder)   { t.findingRecorder = r }
func (w *Worker) SetFindingRecorder(r FindingRecorder)    { w.findingRecorder = r }
func (p *Planner) SetFindingRecorder(r FindingRecorder)   { p.findingRecorder = r }
func (m *MainAgent) SetFindingRecorder(r FindingRecorder) { m.findingRecorder = r }
