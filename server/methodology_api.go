package server

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

// methodologyPhaseStatusRequest is the JSON body of POST /api/methodology/phase-status.
type methodologyPhaseStatusRequest struct {
	TaskID   int64  `json:"task_id"`
	PhaseKey string `json:"phase_key"`
	Status   string `json:"status"`
	ExitNote string `json:"exit_note"`
}

// methodologyPhases serves GET /api/methodology/phases?task_id=N: the task's
// canonical PTES pipeline (seeded idempotently on first read). Missing/invalid
// task_id is a 400; an unknown task is a 404.
func (s *Server) methodologyPhases(w http.ResponseWriter, r *http.Request) {
	id, ok := methodologyTaskID(r.URL.Query().Get("task_id"))
	if !ok {
		writeErr(w, 400, "bad task_id")
		return
	}
	if _, exists := s.m.Task(strconv.FormatInt(id, 10)); !exists {
		writeErr(w, 404, "task not found")
		return
	}
	pg := s.m.PG()
	if err := pg.EnsureTaskPhases(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	phases, err := pg.ListTaskPhases(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"phases": phases})
}

// methodologyPhaseStatus serves POST /api/methodology/phase-status: transition
// one phase (pending/active/done/skipped; done requires exit_note) and return
// the full pipeline after the transition. db guard errors map to 409 (sequence
// violations) or 400 (invalid key/status/missing note); 404 for unknown task
// or phase.
func (s *Server) methodologyPhaseStatus(w http.ResponseWriter, r *http.Request) {
	var req methodologyPhaseStatusRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if _, exists := s.m.Task(strconv.FormatInt(req.TaskID, 10)); !exists {
		writeErr(w, 404, "task not found")
		return
	}
	phases, err := s.m.PG().SetPhaseStatus(req.TaskID, req.PhaseKey, req.Status, req.ExitNote)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrPhaseNotSequential):
			writeErr(w, 409, err.Error())
		case errors.Is(err, db.ErrPhaseNoExitNote),
			errors.Is(err, db.ErrPhaseInvalidKey),
			errors.Is(err, db.ErrPhaseInvalidStatus),
			errors.Is(err, db.ErrPhaseNotFound):
			writeErr(w, 400, err.Error())
		default:
			writeErr(w, 500, err.Error())
		}
		return
	}
	writeJSON(w, 200, map[string]any{"phases": phases})
}

// methodologyTaskID parses the numeric task_id parameter (query or body).
func methodologyTaskID(raw string) (int64, bool) {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

// phasesTaskID resolves the single task the exported findings belong to.
// Returns 0 when the export spans zero or multiple tasks (or task-less
// findings), in which case the methodology section is omitted — a mixed
// pipeline would be misleading.
func phasesTaskID(fs []*db.DBFinding) int64 {
	var id int64
	for _, f := range fs {
		if f.TaskID == nil || *f.TaskID <= 0 {
			return 0
		}
		if id == 0 {
			id = *f.TaskID
		} else if id != *f.TaskID {
			return 0
		}
	}
	return id
}

// exportTaskPhases fetches the task's methodology pipeline for the findings
// export, tolerating store errors by omitting the section (the export must
// never fail because the optional section does).
func (s *Server) exportTaskPhases(taskID int64) []*db.TaskPhase {
	if err := s.m.PG().EnsureTaskPhases(taskID); err != nil {
		return nil
	}
	phases, err := s.m.PG().ListTaskPhases(taskID)
	if err != nil {
		return nil
	}
	// Only render when the pipeline actually progressed: an all-pending
	// freshly-seeded pipeline carries no information worth exporting.
	for _, p := range phases {
		if p.Status != db.PhasePending {
			return phases
		}
	}
	return nil
}

// exportCitations loads the per-finding tool-call trails (G4) for an export
// batch, tolerating errors by returning nil: citations are an optional report
// enrichment, never a reason to fail the download. Findings spread across
// tasks are handled per task, since citations are per exploration.
func (s *Server) exportCitations(fs []*db.DBFinding) report.Citations {
	byTask := map[int64][]*db.DBFinding{}
	for _, f := range fs {
		if f.TaskID == nil || *f.TaskID <= 0 || f.NodeID == nil || *f.NodeID <= 0 {
			continue
		}
		byTask[*f.TaskID] = append(byTask[*f.TaskID], f)
	}
	if len(byTask) == 0 {
		return nil
	}
	out := report.Citations{}
	for taskID, group := range byTask {
		t := s.m.ResolveTask(i64s(taskID))
		if t == nil || t.Store == nil {
			continue
		}
		cites, err := t.Store.FindingCitationsForTask(group)
		if err != nil {
			continue
		}
		for k, v := range cites {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
