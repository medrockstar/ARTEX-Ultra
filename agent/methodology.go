package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/artex/db"
)

// methodologyPhaseDocPath returns the methodology markdown file for a phase key,
// so the tool output can point the model at the phase guide it should follow.
func methodologyPhaseDocPath(key string) string {
	for i, k := range db.MethodologyPhaseKeys {
		if k == key {
			return fmt.Sprintf("methodology/%02d-%s.md", i+1, key)
		}
	}
	return "methodology/README.md"
}

// askMethodology is the worker-facing methodology engine: pentest tasks run the
// canonical PTES-skeleton pipeline and the agent uses this tool to inspect it,
// annotate it and — with an exit note as proof — advance it. The tool is a thin
// wrapper over the db guards; all invariants (sequential transitions, done
// requires exit note) are enforced in db/methodology.go.
func (t *ToolSet) askMethodology() actool.CoreTool {
	return writeTool("ask_methodology", "Penetration-testing methodology engine: this task advances along a ten-phase PTES pipeline (preengagement → recon → enum → vuln-analysis → exploitation → post-exploit → privesc → lateral → looting → reporting), each phase with exit criteria (see the matching .md in the methodology/ directory). Three actions: action=status lists all phases and the current one (call first when starting or planning a task); action=note appends a phase note to the current phase; action=advance closes the current phase and moves to the next one — exit_note is required and must state the facts proven in this phase (which exit criteria were met, what conclusions/credentials/entry points were obtained); without an exit_note the phase cannot be closed, and phases cannot be skipped or revisited.", obj(map[string]any{
		"action": map[string]any{"type": "string", "enum": []string{"status", "advance", "note"}, "description": "status=view the phase pipeline and the current phase; advance=close the current phase and enter the next (must include exit_note); note=append a phase note to the current phase"},
		"note":   str("required for action=advance: this phase's exit proof (which exit criteria were met, key conclusions). For action=note this is the phase note to append. Omit for action=status"),
	}), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.ts == nil {
			return actool.Errorf("ask_methodology requires task context"), nil
		}
		store := t.ts.DB()
		if store == nil || t.taskID <= 0 {
			return actool.Errorf("ask_methodology requires task context"), nil
		}
		var a struct {
			Action string `json:"action"`
			Note   string `json:"note"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		note := strings.TrimSpace(a.Note)
		// Make sure the pipeline exists even for a task created before this
		// feature shipped; seeding is idempotent.
		if err := store.EnsureTaskPhases(t.taskID); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		switch a.Action {
		case "status":
			phases, err := store.ListTaskPhases(t.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(phaseStatusOut(phases))
		case "note":
			if note == "" {
				return actool.Errorf("action=note requires a note"), nil
			}
			phases, err := currentPhaseOr(store, t.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			annotated, err := store.SetPhaseStatus(t.taskID, phases.PhaseKey, phases.Status, note)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"ok": true, "action": "note", "phase": annotated[phases.Position-1], "phases": phaseStatusOut(annotated)})
		case "advance":
			if note == "" {
				return actool.Errorf("exit_note is required: state which exit criteria this phase met and what was proven; without exit proof the phase cannot be closed"), nil
			}
			phases, err := currentPhaseOr(store, t.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if phases.Status == db.PhaseDone || phases.Status == db.PhaseSkipped {
				return actool.Errorf(fmt.Sprintf("phase %s is already closed; there is no phase to close — check the pipeline with action=status first", phases.PhaseKey)), nil
			}
			next := phases.Position
			if next >= len(db.MethodologyPhaseKeys) {
				next = len(db.MethodologyPhaseKeys) - 1
			}
			updated, err := store.SetPhaseStatus(t.taskID, phases.PhaseKey, db.PhaseDone, note)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// Activate the next phase (the guard in db allows it now).
			if next > phases.Position-1 {
				updated, err = store.SetPhaseStatus(t.taskID, db.MethodologyPhaseKeys[next], db.PhaseActive, "")
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			return jsonResult(map[string]any{
				"ok":        true,
				"action":    "advance",
				"closed":    phases.PhaseKey,
				"exit_note": note,
				"phases":    phaseStatusOut(updated),
				"hint":      fmt.Sprintf("guidance for the next phase %s is in %s; advance against the exit criteria and close with ask_methodology(action=advance) once met", db.MethodologyPhaseKeys[next], methodologyPhaseDocPath(db.MethodologyPhaseKeys[next])),
			})
		default:
			return actool.Errorf("action must be one of status / advance / note"), nil
		}
	})
}

// currentPhaseOr returns the active phase, falling back to the first non-closed
// phase when nothing is active (a fresh pipeline).
func currentPhaseOr(store *db.DB, taskID int64) (*db.TaskPhase, error) {
	phases, err := store.ListTaskPhases(taskID)
	if err != nil {
		return nil, err
	}
	for _, p := range phases {
		if p.Status == db.PhaseActive {
			return p, nil
		}
	}
	for _, p := range phases {
		if p.Status != db.PhaseDone && p.Status != db.PhaseSkipped {
			return p, nil
		}
	}
	if len(phases) > 0 {
		return phases[len(phases)-1], nil
	}
	return nil, db.ErrPhaseNotFound
}

// phaseStatusOut renders the pipeline for the model: compact, one entry per
// phase, with the doc pointer for the guide file.
func phaseStatusOut(phases []*db.TaskPhase) []map[string]any {
	out := make([]map[string]any, 0, len(phases))
	for _, p := range phases {
		m := map[string]any{
			"position": p.Position,
			"phase":    p.PhaseKey,
			"status":   p.Status,
			"doc":      methodologyPhaseDocPath(p.PhaseKey),
		}
		if p.ExitNote != "" {
			m["exit_note"] = p.ExitNote
		}
		out = append(out, m)
	}
	return out
}
