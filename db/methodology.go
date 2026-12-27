package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// rowQuerier is the slice of *sql.Tx used by in-transaction helpers.
type rowQuerier interface {
	Query(string, ...any) (*sql.Rows, error)
}

// MethodologyPhaseKeys is the canonical PTES-skeleton phase pipeline. The order
// of this slice IS the pipeline order: task_phases rows are always presented in
// this order and the sequential guards in SetPhaseStatus are defined against it.
var MethodologyPhaseKeys = []string{
	"preengagement", "recon", "enum", "vuln-analysis", "exploitation",
	"post-exploit", "privesc", "lateral", "looting", "reporting",
}

// Methodology phase statuses (kept in sync with the task_phases CHECK).
const (
	PhasePending = "pending"
	PhaseActive  = "active"
	PhaseDone    = "done"
	PhaseSkipped = "skipped"
)

var (
	// ErrPhaseInvalidKey: phase_key not in the canonical pipeline.
	ErrPhaseInvalidKey = errors.New("invalid methodology phase key")
	// ErrPhaseInvalidStatus: status outside pending/active/done/skipped.
	ErrPhaseInvalidStatus = errors.New("invalid methodology phase status")
	// ErrPhaseNoExitNote: a phase may not be closed without an exit note —
	// the note is the proof that the exit criteria were actually met.
	ErrPhaseNoExitNote = errors.New("phase cannot be closed without exit_note")
	// ErrPhaseNotSequential: transition violates the pipeline order.
	ErrPhaseNotSequential = errors.New("phase transition out of sequence")
	// ErrPhaseNotFound: the task has no row for this phase key yet.
	ErrPhaseNotFound = errors.New("methodology phase not found for task")
)

// Experience memory errors (db/experience.go).
var (
	ErrExperienceScopeRequired = errors.New("experience scope is required (e.g. framework:thinkphp)")
	ErrExperienceEntryRequired = errors.New("experience entry text is required")
	ErrExperienceKindInvalid   = errors.New("experience kind must be observed, technique or lesson")
)

// TaskPhase is one row of task_phases — a single phase of one engagement.
type TaskPhase struct {
	ID       int64      `json:"id"`
	TaskID   int64      `json:"task_id"`
	PhaseKey string     `json:"phase_key"`
	Status   string     `json:"status"`
	EnteredAt *time.Time `json:"entered_at,omitempty"`
	ExitedAt  *time.Time `json:"exited_at,omitempty"`
	ExitNote string     `json:"exit_note"`
	// Position is the 1-based index in the canonical pipeline (derived, not stored).
	Position int `json:"position"`
}

func phasePosition(key string) (int, bool) {
	for i, k := range MethodologyPhaseKeys {
		if k == key {
			return i + 1, true
		}
	}
	return 0, false
}

// EnsureTaskPhases seeds the task's 10 standard phases (idempotent: existing
// rows are left untouched, only missing keys are inserted). Every task that
// participates in the methodology engine calls this before reading phases.
func (d *DB) EnsureTaskPhases(taskID int64) error {
	// unnest with ordinality preserves the canonical pipeline order; the UNIQUE
	// (task_id, phase_key) constraint + ON CONFLICT DO NOTHING make this idempotent
	// even under concurrent callers.
	_, err := d.Exec(`
INSERT INTO task_phases(task_id, phase_key)
SELECT $1, k
FROM unnest($2::text[]) WITH ORDINALITY AS u(k, ord)
ON CONFLICT (task_id, phase_key) DO NOTHING`, taskID, MethodologyPhaseKeys)
	return err
}

// ListTaskPhases returns the task's phases in canonical pipeline order.
func (d *DB) ListTaskPhases(taskID int64) ([]*TaskPhase, error) {
	rows, err := d.Query(`SELECT id, task_id, phase_key, status, entered_at, exited_at, COALESCE(exit_note,'')
FROM task_phases WHERE task_id=$1`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byKey := map[string]*TaskPhase{}
	for rows.Next() {
		p := &TaskPhase{}
		if err := rows.Scan(&p.ID, &p.TaskID, &p.PhaseKey, &p.Status, &p.EnteredAt, &p.ExitedAt, &p.ExitNote); err != nil {
			return nil, err
		}
		byKey[p.PhaseKey] = p
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]*TaskPhase, 0, len(MethodologyPhaseKeys))
	for i, key := range MethodologyPhaseKeys {
		if p, ok := byKey[key]; ok {
			p.Position = i + 1
			out = append(out, p)
		}
	}
	return out, nil
}

// SetPhaseStatus transitions one phase and returns the full pipeline. Guards:
//   - 'done' requires a non-empty exitNote (the proof the exit criteria were met)
//     and that every earlier phase is already done/skipped;
//   - 'active' requires that the phase is the first non-done/skipped phase in the
//     pipeline (only the phase after the last closed one may start);
//   - 'skipped' requires the same earlier-phases precondition as 'active' so the
//     pipeline cannot be punctured from the middle.
//
// Re-applying the current status is a no-op (except that exit notes may be
// enriched on an already-done phase).
func (d *DB) SetPhaseStatus(taskID int64, phaseKey, status, exitNote string) ([]*TaskPhase, error) {
	if _, ok := phasePosition(phaseKey); !ok {
		return nil, fmt.Errorf("%w: %q", ErrPhaseInvalidKey, phaseKey)
	}
	switch status {
	case PhasePending, PhaseActive, PhaseDone, PhaseSkipped:
	default:
		return nil, fmt.Errorf("%w: %q", ErrPhaseInvalidStatus, status)
	}
	if status == PhaseDone && exitNote == "" {
		return nil, ErrPhaseNoExitNote
	}
	// Trim once up front: a whitespace-only exit note is not a proof either.
	exitNote = strings.TrimSpace(exitNote)
	if status == PhaseDone && exitNote == "" {
		return nil, ErrPhaseNoExitNote
	}

	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	// Serialize transitions per task so two concurrent advances read the same
	// pipeline snapshot and the sequential guards hold.
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtextextended('task_phases', $1))`, taskID); err != nil {
		return nil, err
	}
	phases, err := listTaskPhasesTx(tx, taskID)
	if err != nil {
		return nil, err
	}
	var target *TaskPhase
	for _, p := range phases {
		if p.PhaseKey == phaseKey {
			target = p
			break
		}
	}
	if target == nil {
		return nil, ErrPhaseNotFound
	}
	if target.Status != status {
		// Sequential guard: everything before this phase must be closed.
		if status == PhaseActive || status == PhaseDone || status == PhaseSkipped {
			for _, p := range phases {
				if p.PhaseKey == phaseKey {
					break
				}
				if p.Status != PhaseDone && p.Status != PhaseSkipped {
					return nil, fmt.Errorf("%w: phase %q blocked by %q (status=%s)",
						ErrPhaseNotSequential, phaseKey, p.PhaseKey, p.Status)
				}
			}
		}
		if _, err := tx.Exec(`UPDATE task_phases SET
			status=$3,
			entered_at=CASE WHEN $3='active' THEN COALESCE(entered_at, now()) ELSE entered_at END,
			exited_at =CASE WHEN $3='done'   THEN COALESCE(exited_at,  now()) ELSE exited_at  END
		WHERE task_id=$1 AND phase_key=$2`, taskID, phaseKey, status); err != nil {
			return nil, err
		}
	}
	if exitNote != "" {
		if _, err := tx.Exec(`UPDATE task_phases SET exit_note=$3
		WHERE task_id=$1 AND phase_key=$2 AND exit_note IS DISTINCT FROM $3`, taskID, phaseKey, exitNote); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return d.ListTaskPhases(taskID)
}

// listTaskPhasesTx reads the phases inside a transaction, locking the rows so a
// concurrent transition cannot interleave between the guard read and the write.
// Uses *sql.Tx via a minimal interface so the helper stays testable.
func listTaskPhasesTx(tx rowQuerier, taskID int64) ([]*TaskPhase, error) {
	rows, err := tx.Query(`SELECT phase_key, status FROM task_phases WHERE task_id=$1 FOR UPDATE`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byKey := map[string]*TaskPhase{}
	for rows.Next() {
		p := &TaskPhase{}
		if err := rows.Scan(&p.PhaseKey, &p.Status); err != nil {
			return nil, err
		}
		byKey[p.PhaseKey] = p
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Row order in PG is not guaranteed — always present in canonical order.
	out := make([]*TaskPhase, 0, len(MethodologyPhaseKeys))
	for _, key := range MethodologyPhaseKeys {
		if p, ok := byKey[key]; ok {
			out = append(out, p)
		}
	}
	return out, nil
}
