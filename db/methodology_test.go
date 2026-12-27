package db

import (
	"errors"
	"testing"
	"time"
)

// TestMethodologyMigrationIdempotent applies the schema twice and verifies the
// task_phases table exists with the expected columns. A non-idempotent migration
// would fail the second application. Skips without PG, like every db test.
func TestMethodologyMigrationIdempotent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	if err := applySchemaWithRetry(t.Context(), d.DB, time.Sleep); err != nil {
		t.Fatalf("second schema application failed (idempotency broken): %v", err)
	}
	var cols int
	if err := d.QueryRow(`SELECT count(*) FROM information_schema.columns
WHERE table_name='task_phases' AND column_name IN ('task_id','phase_key','status','entered_at','exited_at','exit_note')`).Scan(&cols); err != nil {
		t.Fatal(err)
	}
	if cols != 6 {
		t.Fatalf("task_phases columns: found %d/6", cols)
	}
}

// TestMethodologyPhasesCreatedOnce: EnsureTaskPhases seeds the 10 canonical
// phases in order and is idempotent — a second call must not duplicate or
// reorder anything.
func TestMethodologyPhasesCreatedOnce(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("methodology-phases", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	if err := d.EnsureTaskPhases(task.ID); err != nil {
		t.Fatalf("ensure phases: %v", err)
	}
	if err := d.EnsureTaskPhases(task.ID); err != nil {
		t.Fatalf("ensure phases (2nd): %v", err)
	}
	phases, err := d.ListTaskPhases(task.ID)
	if err != nil {
		t.Fatalf("list phases: %v", err)
	}
	if len(phases) != len(MethodologyPhaseKeys) {
		t.Fatalf("phase count: got %d, want %d", len(phases), len(MethodologyPhaseKeys))
	}
	for i, p := range phases {
		if p.PhaseKey != MethodologyPhaseKeys[i] {
			t.Fatalf("phase order: position %d is %q, want %q", i+1, p.PhaseKey, MethodologyPhaseKeys[i])
		}
		if p.Status != PhasePending {
			t.Fatalf("fresh phase %q status: got %q, want pending", p.PhaseKey, p.Status)
		}
		if p.Position != i+1 {
			t.Fatalf("position: got %d, want %d", p.Position, i+1)
		}
	}
}

// TestMethodologySequentialGuard: only the phase after the last closed phase can
// become active; jumping ahead is refused with ErrPhaseNotSequential. Skips
// (skipped status) may open the next phase — but skipping non-adjacent phases
// still requires everything before them to be closed.
func TestMethodologySequentialGuard(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("methodology-seq", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	if err := d.EnsureTaskPhases(task.ID); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	// Jumping straight to enum without closing recon/preengagement must fail.
	if _, err := d.SetPhaseStatus(task.ID, "enum", PhaseActive, ""); !errors.Is(err, ErrPhaseNotSequential) {
		t.Fatalf("jump-ahead: want ErrPhaseNotSequential, got %v", err)
	}
	// done without an exit note is refused — no proof-skip.
	if _, err := d.SetPhaseStatus(task.ID, "preengagement", PhaseDone, ""); !errors.Is(err, ErrPhaseNoExitNote) {
		t.Fatalf("done w/o note: want ErrPhaseNoExitNote, got %v", err)
	}
	// Proper path: activate → done(note) → next activate.
	if _, err := d.SetPhaseStatus(task.ID, "preengagement", PhaseActive, ""); err != nil {
		t.Fatalf("activate preengagement: %v", err)
	}
	phases, err := d.SetPhaseStatus(task.ID, "preengagement", PhaseDone, "RoE signed, scope confirmed, kickoff done")
	if err != nil {
		t.Fatalf("done preengagement: %v", err)
	}
	if phases[0].Status != PhaseDone || phases[0].ExitedAt == nil {
		t.Fatalf("preengagement after done: %+v", phases[0])
	}
	if phases[0].ExitNote == "" {
		t.Fatalf("done phase must persist exit_note")
	}
	// Now recon may activate; enum may not.
	if _, err := d.SetPhaseStatus(task.ID, "recon", PhaseActive, ""); err != nil {
		t.Fatalf("activate recon: %v", err)
	}
	if _, err := d.SetPhaseStatus(task.ID, "enum", PhaseActive, ""); !errors.Is(err, ErrPhaseNotSequential) {
		t.Fatalf("enum while recon active: want ErrPhaseNotSequential, got %v", err)
	}
	// Skipping recon (with the same earlier-phase precondition) lets enum activate.
	if _, err := d.SetPhaseStatus(task.ID, "recon", PhaseSkipped, ""); err != nil {
		t.Fatalf("skip recon: %v", err)
	}
	if _, err := d.SetPhaseStatus(task.ID, "enum", PhaseActive, ""); err != nil {
		t.Fatalf("activate enum after skip: %v", err)
	}
	// Invalid key/status are rejected with sentinel errors.
	if _, err := d.SetPhaseStatus(task.ID, "not-a-phase", PhaseActive, ""); !errors.Is(err, ErrPhaseInvalidKey) {
		t.Fatalf("bad key: want ErrPhaseInvalidKey, got %v", err)
	}
	if _, err := d.SetPhaseStatus(task.ID, "recon", "bogus", ""); !errors.Is(err, ErrPhaseInvalidStatus) {
		t.Fatalf("bad status: want ErrPhaseInvalidStatus, got %v", err)
	}
}

// TestMethodologyDoneRequiresExitNote: 'done' is impossible without a note even
// for a later phase whose predecessors are all closed; the note is required, not
// optional. Also verifies annotating an already-done phase preserves its note.
func TestMethodologyDoneRequiresExitNote(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("methodology-note", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	if err := d.EnsureTaskPhases(task.ID); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	// Close everything up to reporting, then try to close reporting noteless.
	notes := map[int]string{0: "scope locked", 1: "surface mapped", 2: "app inventory complete"}
	for i, key := range MethodologyPhaseKeys[:3] {
		if _, err := d.SetPhaseStatus(task.ID, key, PhaseActive, ""); err != nil {
			t.Fatalf("activate %s: %v", key, err)
		}
		if _, err := d.SetPhaseStatus(task.ID, key, PhaseDone, notes[i]); err != nil {
			t.Fatalf("done %s: %v", key, err)
		}
	}
	next := MethodologyPhaseKeys[3]
	if _, err := d.SetPhaseStatus(task.ID, next, PhaseDone, ""); !errors.Is(err, ErrPhaseNoExitNote) {
		t.Fatalf("done %s w/o note: want ErrPhaseNoExitNote, got %v", next, err)
	}
	// The refused transition must not have mutated anything.
	phases, err := d.ListTaskPhases(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if phases[3].Status != PhasePending {
		t.Fatalf("refused transition mutated status: %q", phases[3].Status)
	}
	// With a note it works, and the note round-trips.
	phases, err = d.SetPhaseStatus(task.ID, next, PhaseDone, "nuclei scan complete, verified PoCs on 2 hosts")
	if err != nil {
		t.Fatalf("done with note: %v", err)
	}
	if phases[3].Status != PhaseDone || phases[3].ExitNote != "nuclei scan complete, verified PoCs on 2 hosts" {
		t.Fatalf("note roundtrip: %+v", phases[3])
	}
	// Annotating an already-done phase replaces the note without breaking state.
	phases, err = d.SetPhaseStatus(task.ID, next, PhaseDone, "updated: 3 verified PoCs")
	if err != nil {
		t.Fatalf("re-annotate: %v", err)
	}
	if phases[3].ExitNote != "updated: 3 verified PoCs" || phases[3].ExitedAt == nil {
		t.Fatalf("re-annotate result: %+v", phases[3])
	}
	// exit_note with only whitespace is not a proof.
	task2, err := d.CreateTaskWithOptions("methodology-note2", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatalf("create task2: %v", err)
	}
	if err := d.EnsureTaskPhases(task2.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetPhaseStatus(task2.ID, "preengagement", PhaseDone, "   "); !errors.Is(err, ErrPhaseNoExitNote) {
		t.Fatalf("whitespace note: want ErrPhaseNoExitNote, got %v", err)
	}
}
