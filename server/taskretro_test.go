package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// #14 task retrospective: grade heuristics, lesson derivation, and the real
// experience-memory write path (Postgres). The engine-side hook itself is
// covered indirectly: runTaskRetro only orchestrates these pieces with all
// errors swallowed.

func TestRetroGrade(t *testing.T) {
	base := func() *RetroAssessment {
		return &RetroAssessment{Status: "done", BySeverity: map[string]int{}}
	}
	cases := []struct {
		name  string
		mut   func(*RetroAssessment)
		grade string
	}{
		{"clean done", func(a *RetroAssessment) {}, "B"},
		{"interrupted, no signal", func(a *RetroAssessment) { a.Status = "timeout" }, "D"},
		{"decisive", func(a *RetroAssessment) {
			a.FindingsTotal, a.Confirmed = 3, 3
		}, "A"},
		{"good hit rate", func(a *RetroAssessment) {
			a.FindingsTotal, a.Confirmed, a.FalsePositives = 4, 3, 1
		}, "B"},
		{"noisy", func(a *RetroAssessment) {
			a.FindingsTotal, a.Confirmed, a.FalsePositives = 5, 2, 3
		}, "C"},
		{"all noise, triaged", func(a *RetroAssessment) {
			a.FindingsTotal, a.FalsePositives = 4, 4
		}, "D"},
		{"untriaged debt", func(a *RetroAssessment) {
			a.FindingsTotal, a.Untriaged = 4, 4
		}, "F"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := base()
			tc.mut(a)
			if got := retroGrade(a); got != tc.grade {
				t.Fatalf("retroGrade = %s, want %s", got, tc.grade)
			}
		})
	}
}

func TestRetroLessonAndOutcomeNotes(t *testing.T) {
	a := &RetroAssessment{Status: "timeout", BySeverity: map[string]int{},
		FindingsTotal: 5, FalsePositives: 2, Untriaged: 3, Grade: "C"}
	notes := retroLessonNotes(a)
	if len(notes) != 2 {
		t.Fatalf("expected 2 lessons (FP-calibration + triage-budget), got %d", len(notes))
	}
	note := retroOutcomeNote(a)
	for _, want := range []string{"timeout", "5 findings", "grade C", "2 false positives", "3 untriaged"} {
		if !strings.Contains(note, want) {
			t.Errorf("outcome note %q missing %q", note, want)
		}
	}
	// Zero-count severities are omitted (compact note); with all-zero counts the
	// severity list is empty.
	if strings.Contains(note, "high=") {
		t.Errorf("outcome note should omit zero-count severities: %q", note)
	}
	// Entries must fit the experience-memory caps (recall window economy).
	if len(note) > db.MaxExperienceEntryLen {
		t.Errorf("outcome note exceeds MaxExperienceEntryLen")
	}
}

// TestRetroRecordsExperience exercises the real persistence path against
// Postgres: a settled task's outcome and lessons must land in
// agent_experience under the retro scopes and be recallable.
func TestRetroRecordsExperience(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()

	e := NewEngine(m)
	task, err := m.CreateTaskWithOptions("retro subject", "prove the retro path", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tt, ok := m.Task(task.ID)
	if !ok {
		t.Fatalf("task %s not registered", task.ID)
	}
	pg := m.PG()
	defer pg.Exec(`DELETE FROM agent_experience WHERE source_task_id = $1`, taskIDInt64(t, task.ID)) //nolint:errcheck

	a := &RetroAssessment{TaskID: task.ID, Status: "done", Goal: task.Goal,
		BySeverity: map[string]int{"high": 1}, FindingsTotal: 1, Confirmed: 1,
		Grade: "A", OutcomeNote: "task ended done, 1 findings (high=1), grade A"}
	e.recordTaskRetro(tt, a)

	entries, err := pg.RecallExperience(retroScopeOutcome, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, en := range entries {
		if en.Entry == a.OutcomeNote {
			found = true
			if en.SourceTaskID == nil || *en.SourceTaskID != taskIDInt64(t, task.ID) {
				t.Errorf("outcome entry not attributed to source task: %+v", en.SourceTaskID)
			}
		}
	}
	if !found {
		t.Fatalf("outcome entry not recalled from %s", retroScopeOutcome)
	}
}

// taskIDInt64 parses a task id, failing the test on malformed ids.
func taskIDInt64(t *testing.T, id string) int64 {
	t.Helper()
	var n int64
	for _, c := range id {
		if c < '0' || c > '9' {
			t.Fatalf("non-numeric task id %q", id)
		}
		n = n*10 + int64(c-'0')
	}
	return n
}
