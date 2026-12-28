package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// #14 Post-task auto-assessment (task retrospective). When a task settles into
// a terminal state, the engine synthesizes a compact, machine-learned summary
// of what happened and records it into the cross-task experience memory
// (db.ExperienceEntry) so future engagements against the same target class
// start from lessons already paid for. All errors are swallowed: the
// retrospective may never break settlement, and its cost is bounded (no LLM
// calls; pure SQL + heuristics — a PentAGI-style "adviser" LLM pass can be
// added later as a second tier, see backlog §26 P-1).

// RetroScope is the experience-memory fingerprint a retrospective is written
// under. Scopes follow the recall_experience convention (framework:<name> /
// product:<name> / stack:<name> / generic:<topic>), lowercase, no whitespace
// (db.NormalizeExperienceScope strips any anyway).
const (
	retroScopeOutcome = "generic:task-outcome"
	retroScopeLesson  = "generic:task-lessons"
)

// retroMaxFindings caps the findings pulled for assessment (memory economy).
const retroMaxFindings = 40

// RetroAssessment is the machine-computed self-assessment for one settled task.
// Computed from persisted state only (status, findings, goal) — deterministic,
// reproducible, free.
type RetroAssessment struct {
	TaskID      string
	Status      string // terminal status: done | timeout | failed
	Goal        string
	FindingsTotal     int
	Confirmed         int // confirmed+resolved+fixed (true positives)
	FalsePositives    int
	Untriaged         int // pending+in_progress (triage debt left behind)
	BySeverity        map[string]int
	DurationSeconds   int64 // first run → settlement; 0 = never ran
	Grade             string
	OutcomeNote       string // one-line outcome (recorded as an 'observed')
	LessonNotes       []string // pitfalls worth remembering (recorded as 'lesson')
}

// retroGrade computes a Golem-style A–F letter from outcome facts. Task-level
// grading answers "did the engagement produce decision-grade knowledge":
// confirmed findings weigh positively, false positives and untriaged debt
// weigh negatively, and a timeout with zero confirmed findings fails outright.
func retroGrade(a *RetroAssessment) string {
	if a.FindingsTotal == 0 {
		// A clean result is only trustworthy if the run finished; a timed-out
		// sweep with nothing to show is "never looked", not "all clear".
		if a.Status == "done" {
			return "B" // finished, nothing found — plausibly a clean target
		}
		return "D" // interrupted before producing any signal
	}
	switch {
	case a.Confirmed > 0 && a.FalsePositives == 0 && a.Untriaged == 0:
		return "A" // decisive: true positives, no noise, no triage debt
	case a.Confirmed > 0 && a.FalsePositives <= a.Confirmed/2 && a.Untriaged == 0:
		return "B" // good hit rate, fully triaged
	case a.Confirmed > 0:
		return "C" // produced value but noisy or partially triaged
	case a.FalsePositives > 0 && a.Untriaged == 0:
		return "D" // all noise, but at least the operator knows it
	default:
		return "F" // no confirmed value, noise or untriaged debt left behind
	}
}

// retroLessonNotes derives reusable lessons from finding facts. Every note is
// phrased to stay true when copied to any future task against a similar
// target class (the experience memory rejects target-specific secrets).
func retroLessonNotes(a *RetroAssessment) []string {
	var notes []string
	if a.FalsePositives > 0 && a.Confirmed == 0 {
		notes = append(notes, fmt.Sprintf(
			"prior sweeps on this target class produced %d false positives and 0 confirmed findings — calibrate detection confidence before trusting raw scanner-style output",
			a.FalsePositives))
	}
	if a.Untriaged > 0 && a.Status == "timeout" {
		notes = append(notes, fmt.Sprintf(
			"task hit its deadline with %d findings still untriaged — budget triage time explicitly when the target class is broad",
			a.Untriaged))
	}
	return notes
}

// retroOutcomeNote renders the single-line outcome recorded as an 'observed'
// entry: the first thing a future recall_experience query should surface.
func retroOutcomeNote(a *RetroAssessment) string {
	sev := ""
	for _, s := range []string{"critical", "high", "medium", "low"} {
		if n := a.BySeverity[s]; n > 0 {
			sev += fmt.Sprintf("%s=%d ", s, n)
		}
	}
	sev = strings.TrimSpace(sev)
	outcome := "clean"
	if a.FindingsTotal > 0 {
		outcome = fmt.Sprintf("%d findings (%s)", a.FindingsTotal, sev)
	}
	end := a.Status
	if a.Status == "done" && a.DurationSeconds > 0 {
		end = fmt.Sprintf("done in %s", time.Duration(a.DurationSeconds)*time.Second)
	}
	note := fmt.Sprintf("task ended %s, %s, grade %s", end, outcome, a.Grade)
	if a.FalsePositives > 0 {
		note += fmt.Sprintf(", %d false positives", a.FalsePositives)
	}
	if a.Untriaged > 0 {
		note += fmt.Sprintf(", %d untriaged", a.Untriaged)
	}
	return note
}

// assessTaskRetro builds the assessment from persisted state only. Called from
// settleTask (deadline path) and the goalless-done path — never blocks either.
func (e *Engine) assessTaskRetro(t *Task, status string) *RetroAssessment {
	a := &RetroAssessment{
		TaskID:     t.ID,
		Status:     status,
		Goal:       t.Goal,
		BySeverity: map[string]int{},
	}
	if t.FirstRunAt > 0 {
		a.DurationSeconds = time.Now().Unix() - t.FirstRunAt
	}
	pg := e.m.PG()
	if pg == nil {
		return a
	}
	findings, _, err := pg.ListFindingsPage(db.FindingFilter{TaskID: t.ID, Sort: "severity"}, 1, retroMaxFindings)
	if err == nil {
		for _, f := range findings {
			a.FindingsTotal++
			a.BySeverity[f.Severity]++
			switch f.Status {
			case db.FindingConfirmed, db.FindingResolved, db.FindingFixed:
				a.Confirmed++
			case db.FindingFalsePositive:
				a.FalsePositives++
			case db.FindingPending, db.FindingInProgress:
				a.Untriaged++
			}
		}
	}
	a.Grade = retroGrade(a)
	a.OutcomeNote = retroOutcomeNote(a)
	a.LessonNotes = retroLessonNotes(a)
	return a
}

// recordTaskRetro persists the assessment into the experience memory. Every
// error is swallowed with a log line: memory write failures must never break
// settlement. sourceTaskID attributes the entries to this task so a future
// curation pass can trace provenance.
func (e *Engine) recordTaskRetro(t *Task, a *RetroAssessment) {
	pg := e.m.PG()
	if pg == nil || a == nil {
		return
	}
	taskIDInt, _ := strconv.ParseInt(t.ID, 10, 64)
	record := func(scope, kind, entry string) {
		if _, err := pg.RecordExperience(scope, kind, entry, taskIDInt); err != nil {
			log.Printf("[retro] task %s experience record (%s): %v", t.ID, kind, err)
		}
	}
	record(retroScopeOutcome, db.ExpObserved, a.OutcomeNote)
	for _, note := range a.LessonNotes {
		record(retroScopeLesson, db.ExpLesson, note)
	}
}

// emitTaskRetro posts the assessment as one transcript activity so the operator
// sees the self-assessment at settlement time (kind='retro', display-only).
func (e *Engine) emitTaskRetro(t *Task, a *RetroAssessment) {
	if a == nil {
		return
	}
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "retro",
		Summary: fmt.Sprintf("retro: %s (grade %s)", a.OutcomeNote, a.Grade)})
}

// runTaskRetro is the #14 hook: assess → record → emit, fully error-contained.
// Call after the terminal status CAS wins so the assessment reflects a settled
// task, never an in-flight one.
func (e *Engine) runTaskRetro(ctx context.Context, t *Task, status string) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[retro] task %s recovered: %v", t.ID, r)
		}
	}()
	a := e.assessTaskRetro(t, status)
	e.recordTaskRetro(t, a)
	e.emitTaskRetro(t, a)
}
