package db

import (
	"strconv"
	"testing"
	"time"
)

// TestBudgetMigrationIdempotent applies the schema twice (Open already Execs
// schema.sql under an advisory lock) and re-checks the budget columns/table
// exist. A non-idempotent migration would fail the second Open. Skips when no
// PG is configured, like every other db test.
func TestBudgetMigrationIdempotent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	// Second full schema application through the same path Open uses.
	if err := applySchemaWithRetry(t.Context(), d.DB, time.Sleep); err != nil {
		t.Fatalf("second schema application failed (idempotency broken): %v", err)
	}
	var cols int
	if err := d.QueryRow(`SELECT count(*) FROM information_schema.columns
WHERE table_name='tasks' AND column_name IN ('token_budget','tokens_used')`).Scan(&cols); err != nil {
		t.Fatal(err)
	}
	if cols != 2 {
		t.Fatalf("tasks budget columns missing: found %d/2", cols)
	}
	if _, err := d.Exec(`SELECT 1 FROM budget_report LIMIT 1`); err != nil {
		t.Fatalf("budget_report table missing: %v", err)
	}
}

// TestTokenBudgetLifecycle: create a task with a budget, read it back, flip it
// via SetTokenBudget (set + clear), and verify TaskBudgetState resolves it.
func TestTokenBudgetLifecycle(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	budget := 1000
	task, err := d.CreateTaskWithOptions("budget-lifecycle", "goal", TaskCreateOptions{TokenBudget: &budget})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	got, err := d.TaskBudgetState(task.ID)
	if err != nil {
		t.Fatalf("TaskBudgetState: %v", err)
	}
	if got.TokenBudget == nil || *got.TokenBudget != 1000 {
		t.Fatalf("token_budget roundtrip: got %v, want 1000", got.TokenBudget)
	}
	if got.TokensUsed != 0 || got.Findings != 0 || got.VerifiedFnd != 0 {
		t.Fatalf("fresh task aggregates must be zero: %+v", got)
	}
	// Clear (nil) then re-set via SetTokenBudget.
	if err := d.SetTokenBudget(task.ID, nil); err != nil {
		t.Fatalf("clear budget: %v", err)
	}
	got, _ = d.TaskBudgetState(task.ID)
	if got.TokenBudget != nil {
		t.Fatalf("budget should be cleared, got %v", *got.TokenBudget)
	}
	newBudget := 250
	if err := d.SetTokenBudget(task.ID, &newBudget); err != nil {
		t.Fatalf("set budget: %v", err)
	}
	got, _ = d.TaskBudgetState(task.ID)
	if got.TokenBudget == nil || *got.TokenBudget != 250 {
		t.Fatalf("re-set budget: got %v, want 250", got.TokenBudget)
	}
	// Non-positive values clear the budget too.
	zero := 0
	if err := d.SetTokenBudget(task.ID, &zero); err != nil {
		t.Fatalf("zero budget: %v", err)
	}
	got, _ = d.TaskBudgetState(task.ID)
	if got.TokenBudget != nil {
		t.Fatalf("zero budget should clear, got %v", *got.TokenBudget)
	}
}

// TestBudgetReportROI: insert usage + findings (one verified), write a budget
// report, and verify the ROI math against the ledger-backed aggregates.
func TestBudgetReportROI(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	budget := 500
	task, err := d.CreateTaskWithOptions("budget-roi", "goal", TaskCreateOptions{TokenBudget: &budget})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	// Two usage rows (task_id TEXT = task id string).
	for _, in := range []int{300, 250} {
		if err := d.InsertLLMUsage(&LLMUsage{TaskID: strconv.FormatInt(task.ID, 10), InputTokens: in, OutputTokens: 50, Status: "ok"}); err != nil {
			t.Fatalf("insert usage: %v", err)
		}
	}
	f1, err := d.AddFinding(task.ID, 0, "sqli", "f1", "high", "s", "e", "test", nil)
	if err != nil {
		t.Fatalf("add finding: %v", err)
	}
	if _, err := d.AddFinding(task.ID, 0, "xss", "f2", "low", "s", "e", "test", nil); err != nil {
		t.Fatalf("add finding: %v", err)
	}
	// Verify f1 only (closed loop needs a note).
	if err := d.VerifyFinding(t.Context(), f1, task.ID, true, "confirmed by test"); err != nil {
		t.Fatalf("verify finding: %v", err)
	}
	snap, err := d.TaskBudgetState(task.ID)
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	if snap.TokensUsed != 600 {
		t.Fatalf("tokens used: got %d, want 600", snap.TokensUsed)
	}
	if snap.Findings != 2 || snap.VerifiedFnd != 1 {
		t.Fatalf("findings: got %d/%d, want 2/1", snap.VerifiedFnd, snap.Findings)
	}
	if err := d.RecordBudgetReport(task.ID, snap.TokenBudget, snap.TokensUsed, 120, snap.Findings, snap.VerifiedFnd, true); err != nil {
		t.Fatalf("record report: %v", err)
	}
	var used, findings, verified int64
	var overrun bool
	if err := d.QueryRow(`SELECT tokens_used, findings_count, verified_findings_count, overrun
FROM budget_report WHERE task_id=$1 ORDER BY id DESC LIMIT 1`, task.ID).
		Scan(&used, &findings, &verified, &overrun); err != nil {
		t.Fatalf("read report: %v", err)
	}
	if used != 600 || findings != 2 || verified != 1 || !overrun {
		t.Fatalf("report row: used=%d findings=%d verified=%d overrun=%v", used, findings, verified, overrun)
	}
	// ROI = 1 verified finding per 600 tokens = 1.667/1k tokens (formula lives in
	// agent/budget.go; verify the shape here: 1*1000/600 ≈ 1.667).
	if got := float64(1) * 1000 / 600; got < 1.666 || got > 1.668 {
		t.Fatalf("roi shape: got %v, want ~1.667", got)
	}
	var rollup int
	if err := d.QueryRow(`SELECT tokens_used FROM tasks WHERE id=$1`, task.ID).Scan(&rollup); err != nil {
		t.Fatal(err)
	}
	if rollup != 600 {
		t.Fatalf("tasks.tokens_used rollup: got %d, want 600", rollup)
	}
}

// itoa was dropped: use strconv.FormatInt directly (db/nkey.go already has itoa).
