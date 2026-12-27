package db

import (
	"encoding/json"
	"testing"
	"time"
)

// TestInterceptRecallAndStaleSweep covers the durable approval memory:
//  1. A decided row (allowed) on a call is recalled for the identical call —
//     and only for the identical call (jsonb equality ignores key order and
//     whitespace, but any input difference must miss).
//  2. A decided row older than the recall window is not recalled.
//  3. Rows still 'pending' after a previous process died are auto-denied by
//     DenyStalePendingIntercepts (startup zombie sweep).
func TestInterceptRecallAndStaleSweep(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	taskID := "durable-approval-test"
	tool := "shell"

	// 1. A decided 'allowed' row is recalled for the identical call, even when
	// the raw JSON differs in key order/whitespace (jsonb equality).
	allow := `{"cmd":"id","timeout":30}`
	if _, err := d.CreateDecidedIntercept(0, 0, taskID, "tester", tool,
		[]byte(`{"timeout":30,"cmd":"id"}`), "allowed", "test"); err != nil {
		t.Fatal(err)
	}
	got, err := d.RecallInterceptDecision(taskID, tool, jsonRaw(`{"cmd": "id", "timeout": 30}`), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !got {
		t.Fatalf("identical call (key order/whitespace differ) must recall allowed, got recall=false")
	}

	// 2. A different input must NOT recall.
	got, err = d.RecallInterceptDecision(taskID, tool, jsonRaw(`{"cmd":"whoami"}`), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got {
		t.Fatalf("different input must not recall")
	}

	// 3. A decision older than the window must NOT recall.
	stamp := time.Now().UnixNano()
	oldTask := "durable-approval-test-old"
	if _, err := d.CreateDecidedIntercept(0, 0, oldTask, "tester", tool,
		[]byte(`{"cmd":"old"}`), "allowed", "test"); err != nil {
		t.Fatal(err)
	}
	// Backdate the decision beyond the window.
	if _, err := d.Exec(`UPDATE intercept_pending SET decided_at = NOW() - interval '25 hours' WHERE task_id=$1`, oldTask); err != nil {
		t.Fatal(err)
	}
	got, err = d.RecallInterceptDecision(oldTask, tool, jsonRaw(`{"cmd":"old"}`), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got {
		t.Fatalf("decision older than recall window must not recall")
	}
	_ = stamp

	// 4. A pending row left by a dead process is auto-denied by the sweep.
	pendingTask := "durable-approval-sweep-test"
	if _, err := d.CreateInterceptPending(0, 0, pendingTask, "tester", tool, []byte(allow), "test"); err != nil {
		t.Fatal(err)
	}
	n, err := d.DenyStalePendingIntercepts()
	if err != nil {
		t.Fatal(err)
	}
	if n < 1 {
		t.Fatalf("sweep must resolve at least the pending row we just created, got %d", n)
	}
	var status, source string
	if err := d.QueryRow(`SELECT status, decision_source FROM intercept_pending WHERE task_id=$1 AND tool_name=$2 AND status='denied' AND decision_source='stale' ORDER BY id DESC LIMIT 1`,
		pendingTask, tool).Scan(&status, &source); err != nil {
		t.Fatalf("sweep must leave the row as denied/stale: %v", err)
	}
	if status != "denied" || source != "stale" {
		t.Fatalf("sweep row status=%s source=%s, want denied/stale", status, source)
	}
}

// jsonRaw marshals s as JSON for the jsonb comparison columns.
func jsonRaw(s string) []byte {
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		panic(err)
	}
	b, _ := json.Marshal(v)
	return b
}
