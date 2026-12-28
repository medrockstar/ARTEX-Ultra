package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func chainTestFinding(t *testing.T, ts *ToolSet, severity string) int64 {
	t.Helper()
	res, err := ts.addFinding().Call(t.Context(), json.RawMessage(`{"vulnclass":"TEST","severity":"`+severity+`","summary":"chain fixture","evidence":"poc output"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		FindingID int64 `json:"finding_id,string"`
	}
	_ = json.Unmarshal([]byte(strings.SplitN(res.Flatten(), "\n", 2)[1]), &out)
	return out.FindingID
}

func callChainFindings(t *testing.T, ts *ToolSet, body string) string {
	t.Helper()
	res, err := ts.chainFinding().Call(t.Context(), json.RawMessage(body), nil)
	if err != nil {
		t.Fatal(err)
	}
	return res.Flatten()
}

func TestChainFindings(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("chain fixture", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "fixture")
	ts.taskID = task.ID

	// Two chained findings: high + high → boost to critical (chain is more
	// than the sum of its parts).
	id1 := chainTestFinding(t, ts, "high")
	id2 := chainTestFinding(t, ts, "high")
	got := callChainFindings(t, ts, `{"chain_name":"SSRF→creds→admin","findings_ids":[`+int64Str(id1)+`,`+int64Str(id2)+`],"narrative":"SSRF leaks creds, creds grant admin","impact":"full admin takeover"}`)
	if !strings.Contains(got, "aggregated severity: critical") {
		t.Fatalf("expected boosted critical, got: %s", got)
	}
	if !strings.Contains(got, "not re-verified") {
		t.Fatalf("expected unverified warning, got: %s", got)
	}

	// Single max member, no boost pair: low + medium stays medium.
	id3 := chainTestFinding(t, ts, "low")
	id4 := chainTestFinding(t, ts, "medium")
	got = callChainFindings(t, ts, `{"chain_name":"weak chain","findings_ids":[`+int64Str(id3)+`,`+int64Str(id4)+`],"narrative":"a then b","impact":"info exposure"}`)
	if !strings.Contains(got, "aggregated severity: medium") {
		t.Fatalf("expected max=medium without boost, got: %s", got)
	}

	// Unknown finding id → error.
	if got := callChainFindings(t, ts, `{"chain_name":"x","findings_ids":[`+int64Str(id1)+`,999999],"narrative":"n","impact":"i"}`); !strings.Contains(got, "finding does not exist") {
		t.Fatalf("expected not-found error, got: %s", got)
	}

	// Task mismatch: a finding from another task must be rejected.
	task2, err := d.CreateTask("other task", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task2.ID)
	ts2 := NewToolSet(d.Exploration(task2.ExplorationID), "fixture")
	ts2.taskID = task2.ID
	other := chainTestFinding(t, ts2, "high")
	if got := callChainFindings(t, ts, `{"chain_name":"x","findings_ids":[`+int64Str(id1)+`,`+int64Str(other)+`],"narrative":"n","impact":"i"}`); !strings.Contains(got, "does not belong to this task") {
		t.Fatalf("expected task mismatch error, got: %s", got)
	}

	// Persisted chain: rows exist and member order is preserved.
	chains, err := d.ListFindingChains(task.ID)
	if err != nil || len(chains) != 2 {
		t.Fatalf("ListFindingChains: %d chains, err=%v", len(chains), err)
	}
	c, err := d.GetFindingChain(chains[0].ID)
	if err != nil || c == nil || len(c.Findings) != 2 {
		t.Fatalf("GetFindingChain: %+v %v", c, err)
	}
	if c.Findings[0].ID != id3 || c.Findings[1].ID != id4 {
		t.Fatalf("chain order not preserved: %d %d", c.Findings[0].ID, c.Findings[1].ID)
	}
	if c.Severity != db.SeverityMedium {
		t.Fatalf("persisted severity mismatch: %s", c.Severity)
	}
}
