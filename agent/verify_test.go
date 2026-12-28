package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/evidence"
)

func recordTestFinding(t *testing.T, ts *ToolSet) int64 {
	t.Helper()
	res, err := ts.addFinding().Call(t.Context(), json.RawMessage(`{"vulnclass":"TEST","severity":"low","summary":"verify fixture","evidence":"poc output"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		FindingID int64 `json:"finding_id,string"`
	}
	_ = json.Unmarshal([]byte(strings.SplitN(res.Flatten(), "\n", 2)[1]), &out)
	return out.FindingID
}

func TestVerifyFindingVerdicts(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("verify fixture", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "fixture")
	ts.taskID = task.ID
	ts.SetFindingRecorder(evidence.New(d, nil, t.TempDir()))
	call := func(body string) string {
		t.Helper()
		res, err := ts.verifyFinding().Call(t.Context(), json.RawMessage(body), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}
	id := recordTestFinding(t, ts)
	if got := call(`{"finding_id":` + int64Str(id) + `,"confirmed":true,"verification_note":"replayed poc, got root"}`); !strings.Contains(got, "confirmed=true") {
		t.Fatal(got)
	}
	f, err := d.GetFinding(id)
	if err != nil || f == nil || f.VerifiedAt == nil || !strings.Contains(f.VerificationNote, "replayed poc") {
		t.Fatalf("verified_at not set: %+v %v", f, err)
	}

	id2 := recordTestFinding(t, ts)
	if got := call(`{"finding_id":` + int64Str(id2) + `,"confirmed":false,"verification_note":"poc no longer reproduces"}`); !strings.Contains(got, "confirmed=false") {
		t.Fatal(got)
	}
	f2, err := d.GetFinding(id2)
	if err != nil || f2 == nil || f2.DisputedAt == nil {
		t.Fatalf("disputed_at not set: %+v %v", f2, err)
	}

	if got := call(`{"finding_id":999999,"confirmed":true,"verification_note":"x"}`); !strings.Contains(got, "finding does not exist") {
		t.Fatal(got)
	}
	if got := call(`{"finding_id":` + int64Str(id) + `,"confirmed":true,"verification_note":""}`); !strings.Contains(got, "verification_note") {
		t.Fatal(got)
	}
}

func int64Str(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
