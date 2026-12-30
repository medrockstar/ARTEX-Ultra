package db

import "testing"

// ExistingFindingByClassAssets is the near-duplicate guard behind report_finding:
// it merges only a same-class finding on the exact same, non-empty asset set.
func TestExistingFindingByClassAssets(t *testing.T) {
	d := notifyTestDB(t)
	task, err := d.CreateTask("dedup fixture", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	es := d.Exploration(task.ExplorationID)
	// node_id left NULL on purpose: the guard reads only the findings table.
	if _, err := d.Exec(`INSERT INTO findings(task_id,vulnclass,name,severity,summary,evidence,worker,asset_ids)
VALUES($1,'idor','x','high','s','poc','w','[5]')`, task.ID); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name      string
		vulnclass string
		assets    []int64
		wantHit   bool
	}{
		{"same class + same asset", "idor", []int64{5}, true},
		{"different asset", "idor", []int64{6}, false},
		{"no asset (chaining safe)", "idor", nil, false},
		{"different class", "xss", []int64{5}, false},
		{"superset of assets", "idor", []int64{5, 6}, false},
	}
	for _, c := range cases {
		fid, _, err := es.ExistingFindingByClassAssets(task.ID, c.vulnclass, c.assets)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if (fid > 0) != c.wantHit {
			t.Fatalf("%s: got finding %d, wantHit=%v", c.name, fid, c.wantHit)
		}
	}
}
