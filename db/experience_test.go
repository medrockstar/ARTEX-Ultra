package db

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestExperienceRecordRecallIdempotent: record → recall round-trip, idempotent
// re-record (same scope+kind+entry refreshes updated_at, no duplicate), and the
// hits ledger bumps on recall. Skips without PG, like every db test.
func TestExperienceRecordRecallIdempotent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	if err := applySchemaWithRetry(t.Context(), d.DB, nil); err != nil {
		t.Fatalf("schema: %v", err)
	}
	scope := "framework:artex-test-" + fmt.Sprintf("%d", time.Now().UnixNano())
	id1, err := d.RecordExperience(scope, ExpTechnique, "payload /?s=index works on this build", 0)
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	id2, err := d.RecordExperience(scope, ExpTechnique, "payload /?s=index works on this build", 0)
	if err != nil {
		t.Fatalf("re-record: %v", err)
	}
	if id1 != id2 {
		t.Fatalf("re-record created a duplicate: %d vs %d", id1, id2)
	}
	if _, err := d.RecordExperience(scope, ExpLesson, "auth bypass is a honeypot on this target", 0); err != nil {
		t.Fatalf("record lesson: %v", err)
	}
	got, err := d.RecallExperience(scope, "", 20)
	if err != nil {
		t.Fatalf("recall: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(got))
	}
	// newest first: the lesson (recorded later) must come first.
	if got[0].Kind != ExpLesson {
		t.Fatalf("expected lesson first, got %s", got[0].Kind)
	}
	if _, err := d.RecallExperience(scope, ExpTechnique, 20); err != nil {
		t.Fatalf("recall kind-filtered: %v", err)
	}
	var hits int
	if err := d.QueryRow(`SELECT hits FROM agent_experience WHERE id=$1`, id1).Scan(&hits); err != nil {
		t.Fatal(err)
	}
	if hits != 2 {
		t.Fatalf("hits ledger: want 2 (both recalls), got %d", hits)
	}
}

// TestExperienceValidation: normalization and error paths.
func TestExperienceValidation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	if _, err := d.RecordExperience("   ", "technique", "x", 0); !errors.Is(err, ErrExperienceScopeRequired) {
		t.Fatalf("empty scope: want ErrExperienceScopeRequired, got %v", err)
	}
	if _, err := d.RecordExperience("framework:x", "technique", "  ", 0); !errors.Is(err, ErrExperienceEntryRequired) {
		t.Fatalf("empty entry: want ErrExperienceEntryRequired, got %v", err)
	}
	if _, err := d.RecordExperience("framework:x", "memo", "x", 0); !errors.Is(err, ErrExperienceKindInvalid) {
		t.Fatalf("bad kind: want ErrExperienceKindInvalid, got %v", err)
	}
	if _, err := d.RecallExperience("framework:x", "memo", 0); !errors.Is(err, ErrExperienceKindInvalid) {
		t.Fatalf("bad kind on recall: want ErrExperienceKindInvalid, got %v", err)
	}
	// normalization: scope lowercased + whitespace collapsed, entry clamped.
	long := strings.Repeat("p", MaxExperienceEntryLen+200)
	if _, err := d.RecordExperience("  FRAMEWORK:   Norm  ", ExpObserved, long, 0); err != nil {
		t.Fatalf("normalized record: %v", err)
	}
	got, err := d.RecallExperience("framework:norm", "", 5)
	if err != nil {
		t.Fatalf("recall normalized: %v", err)
	}
	if len(got) != 1 || len(got[0].Entry) != MaxExperienceEntryLen {
		t.Fatalf("normalization failed: %d entries, entry len %d", len(got), len(got[0].Entry))
	}
}
