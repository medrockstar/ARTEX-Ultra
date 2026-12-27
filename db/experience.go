package db

import (
	"strings"
)

// Experience memory (#11/#18): a cross-task knowledge base keyed by a target
// fingerprint (scope). Rows survive the task that learned them, so the next
// engagement against the same framework/product starts from lessons already
// paid for. Access goes through the agent tools recall_experience /
// record_experience; this file is the storage layer.

// ExperienceKind values (kept in sync with the agent_experience CHECK).
const (
	ExpObserved  = "observed"  // fact seen on a target (service version, behavior)
	ExpTechnique = "technique" // what worked: payload, command, exploit path
	ExpLesson    = "lesson"    // what failed or misled: pitfalls, false positives
)

// MaxExperienceEntryLen caps one entry: memory entries must stay compact —
// the recall tool returns many of them in one prompt window.
const MaxExperienceEntryLen = 500

// MaxExperienceScopeLen caps the scope fingerprint (a short prefix, not prose).
const MaxExperienceScopeLen = 120

// NormalizeExperienceScope lowercases a scope fingerprint and strips ALL
// internal whitespace: scopes are compact machine fingerprints ("framework:
// thinkphp"), not prose, and variant spacing ("framework: thinkphp" vs
// "framework:thinkphp") must not fragment the memory into two keys. Returns
// "" when nothing usable remains.
func NormalizeExperienceScope(scope string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(scope)) {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// NormalizeExperienceEntry trims an entry and clamps it to the max length so a
// verbose model cannot bloat the recall window.
func NormalizeExperienceEntry(entry string) string {
	e := strings.TrimSpace(strings.Join(strings.Fields(entry), " "))
	if len(e) > MaxExperienceEntryLen {
		e = e[:MaxExperienceEntryLen]
	}
	return e
}

// ValidExperienceKind reports whether kind is one of the three canonical kinds.
func ValidExperienceKind(kind string) bool {
	switch kind {
	case ExpObserved, ExpTechnique, ExpLesson:
		return true
	}
	return false
}

// RecordExperience upserts one experience row. The UNIQUE (scope, kind, entry)
// constraint makes re-learning idempotent: the same lesson recorded again only
// refreshes updated_at (and re-attributes the source task), it never duplicates.
// scope/kind/entry are normalized first; empty scope or entry is rejected.
func (d *DB) RecordExperience(scope, kind, entry string, sourceTaskID int64) (int64, error) {
	scope = NormalizeExperienceScope(scope)
	entry = NormalizeExperienceEntry(entry)
	if scope == "" {
		return 0, ErrExperienceScopeRequired
	}
	if entry == "" {
		return 0, ErrExperienceEntryRequired
	}
	if !ValidExperienceKind(kind) {
		return 0, ErrExperienceKindInvalid
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO agent_experience(scope, kind, entry, source_task_id)
VALUES ($1, $2, $3, NULLIF($4, 0))
ON CONFLICT (scope, kind, entry)
DO UPDATE SET updated_at = now(), source_task_id = EXCLUDED.source_task_id
RETURNING id`, scope, kind, entry, sourceTaskID).Scan(&id)
	return id, err
}

// ExperienceEntry is one recalled row of the experience memory.
type ExperienceEntry struct {
	ID           int64  `json:"id"`
	Scope        string `json:"scope"`
	Kind         string `json:"kind"`
	Entry        string `json:"entry"`
	SourceTaskID *int64 `json:"source_task_id,omitempty"`
	Hits         int    `json:"hits"`
	UpdatedAt    string `json:"updated_at"`
}

// RecallExperience returns the newest entries matching a scope, bumping hits on
// everything returned (read-through usage ledger: hits = how often this lesson
// was actually consulted, the signal for later curation). kind, when non-empty,
// narrows to one kind; limit caps the window (server-side default when 0).
// Matching is exact scope; callers looking for variants should query each
// scope they care about (recall_experience accepts several).
func (d *DB) RecallExperience(scope, kind string, limit int) ([]*ExperienceEntry, error) {
	scope = NormalizeExperienceScope(scope)
	if scope == "" {
		return nil, ErrExperienceScopeRequired
	}
	if kind != "" && !ValidExperienceKind(kind) {
		return nil, ErrExperienceKindInvalid
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id, scope, kind, entry, source_task_id, hits, to_char(updated_at, 'YYYY-MM-DD')
FROM agent_experience
WHERE scope = $1 AND ($2 = '' OR kind = $2)
ORDER BY updated_at DESC, id DESC
LIMIT $3`, scope, kind, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*ExperienceEntry, 0, limit)
	var ids []int64
	for rows.Next() {
		e := &ExperienceEntry{}
		if err := rows.Scan(&e.ID, &e.Scope, &e.Kind, &e.Entry, &e.SourceTaskID, &e.Hits, &e.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
		ids = append(ids, e.ID)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// hits ledger is best-effort: a failed bump must not fail the recall.
	for _, id := range ids {
		_, _ = d.Exec(`UPDATE agent_experience SET hits = hits + 1 WHERE id = $1`, id)
	}
	return out, nil
}
