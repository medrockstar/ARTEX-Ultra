package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ErrFindingChainNotFound is returned when a chain id does not exist.
var ErrFindingChainNotFound = errors.New("finding chain does not exist")

// FindingChain is one stored vulnerability chain: a named, ordered group of
// findings that combine into a single attack path, with the agent-written
// narrative explaining each hop and the combined business impact.
type FindingChain struct {
	ID            int64      `json:"id"`
	TaskID        *int64     `json:"task_id"`
	ChainName     string     `json:"chain_name"`
	Narrative     string     `json:"narrative"`
	Impact        string     `json:"impact"`
	Preconditions string     `json:"preconditions,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	Severity      string     `json:"severity"` // aggregated; boosted per AggregatedSeverity rules
	Findings      []DBFinding `json:"findings"` // in chain order, populated by GetFindingChain
}

// severityRank orders severities low < medium < high < critical.
func severityRank(sev string) int {
	switch sev {
	case SeverityLow:
		return 1
	case SeverityMedium:
		return 2
	case SeverityHigh:
		return 3
	case SeverityCritical:
		return 4
	}
	return 0
}

// severityName maps a rank back to its name (0 → low).
func severityName(rank int) string {
	switch rank {
	case 4:
		return SeverityCritical
	case 3:
		return SeverityHigh
	case 2:
		return SeverityMedium
	}
	return SeverityLow
}

// AggregatedSeverity computes the chain severity: the max of member severities,
// boosted one level when two or more members are critical or high — a chain is
// more than the sum of its parts (SSRF→creds→admin beats any single link).
func AggregatedSeverity(severities []string) string {
	max, strong := 0, 0
	for _, s := range severities {
		r := severityRank(s)
		if r > max {
			max = r
		}
		if r >= severityRank(SeverityHigh) {
			strong++
		}
	}
	if strong >= 2 && max < severityRank(SeverityCritical) {
		max++
	}
	return severityName(max)
}

// FindingChainItem is one link of a chain, in order.
type FindingChainItem struct {
	Position int    `json:"position"`
	Finding  DBFinding `json:"finding"`
}

// RecordFindingChainInput carries the tool call payload down to the DB layer.
type RecordFindingChainInput struct {
	TaskID        int64
	ChainName     string
	Narrative     string
	Impact        string
	Preconditions string
	FindingIDs    []int64
}

// RecordFindingChain stores a vulnerability chain and its ordered items in one
// transaction. Every finding must exist; when taskID>0 each finding must belong
// to that task (findings whose task was deleted keep NULL task_id and stay
// chainable from any in-task caller, matching VerifyFinding semantics).
// Returns the chain id and the aggregated severity.
func RecordFindingChain(ctx context.Context, d *DB, in RecordFindingChainInput) (int64, string, error) {
	if in.ChainName == "" || in.Narrative == "" || in.Impact == "" {
		return 0, "", errors.New("chain_name / narrative / impact must not be empty")
	}
	if len(in.FindingIDs) < 2 {
		return 0, "", errors.New("at least two findings are required to form a chain")
	}
	tx, err := d.Begin()
	if err != nil {
		return 0, "", err
	}
	defer tx.Rollback()

	sev := make([]string, 0, len(in.FindingIDs))
	for _, id := range in.FindingIDs {
		var fTask sql.NullInt64
		var fSev string
		if err := tx.QueryRow(`SELECT task_id, severity FROM findings WHERE id=$1`, id).Scan(&fTask, &fSev); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return 0, "", ErrFindingNotFound
			}
			return 0, "", err
		}
		if in.TaskID > 0 && fTask.Valid && fTask.Int64 != in.TaskID {
			return 0, "", errors.New("finding does not belong to this task")
		}
		sev = append(sev, fSev)
	}
	agg := AggregatedSeverity(sev)

	var chainID int64
	if err := tx.QueryRow(`
INSERT INTO finding_chains(task_id, chain_name, narrative, impact, preconditions, severity)
VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
		nullInt64(in.TaskID), in.ChainName, in.Narrative, in.Impact, in.Preconditions, agg).Scan(&chainID); err != nil {
		return 0, "", err
	}
	for i, id := range in.FindingIDs {
		if _, err := tx.Exec(`INSERT INTO finding_chain_items(chain_id, finding_id, position) VALUES ($1,$2,$3)`, chainID, id, i); err != nil {
			return 0, "", err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, "", err
	}
	return chainID, agg, nil
}

// nullInt64 maps 0 → NULL for task_id, matching findings.task_id semantics.
func nullInt64(v int64) any {
	if v <= 0 {
		return nil
	}
	return v
}

// ListFindingChains returns the chains of one task, newest first, without the
// member findings (fetch those via GetFindingChain).
func (d *DB) ListFindingChains(taskID int64) ([]FindingChain, error) {
	rows, err := d.Query(`SELECT id, task_id, chain_name, narrative, impact, preconditions, severity, created_at
		FROM finding_chains WHERE task_id = $1 ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingChain{}
	for rows.Next() {
		var c FindingChain
		if err := rows.Scan(&c.ID, &c.TaskID, &c.ChainName, &c.Narrative, &c.Impact, &c.Preconditions, &c.Severity, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ListFindingChains reads chains through the exploration-scoped store.
func (s *ExplorationStore) ListFindingChains(taskID int64) ([]FindingChain, error) {
	return s.db.ListFindingChains(taskID)
}

// GetFindingChain returns one chain with its member findings in chain order.
func (d *DB) GetFindingChain(id int64) (*FindingChain, error) {
	c := &FindingChain{}
	err := d.QueryRow(`SELECT id, task_id, chain_name, narrative, impact, preconditions, severity, created_at
		FROM finding_chains WHERE id=$1`, id).Scan(&c.ID, &c.TaskID, &c.ChainName, &c.Narrative, &c.Impact, &c.Preconditions, &c.Severity, &c.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rows, err := d.Query(`
SELECT f.id, COALESCE(f.task_id,0), f.vulnclass, f.name, f.severity, f.summary, i.position
FROM finding_chain_items i JOIN findings f ON f.id = i.finding_id
WHERE i.chain_id = $1 ORDER BY i.position`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		f := DBFinding{}
		if err := rows.Scan(&f.ID, &f.TaskID, &f.VulnClass, &f.Name, &f.Severity, &f.Summary, &f.NodeID); err != nil {
			return nil, err
		}
		c.Findings = append(c.Findings, f)
	}
	return c, rows.Err()
}

// GetFindingChain reads one chain through the exploration-scoped store.
func (s *ExplorationStore) GetFindingChain(id int64) (*FindingChain, error) {
	return s.db.GetFindingChain(id)
}

// DB exposes the underlying connection store for tools that need task-scoped
// queries (e.g. GetFinding, RecordFindingChain) rather than graph ops.
func (s *ExplorationStore) DB() *DB { return s.db }


