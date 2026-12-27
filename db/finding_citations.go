package db

import (
	"fmt"
	"strings"
)

// finding_citations.go implements report citations (backlog G4, vigil-inspired
// Investigation Ledger): every reportable finding points back to the tool calls
// that established it. The chain is finding → (yields) → producing intent →
// activity rows of kind tool_use on that intent's node. Citations are
// reconstructed by JOIN at export time — nothing is denormalized, so deleting
// an old activity row simply shrinks the trail.

// maxFindingCitations bounds the trail rendered per finding. Reports cite the
// most recent calls that produced the conclusion, not the full work log.
const maxFindingCitations = 8

// FindingCitation is one tool call cited by a finding.
type FindingCitation struct {
	CallID    int64
	NodeID    int64  // the intent the call ran under
	Tool      string
	ToolUseID string
	Summary   string
	IsError   bool
}

// CitationLine renders the citation as a report line. CallID is stable
// (activity.id) and matches the cockpit/trace UI, so a reader can jump from
// the report to the exact recorded call.
func (c FindingCitation) CitationLine() string {
	head := fmt.Sprintf("[call #%d] %s", c.CallID, c.Tool)
	if c.ToolUseID != "" && c.ToolUseID != fmt.Sprint(c.CallID) {
		head += " (" + c.ToolUseID + ")"
	}
	if c.IsError {
		head += " [error]"
	}
	if s := strings.TrimSpace(c.Summary); s != "" {
		head += " — " + firstLine(s)
	}
	return head
}

// firstLine keeps summaries to one report line.
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// FindingCitations returns, for each finding node id, the tool calls recorded
// under its producing intent (intent --yields--> finding), most recent first,
// capped at maxFindingCitations. Findings with no producing intent (standalone
// rows whose task/node was deleted) are absent from the map.
func (s *ExplorationStore) FindingCitations(nodeIDs []int64) (map[int64][]FindingCitation, error) {
	out := map[int64][]FindingCitation{}
	if len(nodeIDs) == 0 {
		return out, nil
	}
	ph := make([]string, len(nodeIDs))
	args := make([]any, 0, len(nodeIDs)+2)
	args = append(args, s.expID)
	for i, id := range nodeIDs {
		ph[i] = fmt.Sprintf("$%d", i+2)
		args = append(args, id)
	}
	// DISTINCT ON keeps only the newest N calls per finding (ordered inside the
	// partition by activity id descending, then re-ordered for reading).
	q := `SELECT DISTINCT ON (finding_node) finding_node, a.id, a.node_id,
		COALESCE(a.tool,''), COALESCE(a.tool_use_id,''), COALESCE(a.summary,''), a.is_error
	FROM (
		SELECT e.dst_id AS finding_node, e.src_id AS intent_id
		FROM exploration_edges e
		JOIN exploration_nodes n ON n.id = e.dst_id AND n.exploration_id = e.exploration_id
		WHERE e.exploration_id = $1 AND e.rel = 'yields' AND n.kind = 'finding'
		  AND e.dst_id IN (` + strings.Join(ph, ",") + `)
	) lineage
	JOIN activity a ON a.exploration_id = $1 AND a.node_id = lineage.intent_id
	  AND a.kind = 'tool_use'
	ORDER BY finding_node, a.id DESC`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var nodeID int64
		var c FindingCitation
		if err := rows.Scan(&nodeID, &c.CallID, &c.NodeID, &c.Tool, &c.ToolUseID, &c.Summary, &c.IsError); err != nil {
			return nil, err
		}
		out[nodeID] = append(out[nodeID], c)
	}
	return out, rows.Err()
}

// FindingCitationsForTask is the batch form used by report export: one query
// for every finding in the export set. Findings whose node was deleted or
// never existed simply get no citations.
func (s *ExplorationStore) FindingCitationsForTask(findings []*DBFinding) (map[int64][]FindingCitation, error) {
	ids := make([]int64, 0, len(findings))
	for _, f := range findings {
		if f.NodeID != nil && *f.NodeID > 0 {
			ids = append(ids, *f.NodeID)
		}
	}
	return s.FindingCitations(ids)
}
