package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/artex/db"
)

// chainFinding composes individual findings into an exploitable attack chain.
// The worker calls it when two or more findings link up (SSRF → creds → admin,
// LFI → log poisoning → RCE, …): the narrative explains how each step leads to
// the next, impact states the combined business damage, and the tool computes
// the aggregated severity — the max of the members, boosted one level when two
// or more members are critical/high, because a chain is more than the sum of
// its parts. Unverified findings do not block the chain; they only produce a
// warning telling the caller to run verify_finding first.
func (t *ToolSet) chainFinding() actool.CoreTool {
	return writeTool("chain_findings", "Chain 2+ interlocking reported findings of this task into one attack chain: the narrative explains hop by hop how \"the output of step A becomes the entry point of step B\" (e.g. SSRF reads internal credentials → credentials log into the admin panel → upload RCE in the panel), and impact states the combined business impact. Chain severity aggregates automatically: take the highest member severity; with ≥2 critical/high members raise it one more level (a chain is more dangerous than its parts). Un-re-verified findings don't block, but the tool suggests running verify_finding first. findings_ids are ordered by exploitation order (chronological).", obj(map[string]any{
		"chain_name":    str("attack chain name (short, e.g. \"SSRF→credentials→admin RCE\")"),
		"findings_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "finding_ids participating in the chain (the standalone vulnerability IDs returned by report_finding), in exploitation order"},
		"narrative":     str("hop-by-hop narrative: how each step leverages the previous step's output to reach the next"),
		"impact":        str("the chain's overall business impact (not the sum of individual impacts, but the combined actual harm)"),
		"preconditions": str("optional: preconditions for the chain to hold (e.g. \"requires internal network access first\")"),
	}, "chain_name", "findings_ids", "narrative", "impact"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			ChainName     string            `json:"chain_name"`
			FindingsIDs   []json.RawMessage `json:"findings_ids"`
			Narrative     string            `json:"narrative"`
			Impact        string            `json:"impact"`
			Preconditions string            `json:"preconditions"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if t.ts == nil {
			return actool.Errorf("chain_findings requires task context"), nil
		}
		ids := pidList(a.FindingsIDs)
		if len(ids) < 2 {
			return actool.Errorf("findings_ids needs at least 2 finding_ids to form a vulnerability chain"), nil
		}
		chainID, agg, err := db.RecordFindingChain(ctx, t.ts.DB(), db.RecordFindingChainInput{
			TaskID: t.taskID, ChainName: strings.TrimSpace(a.ChainName), Narrative: strings.TrimSpace(a.Narrative),
			Impact: strings.TrimSpace(a.Impact), Preconditions: strings.TrimSpace(a.Preconditions), FindingIDs: ids,
		})
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		// Warning pass: unverified members are allowed but flagged, so the agent
		// knows to close the verify loop (verify_finding) before final reporting.
		warnings := []string{}
		for _, id := range ids {
			f, err := t.ts.DB().GetFinding(id)
			if err != nil || f == nil {
				continue
			}
			if f.VerifiedAt == nil && f.DisputedAt == nil {
				warnings = append(warnings, fmt.Sprintf("finding %d (%s) not re-verified: chain contains an unverified vulnerability — run verify_finding first", id, f.VulnClass))
			}
		}
		note := "Vulnerability chain recorded: chain severity = highest member severity" + agg +
			"; with ≥2 critical/high members it is raised one level (a chain is more dangerous than the sum of its parts). Use list_findings to view members; the planning side aggregates chains into reports."
		if len(warnings) > 0 {
			note += " Warnings: " + strings.Join(warnings, "; ") + " (non-blocking, but re-verify before wrap-up)"
		}
		t.writes.Findings++
		return actool.Text(fmt.Sprintf("finding chain %d recorded (aggregated severity: %s)\n%s", chainID, agg, note)), nil
	})
}
