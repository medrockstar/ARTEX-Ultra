package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/artex/db"
)

// FindingVerifier is the optional evidence-backed verify path implemented by
// evidence.Store: it binds freshly verified traffic refs and records the
// verdict in one evidence transaction. Recorders without Verify (tests, legacy
// hosts) fall back to the exploration-store write, which cannot bind refs.
type FindingVerifier interface {
	Verify(ctx context.Context, findingID int64, confirmed bool, note string, refs []db.TrafficRef) error
}

// verifyFinding closes the exploit loop: the worker replays the PoC against a
// recorded finding and reports whether it reproduced. confirmed=true fills
// verified_at, confirmed=false fills disputed_at — disputed findings must be
// excluded from the final report (see TODO in db/schema.sql for the report side).
func (t *ToolSet) verifyFinding() actool.CoreTool {
	return writeTool("verify_finding", "Close the loop by re-verifying a registered finding: replay the PoC and record the verdict. confirmed=true (successfully reproduced) → records verified_at; confirmed=false (cannot reproduce / false positive) → records disputed_at. verification_note is required — describe the re-verification process and key output; traffic_refs uses the same format as report_finding and binds traffic verified during this re-verification. Each finding is verified once; do not call again.", obj(map[string]any{
		"finding_id":        idp("standalone finding record ID (the finding_id returned by report_finding, not the exploration node ID)"),
		"confirmed":         map[string]any{"type": "boolean", "description": "true=PoC replay reproduced the issue; false=could not reproduce or judged a false positive"},
		"verification_note": str("re-verification process and key evidence (what was executed, what output was seen, why this verdict)"),
		"evidence":          str("optional: command output / request-response pairs and other supplementary evidence from this re-verification, appended to verification_note"),
		"traffic_refs": map[string]any{"type": "array", "description": "optional; same format as report_finding, binding traffic verified during this re-verification in reproduction order. Omit or pass [] for non-HTTP vulnerabilities (e.g. TCP) or when no matching records exist.",
			"items": obj(map[string]any{"traffic_id": str("real traffic ID returned by traffic_search"), "role": map[string]any{"type": "string", "enum": []string{"baseline", "proof", "verification", "supporting"}}, "note": str("how this traffic supports the re-verification verdict")}, "traffic_id")},
	}, "finding_id", "confirmed", "verification_note"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			FindingID        json.RawMessage `json:"finding_id"`
			Confirmed        bool            `json:"confirmed"`
			VerificationNote string          `json:"verification_note"`
			Evidence         string          `json:"evidence"`
			Refs             []db.TrafficRef `json:"traffic_refs"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		id := pid(a.FindingID)
		if id <= 0 {
			return actool.Errorf("finding_id must be a valid standalone finding record ID (read from report_finding's return value)"), nil
		}
		note := strings.TrimSpace(a.VerificationNote)
		if note == "" {
			return actool.Errorf("verification_note is required: describe the re-verification process and key output"), nil
		}
		if e := strings.TrimSpace(a.Evidence); e != "" {
			note += "\n\n[Verification evidence]\n" + e
		}
		if v, ok := t.findingRecorder.(FindingVerifier); ok {
			if err := v.Verify(ctx, id, a.Confirmed, note, a.Refs); err != nil {
				return actool.Errorf(err.Error()), nil
			}
		} else if len(a.Refs) > 0 {
			return actool.Errorf("traffic evidence store unavailable; drop traffic_refs and verify with text only, or use bind_finding_traffic"), nil
		} else if t.ts == nil {
			return actool.Errorf("verify_finding requires task context"), nil
		} else if err := t.ts.VerifyFinding(ctx, id, t.taskID, a.Confirmed, note); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if a.Confirmed {
			return actool.Text(fmt.Sprintf("finding %d verified: confirmed=true (verified_at recorded)", id)), nil
		}
		return actool.Text(fmt.Sprintf("finding %d verified: confirmed=false (disputed_at recorded; the finding will be excluded from the final report)", id)), nil
	})
}
