package agent

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/artex/db"
)

// Experience memory tools (#11/#18). The knowledge base is GLOBAL and
// cross-task (keyed by target fingerprint, not by task), so unlike the
// exploration tools these handlers need only a *db.DB — not the task-bound
// ExplorationStore. ToolSet gains an xp store reference wired wherever asset
// stores are wired; nil = tools report unavailable (seed-only catalog shell).

// SetExperienceStore wires the shared DB handle behind the experience tools.
// Wired next to SetAssetStore in worker/planner/mainagent assembly.
func (t *ToolSet) SetExperienceStore(db XPStore) { t.xp = db }

// XPStore is the slice of *db.DB the experience tools need. Kept as an
// interface to avoid coupling agent → concrete DB in tests.
type XPStore interface {
	RecordExperience(scope, kind, entry string, sourceTaskID int64) (int64, error)
	RecallExperience(scope, kind string, limit int) ([]*db.ExperienceEntry, error)
}

// recallExperience builds the read tool: query lessons by target fingerprint.
func (t *ToolSet) recallExperience() actool.CoreTool {
	return readTool("recall_experience",
		"Experience memory (global, cross-task): query lessons deposited by past tasks by target fingerprint — \"on this kind of framework/product, what are the typical vulnerabilities, which payloads work, which pitfalls to avoid\". Check before exploring a new class of target (new framework/product fingerprint); multiple variants for the same scope may be passed (e.g. framework:thinkphp, framework:thinkphp5). Parameters: scopes (required, 1-5 fingerprints), kind (optional: observed=observed fact / technique=proven technique / lesson=pitfall), limit (default 20, cap 100). Returns {entries:[{scope,kind,entry,updated_at}], scopes}. Fingerprint convention: framework:<name> / product:<name> / stack:<name> / generic:<topic>.",
		obj(map[string]any{
			"scopes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "array of target fingerprints (1-5): framework:thinkphp, product:yonyou-oa, stack:apache-struts, generic:smb-enumeration etc., lowercase"},
			"kind":   map[string]any{"type": "string", "enum": []string{"", "observed", "technique", "lesson"}, "description": "optional; pass to view one kind only, omit = all kinds"},
			"limit":  intp("optional; max entries to return, default 20, cap 100"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.xp == nil {
				return actool.Errorf("recall_experience: experience store unavailable (not wired)"), nil
			}
			var a struct {
				Scopes []string `json:"scopes"`
				Kind   string   `json:"kind"`
				Limit  int      `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var scopes []string
			for _, s := range a.Scopes {
				if s = strings.TrimSpace(s); s != "" {
					scopes = append(scopes, s)
				}
			}
			if len(scopes) == 0 {
				return actool.Errorf("scopes is required: at least one target fingerprint, e.g. framework:thinkphp"), nil
			}
			if len(scopes) > 5 {
				scopes = scopes[:5]
			}
			limit := a.Limit
			if limit <= 0 || limit > 100 {
				limit = 20
			}
			per := limit / len(scopes)
			if per < 1 {
				per = 1
			}
			out := map[string]any{"entries": []any{}}
			seen := map[int64]bool{}
			for _, sc := range scopes {
				entries, err := t.xp.RecallExperience(sc, strings.TrimSpace(a.Kind), per)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				for _, e := range entries {
					if seen[e.ID] {
						continue
					}
					seen[e.ID] = true
					out["entries"] = append(out["entries"].([]any), e)
				}
			}
			out["scopes"] = scopes
			return jsonResult(out)
		})
}

// recordExperience builds the write tool: persist one lesson for future tasks.
func (t *ToolSet) recordExperience() actool.CoreTool {
	return writeTool("record_experience",
		"Experience memory (global, cross-task): write reusable lessons learned in this task to the memory store so later tasks against the same kind of target can reuse them directly. Write lessons that are GENERAL and hold even without this task's specific IP/domain — sensitive details of the concrete target stay in the exploration graph, not in global memory. When to write: confirming a proven technique (technique), confirming a key observation for a target fingerprint (observed), or hitting a pitfall/false positive (lesson). Repeated writes with the same scope+kind+content are idempotent (only refreshes the timestamp, no duplicates). Parameters: scope (target fingerprint), kind, entry (one-sentence lesson, ≤500 chars, concrete and actionable).",
		obj(map[string]any{
			"scope": str("target fingerprint, e.g. framework:thinkphp / product:exchange2016 / stack:django / generic:smb. Lowercase, short prefix; do not write whole sentences"),
			"kind":  map[string]any{"type": "string", "enum": []string{"observed", "technique", "lesson"}, "description": "observed=key observed fact about this class of target; technique=verified working technique/payload/command; lesson=failed attempt/false positive/pitfall"},
			"entry": str("one-sentence lesson, ≤500 chars, must be concrete and actionable: write it with paths/params like \"ThinkPHP 5.x RCE entry /index.php?s=/index/\\think\\app/invokefunction, payload see existing technique records\", not vague statements like \"thinkphp has an RCE\""),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.xp == nil {
				return actool.Errorf("record_experience: experience store unavailable (not wired)"), nil
			}
			var a struct {
				Scope string `json:"scope"`
				Kind  string `json:"kind"`
				Entry string `json:"entry"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.Scope) == "" || strings.TrimSpace(a.Entry) == "" {
				return actool.Errorf("scope and entry are required"), nil
			}
			id, err := t.xp.RecordExperience(a.Scope, a.Kind, a.Entry, t.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"ok": true, "id": id, "scope": strings.ToLower(strings.TrimSpace(a.Scope)), "kind": a.Kind})
		})
}
