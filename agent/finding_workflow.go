package agent

import (
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const findingIDGuidance = "\n\n**Finding ID conventions**: finding_id is the standalone finding record ID; finding_node_id is the exploration node ID. The id of list_findings / list_task_findings / node_detail / get_task_node_detail stays the exploration node ID — read the standalone number from the finding_id of the same return. get_finding_traffic / bind_finding_traffic use the standalone finding_id. The legacy update_finding_report still takes finding_node_id in its finding_id parameter. Do not use the number on report_finding's first line for evidence tools, and never guess other numbers after an ID error."

// The server supplies the persisted setting. A missing setting/host is off.
// Consulted at assembly and again on writes so an already-running session
// cannot keep binding after the user switches the feature off.
var FindingTrafficBindingEnabled func() bool

func findingTrafficBindingEnabled() bool {
	return FindingTrafficBindingEnabled != nil && FindingTrafficBindingEnabled()
}

// Applied after ToolResolve: user descriptions and prompts remain intact, while
// all actual reporters (including Planner and custom chat agents) see the same
// API contract. Disabled/unbound tools are never reintroduced here.
func findingWorkflowTools(agentKey string, tools []actool.CoreTool) ([]actool.CoreTool, string) {
	if !findingTrafficBindingEnabled() {
		out := make([]actool.CoreTool, 0, len(tools))
		for _, tool := range tools {
			if tool.Name() == "bind_finding_traffic" {
				continue
			}
			if agentKey == "reporter" && (tool.Name() == "traffic_search" || tool.Name() == "traffic_get" || tool.Name() == "traffic_blob") {
				continue
			}
			switch tool.Name() {
			case "report_finding", "add_hint", "add_task_hint":
				// Work on a copy: toggling back on must restore the original schema.
				raw, _ := json.Marshal(tool.InputSchema())
				var schema map[string]any
				if json.Unmarshal(raw, &schema) == nil {
					stripTrafficParameters(schema)
					tool = DecorateTool(tool, tool.Description(), schema)
				}
			}
			out = append(out, tool)
		}
		return out, ""
	}
	out := append([]actool.CoreTool(nil), tools...)
	has := map[string]bool{}
	for i, tool := range out {
		has[tool.Name()] = true
		note := ""
		switch tool.Name() {
		case "report_finding":
			note = "\nTraffic binding is done by default by the report Agent, verifying and binding before it writes the report. Reporters should keep verification commands, key output, existing real traffic IDs and their purpose in evidence, so the report Agent can cross-check against execution records; no extra packet hunting for binding. Explicit immediate binding stays compatible: traffic_refs or evidence_hint_id can submit verified references, the latter reading the structured references of this task's specified hint; if either is invalid, the whole report fails. TCP/no-packet cases do not need these optional parameters. The returned finding_id and finding_node_id denote the standalone record and the exploration node respectively."
		case "add_hint", "add_task_hint":
			note = "\nWhen handing over a confirmed finding, keep verified traffic's IDs, purposes, notes and order in the corresponding prompt's traffic_refs (single entry at top level, batches in the corresponding hints element), and state in text which specific finding it proves. The caller must not hand over text only while discarding existing traffic references. Unverified candidates must not be passed as evidence."
		case "get_finding_traffic", "bind_finding_traffic", "list_findings", "list_task_findings", "node_detail", "get_task_node_detail", "update_finding_report":
			note = findingIDGuidance
		}
		if note != "" {
			out[i] = DecorateTool(tool, tool.Description()+note, tool.InputSchema())
		}
	}
	guidance := ""
	if has["report_finding"] || has["add_task_hint"] || has["add_hint"] {
		guidance = "\n\n**Traffic evidence handover (optional)**: automatic binding is done by default by the report Agent after the finding is stored and before the report is written. Reporters should keep verification commands, key output, existing real traffic IDs and their purpose in evidence, include intent_id during the task so the report Agent can trace back; no extra packet hunting for binding. When Auto / Planner report on the executor's behalf, do not discard the executor's existing references. add_hint / add_task_hint can hand over via traffic_refs; explicit immediate binding via report_finding's traffic_refs / evidence_hint_id stays compatible. Register normally for TCP or no-packet cases; never guess IDs, and never re-probe just to collect packets."
		if has["add_task_hint"] && !has["add_hint"] {
			guidance += "\nWhen a platform conversation has no task context, do not call report_finding directly; hand over through add_task_hint to the task with a matching target, let the task's Agent register it, and verify the result with list_task_findings."
		}
		if has["prove_goal"] || has["goal_met"] {
			guidance += "\nBefore declaring a goal complete, finish reporting/handing over the evidence already collected. Do not end the task or cancel Workers just because the textual finding is registered while evidence handover is still pending; no-packet cases do not need to wait for or force captures."
		}
	}
	if has["update_finding_report"] && has["bind_finding_traffic"] && has["get_finding_traffic"] {
		guidance += "\n\n**Automatic traffic association before reporting (enabled)**: you are responsible for verifying and binding traffic for the findings triggered in this run, then writing the report. First obtain the explicit finding_id and finding_node_id from report_finding's returned JSON or from get_task_node_detail / list_task_findings. Read the finding details, the corresponding intent's execution records and the existing evidence list, preferring the real IDs handed over by the reporter. If this verification is HTTP and the traffic tools are available, use traffic_search to shortlist candidates, then traffic_get to verify each request/response actually supports the finding; domains and timestamps are for filtering only and do not prove attribution. Associate confirmed evidence in reproduction order with bind_finding_traffic(finding_id, traffic_refs), choosing baseline / proof / verification / supporting with a stated purpose. Operate only on this run's findings; do not re-create findings or re-probe the target. After binding succeeds, call get_finding_traffic again for the latest version, read the needed bodies, then pass the actually-read version as evidence_version to update_finding_report (its finding_id parameter still takes finding_node_id). Existing bindings need not be re-appended. For TCP, not-captured, unavailable tools, or no exact match, skip automatic binding, write the report normally on text/command evidence and state the reason; never guess to complete traffic binding. Do not claim success on a failed bind; keep the existing evidence and explain in the report why nothing was bound."
	}
	if guidance != "" || has["get_finding_traffic"] || has["update_finding_report"] {
		guidance += findingIDGuidance
	}
	return out, guidance
}

func stripTrafficParameters(schema map[string]any) {
	props, _ := schema["properties"].(map[string]any)
	delete(props, "traffic_refs")
	delete(props, "evidence_hint_id")
	if required, ok := schema["required"].([]any); ok {
		kept := required[:0]
		for _, key := range required {
			if key != "traffic_refs" && key != "evidence_hint_id" {
				kept = append(kept, key)
			}
		}
		schema["required"] = kept
	}
	if hints, ok := props["hints"].(map[string]any); ok {
		if items, ok := hints["items"].(map[string]any); ok {
			stripTrafficParameters(items)
		}
	}
}

// HintTrafficSchema is shared by the task-local and cross-task hint tools.
func HintTrafficSchema() map[string]any {
	return map[string]any{"type": "array", "description": "optional: verified traffic references matching the specific findings in this prompt, order preserved; after handover report_finding can carry these references via evidence_hint_id.", "items": obj(map[string]any{"traffic_id": str("real traffic ID"), "role": str("baseline / proof / verification / supporting"), "note": str("what conclusion this traffic supports")}, "traffic_id")}
}

func (t *ToolSet) findingRefsFromHint(hintID int64, explicit []db.TrafficRef) ([]db.TrafficRef, error) {
	if hintID <= 0 {
		return db.NormalizeTrafficRefs(explicit)
	}
	n, err := t.ts.GetNode(hintID) // local store only: inherited hints cannot supply evidence
	if err != nil {
		return nil, err
	}
	if n == nil || n.Kind != db.KindHint {
		return nil, fmt.Errorf("evidence_hint_id=%d must be a hint node of this task (inherited hints cannot be used for binding directly)", hintID)
	}
	var payload struct {
		Refs []db.TrafficRef `json:"traffic_refs"`
	}
	if err := json.Unmarshal(n.Payload, &payload); err != nil {
		return nil, err
	}
	return db.NormalizeTrafficRefs(append(append([]db.TrafficRef{}, explicit...), payload.Refs...))
}
