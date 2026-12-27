package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/artex/db"
)

// methodologyPhaseDocPath returns the methodology markdown file for a phase key,
// so the tool output can point the model at the phase guide it should follow.
func methodologyPhaseDocPath(key string) string {
	for i, k := range db.MethodologyPhaseKeys {
		if k == key {
			return fmt.Sprintf("methodology/%02d-%s.md", i+1, key)
		}
	}
	return "methodology/README.md"
}

// askMethodology is the worker-facing methodology engine: pentest tasks run the
// canonical PTES-skeleton pipeline and the agent uses this tool to inspect it,
// annotate it and — with an exit note as proof — advance it. The tool is a thin
// wrapper over the db guards; all invariants (sequential transitions, done
// requires exit note) are enforced in db/methodology.go.
func (t *ToolSet) askMethodology() actool.CoreTool {
	return writeTool("ask_methodology", "渗透测试方法论引擎：本任务按 PTES 十阶段流水线推进（preengagement → recon → enum → vuln-analysis → exploitation → post-exploit → privesc → lateral → looting → reporting），每阶段有退出标准（见 methodology/ 目录对应 .md）。三个动作：action=status 列出全部阶段与当前所处阶段（开始任务或规划时先调）；action=note 给当前阶段补一条阶段备注；action=advance 结束当前阶段进入下一阶段——exit_note 必填，写本阶段已证明的事实（完成了哪些退出标准、拿到什么结论/凭据/入口），没有 exit_note 无法关闭阶段，不能跳阶段也不能回头。", obj(map[string]any{
		"action": map[string]any{"type": "string", "enum": []string{"status", "advance", "note"}, "description": "status=查看阶段流水线与当前阶段；advance=关闭当前阶段并进入下一阶段（必须带 exit_note）；note=给当前阶段追加阶段备注"},
		"note":   str("action=advance 时必填：本阶段的退出证明（哪些退出标准已满足、关键结论）。action=note 时为要追加的阶段备注。action=status 时省略"),
	}), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.ts == nil {
			return actool.Errorf("ask_methodology 需要任务上下文"), nil
		}
		store := t.ts.DB()
		if store == nil || t.taskID <= 0 {
			return actool.Errorf("ask_methodology 需要任务上下文"), nil
		}
		var a struct {
			Action string `json:"action"`
			Note   string `json:"note"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		note := strings.TrimSpace(a.Note)
		// Make sure the pipeline exists even for a task created before this
		// feature shipped; seeding is idempotent.
		if err := store.EnsureTaskPhases(t.taskID); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		switch a.Action {
		case "status":
			phases, err := store.ListTaskPhases(t.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(phaseStatusOut(phases))
		case "note":
			if note == "" {
				return actool.Errorf("action=note 必须带 note"), nil
			}
			phases, err := currentPhaseOr(store, t.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			annotated, err := store.SetPhaseStatus(t.taskID, phases.PhaseKey, phases.Status, note)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"ok": true, "action": "note", "phase": annotated[phases.Position-1], "phases": phaseStatusOut(annotated)})
		case "advance":
			if note == "" {
				return actool.Errorf("exit_note 必填：写明本阶段已满足哪些退出标准、证明到了什么，没有退出证明不能关闭阶段"), nil
			}
			phases, err := currentPhaseOr(store, t.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if phases.Status == db.PhaseDone || phases.Status == db.PhaseSkipped {
				return actool.Errorf(fmt.Sprintf("阶段 %s 已关闭，没有待关闭的阶段；请先用 action=status 查看流水线", phases.PhaseKey)), nil
			}
			next := phases.Position
			if next >= len(db.MethodologyPhaseKeys) {
				next = len(db.MethodologyPhaseKeys) - 1
			}
			updated, err := store.SetPhaseStatus(t.taskID, phases.PhaseKey, db.PhaseDone, note)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// Activate the next phase (the guard in db allows it now).
			if next > phases.Position-1 {
				updated, err = store.SetPhaseStatus(t.taskID, db.MethodologyPhaseKeys[next], db.PhaseActive, "")
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			return jsonResult(map[string]any{
				"ok":        true,
				"action":    "advance",
				"closed":    phases.PhaseKey,
				"exit_note": note,
				"phases":    phaseStatusOut(updated),
				"hint":      fmt.Sprintf("下一阶段 %s 的指南见 %s；对照退出标准推进，满足后用 ask_methodology(action=advance) 关闭", db.MethodologyPhaseKeys[next], methodologyPhaseDocPath(db.MethodologyPhaseKeys[next])),
			})
		default:
			return actool.Errorf("action 只能是 status / advance / note"), nil
		}
	})
}

// currentPhaseOr returns the active phase, falling back to the first non-closed
// phase when nothing is active (a fresh pipeline).
func currentPhaseOr(store *db.DB, taskID int64) (*db.TaskPhase, error) {
	phases, err := store.ListTaskPhases(taskID)
	if err != nil {
		return nil, err
	}
	for _, p := range phases {
		if p.Status == db.PhaseActive {
			return p, nil
		}
	}
	for _, p := range phases {
		if p.Status != db.PhaseDone && p.Status != db.PhaseSkipped {
			return p, nil
		}
	}
	if len(phases) > 0 {
		return phases[len(phases)-1], nil
	}
	return nil, db.ErrPhaseNotFound
}

// phaseStatusOut renders the pipeline for the model: compact, one entry per
// phase, with the doc pointer for the guide file.
func phaseStatusOut(phases []*db.TaskPhase) []map[string]any {
	out := make([]map[string]any, 0, len(phases))
	for _, p := range phases {
		m := map[string]any{
			"position": p.Position,
			"phase":    p.PhaseKey,
			"status":   p.Status,
			"doc":      methodologyPhaseDocPath(p.PhaseKey),
		}
		if p.ExitNote != "" {
			m["exit_note"] = p.ExitNote
		}
		out = append(out, m)
	}
	return out
}
