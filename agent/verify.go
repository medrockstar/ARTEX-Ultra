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
	return writeTool("verify_finding", "闭环复验已登记漏洞：重放 PoC 后回填结论。confirmed=true（成功复现）→ 记录 verified_at；confirmed=false（无法复现/误报）→ 记录 disputed_at。verification_note 必填，写复验过程与关键输出；traffic_refs 与 report_finding 同格式，绑本次复验中核实过的流量。每个 finding 只验证一次，不要重复调用。", obj(map[string]any{
		"finding_id":        idp("独立漏洞记录 ID（report_finding 返回的 finding_id，不是探索节点 ID）"),
		"confirmed":         map[string]any{"type": "boolean", "description": "true=重放 PoC 成功复现；false=无法复现或判定误报"},
		"verification_note": str("复验过程与关键证据（执行了什么、看到什么输出、为何下此结论）"),
		"evidence":          str("可选：本次复验的命令输出/请求响应等补充证据，追加进 verification_note"),
		"traffic_refs": map[string]any{"type": "array", "description": "可选；与 report_finding 同格式，按复现顺序绑定本次复验核实过的流量。TCP 等非 HTTP 漏洞或无匹配记录时省略或传 []。",
			"items": obj(map[string]any{"traffic_id": str("traffic_search 返回的真实流量 ID"), "role": map[string]any{"type": "string", "enum": []string{"baseline", "proof", "verification", "supporting"}}, "note": str("该流量如何支持复验结论")}, "traffic_id")},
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
			return actool.Errorf("finding_id 必须是有效的独立漏洞记录 ID（从 report_finding 返回值读取）"), nil
		}
		note := strings.TrimSpace(a.VerificationNote)
		if note == "" {
			return actool.Errorf("verification_note 必填：写明复验过程与关键输出"), nil
		}
		if e := strings.TrimSpace(a.Evidence); e != "" {
			note += "\n\n[验证证据]\n" + e
		}
		if v, ok := t.findingRecorder.(FindingVerifier); ok {
			if err := v.Verify(ctx, id, a.Confirmed, note, a.Refs); err != nil {
				return actool.Errorf(err.Error()), nil
			}
		} else if len(a.Refs) > 0 {
			return actool.Errorf("流量证据存储不可用；请去掉 traffic_refs 仅用文字复验，或改用 bind_finding_traffic"), nil
		} else if t.ts == nil {
			return actool.Errorf("verify_finding 需要任务上下文"), nil
		} else if err := t.ts.VerifyFinding(ctx, id, t.taskID, a.Confirmed, note); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if a.Confirmed {
			return actool.Text(fmt.Sprintf("finding %d verified: confirmed=true（verified_at 已回填）", id)), nil
		}
		return actool.Text(fmt.Sprintf("finding %d verified: confirmed=false（disputed_at 已回填，最终报告将排除该漏洞）", id)), nil
	})
}
