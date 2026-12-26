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
	return writeTool("chain_findings", "把本任务中相互衔接的 2+ 个已上报漏洞串成一条攻击链：narrative 逐跳解释「步骤 A 的产出如何成为步骤 B 的入口」（如 SSRF 读到内网凭据 → 凭据登录管理台 → 后台上传 RCE），impact 写组合后的业务影响。链严重度自动聚合：取成员最高级；≥2 个 critical/high 成员再提升一级（链比单点更危险）。未复验的 finding 不阻塞，但会提示先跑 verify_finding。findings_ids 按利用顺序（时间顺序）排列。", obj(map[string]any{
		"chain_name":    str("攻击链名称（简短，如「SSRF→凭据→管理台RCE」）"),
		"findings_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "参与链条的 finding_id（report_finding 返回的独立漏洞 ID），按利用顺序排列"},
		"narrative":     str("逐跳叙述：每一步如何利用上一步的产出走到下一步"),
		"impact":        str("链条整体业务影响（不是单条漏洞影响之和，而是组合后的实际危害）"),
		"preconditions": str("可选：链条成立的前提条件（如「需要先获取内网访问」）"),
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
			return actool.Errorf("chain_findings 需要任务上下文"), nil
		}
		ids := pidList(a.FindingsIDs)
		if len(ids) < 2 {
			return actool.Errorf("findings_ids 至少需要 2 个 finding_id 才能构成漏洞链"), nil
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
				warnings = append(warnings, fmt.Sprintf("finding %d (%s) 未复验：链中包含未验证的漏洞 — 先跑 verify_finding", id, f.VulnClass))
			}
		}
		note := "漏洞链已记录：链严重度=成员最高级" + agg +
			"；≥2 个 critical/high 成员时提升一级（链比部分之和更危险）。用 list_findings 查看成员，规划侧会按链聚合出报告。"
		if len(warnings) > 0 {
			note += " 警告：" + strings.Join(warnings, "；") + "（不阻塞，但应在收尾前复验）"
		}
		t.writes.Findings++
		return actool.Text(fmt.Sprintf("finding chain %d recorded (aggregated severity: %s)\n%s", chainID, agg, note)), nil
	})
}
