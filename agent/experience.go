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
		"经验记忆（跨任务全局）：按目标指纹查询以往任务沉淀的经验——「这类框架/产品上，典型漏洞是什么、什么 payload 有效、什么坑要避开」。开始探索一类新目标（新框架/新产品指纹）前先查；同一 scope 可传多个变体（如 framework:thinkphp、framework:thinkphp5）。参数：scopes(必填,1-5 个指纹)、kind(可选：observed=观察事实 / technique=有效手法 / lesson=教训坑点)、limit(默认 20,上限 100)。返回 {entries:[{scope,kind,entry,updated_at}], scopes}。指纹约定：framework:<名称> / product:<名称> / stack:<名称> / generic:<主题>。",
		obj(map[string]any{
			"scopes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "目标指纹数组(1-5个)：framework:thinkphp、product:用友-OA、stack:apache-struts、generic:smb 枚举 等，小写"},
			"kind":   map[string]any{"type": "string", "enum": []string{"", "observed", "technique", "lesson"}, "description": "可选；只看某一类经验时传，省略=全类"},
			"limit":  intp("可选；最多返回条数，默认 20，上限 100"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.xp == nil {
				return actool.Errorf("recall_experience 经验存储不可用（未接线）"), nil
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
				return actool.Errorf("scopes 必填：至少一个目标指纹，如 framework:thinkphp"), nil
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
		"经验记忆（跨任务全局）：把本次任务学到的可复用经验写入记忆库，供以后对同类目标的任务直接复用。写【通用、脱离本次具体 IP/域名也成立】的经验——具体目标的敏感细节留在探索图里，不进全局记忆。何时写：确认一个有效手法(technique)、确证一个目标指纹的关键观察(observed)、踩到一个坑/误报(lesson)。同一 scope+kind+内容重复写是幂等的（只刷新时间，不会重复）。参数：scope(目标指纹)、kind、entry(一句话经验，≤500字符，具体到可执行)。",
		obj(map[string]any{
			"scope": str("目标指纹，如 framework:thinkphp / product:exchange2016 / stack:django / generic:smb。小写、短前缀，不要写成整句"),
			"kind":  map[string]any{"type": "string", "enum": []string{"observed", "technique", "lesson"}, "description": "observed=该类目标的关键观察事实；technique=已验证有效的手法/payload/命令；lesson=无效尝试/误报/坑点"},
			"entry": str("一句话经验，≤500字符，要具体可执行：「ThinkPHP 5.x rce 入口 /index.php?s=/index/\\think\\app/invokefunction，payload 参考 technique 类既有记录」这样带路径/参数的写法，不要写「thinkphp 有 rce」这种空话"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.xp == nil {
				return actool.Errorf("record_experience 经验存储不可用（未接线）"), nil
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
				return actool.Errorf("scope 与 entry 必填"), nil
			}
			id, err := t.xp.RecordExperience(a.Scope, a.Kind, a.Entry, t.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"ok": true, "id": id, "scope": strings.ToLower(strings.TrimSpace(a.Scope)), "kind": a.Kind})
		})
}
