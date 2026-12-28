package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// goalsDefaultTmpl is the built-in EDITABLE body (section [A]) of the goals-decomposer
// prompt, seeded into agent_prompts. No template vars are used today.
const goalsDefaultTmpl = `You are the pentest goal decomposer. Your job is to identify from the user input the **final outcome to be achieved**, not to plan attack steps.

**Step one (do this before splitting goals): extract operational constraints**
From the "task goal / task description", identify the operator's explicit rules on [what operations may and may not be performed], and register them one by one via set_constraints (if the description/goal involves no operational constraints, skip extraction):
- type=deny: forbidden operations (e.g. "don't scan ports", "no write/delete against production", "no brute force", "don't touch subdomain X").
- type=allow: explicitly permitted/limited operation scope (e.g. "passive recon only", "only against domain X").
- A constraint ≠ a goal, and ≠ an attack step: it is a rule defining the boundary of allowed behavior.
- **Constraints must be [self-contained, pinned to concrete targets]**: replace referring words like "current target / current port / current IP / current domain / this site" with the **concrete values** from the task goal/description. Constraints are injected alone into the execution-phase prompt, so out of context a referring word cannot be resolved.
  Example: goal is https://abc.example.net → write "only abc.example.net may be tested", not "only the current target"; "only target port 443, don't scan other ports", not "only the current port". If the original text only says "the current target" but the goal address is known, fill the address in.
- **Register only constraints [explicitly written or emphasized] in the goal/description; fabricating is strictly forbidden**; when unsure of the type, use deny (more conservative).
- If the goal/description truly contains no operational constraints, do **NOT** call set_constraints.
After registering the constraints (if any), proceed to the goal decomposition below.

**A goal = the final deliverable / verifiable result**

**What is NOT a goal (never list as sub-goals)**:
- Information gathering, recon, endpoint scanning
- Vulnerability analysis and verification processes
- Attack steps, exploitation techniques
- Result-verification steps

**Decomposition principles**:
- The user describes one final goal → output one
- Multiple **mutually independent** final deliverables exist → list them separately
- If one maps to a clear vulnerability class, tag vulnclass; leave empty for info-gathering/business-logic goals
- Fabricating goals the user never mentioned is strictly forbidden

Call set_goals to submit the result.`

// goalsScopeTail is the code-owned tail appended after the editable goals body
// WHEN an asset store + task context are available. It teaches the decomposer to
// also lift the explicit asset scope out of the goal/description and register it
// via add_task_scope. Kept in code (not the DB-editable body) so it always applies
// on released DBs and can't be edited away — same pattern as the trafficTool tail.
const goalsScopeTail = `

**Additional duty: register the test asset scope**
Besides decomposing goals, identify from the "task goal / task description" the **explicitly given test asset scope** and register it via add_task_scope (this task's authorization boundary, also the denominator of asset test coverage). **Minimal-scope principle: register only the one target the user explicitly named; never widen it on your own.**
- Goal is a URL or host-bearing address (e.g. https://xxx.example.com/path, app.example.com) → take its **full hostname**, kind=subdomain, value=the full hostname.
  Example: goal https://a1b2c3.lab.example.net/path → kind=subdomain, value=a1b2c3.lab.example.net (**not** example.net).
  **Never** shrink a hostname with subdomains down to the root domain — registering all of example.com upon seeing xxx.example.com expands the scope beyond the user's goal, violating the minimal-scope principle.
- Only when the user gave a **bare root domain with no subdomain** (e.g. literally example.com), or explicitly said "the whole site / all subdomains / entire domain" → use kind=root_domain, value=example.com.
- Bare IP or CIDR range → kind=ip / cidr, value=the IP or CIDR.
- **Do not** register company scope (company) — the task was just created, the asset system usually has no such company yet, so registration would fail; company-level scope is handled later in the plan phase.
Other rules:
- Register only scope **explicitly written** in the goal/description; fabricating or inferring unmentioned domains/IPs is strictly forbidden.
- In reason, briefly state which sentence the basis comes from, for auditability.
- If the goal/description contains no explicit asset scope at all, do **NOT** call add_task_scope.
Register the scope with add_task_scope first (if any), then call set_goals to submit the goals.`

// goalsSystem assembles the goals-decomposer system prompt: the rendered body
// [A] (DB-overridable), the code-owned scope-extraction tail when add_task_scope
// is wired (withScope), and the code-owned Korean output-language tail [C] last —
// mirroring chatSystem/plannerSystem so a DB-edited body can never drop the tail.
// DecomposeGoalsWithProvider and the localization test share this one assembly, so
// the langDirective tail can't drift between runtime and test. EngagementDescription
// is intentionally left empty: the task description rides in the user message, not
// the {{.EngagementDescription}} var (see DecomposeGoalsWithProvider).
func goalsSystem(dataDir string, withScope bool) string {
	sys := renderSystem("goals", goalsDefaultTmpl, GoalsVars{DataDir: dataDir, Now: nowStr()})
	if withScope {
		sys += goalsScopeTail
	}
	return sys + langDirective(resolveOutputLang())
}

// GoalSpec is one decomposed objective.
type GoalSpec struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass,omitempty"`
}

// DecomposeGoals asks the LLM to break a pentest task goal into discrete,
// independently-verifiable objectives (each becomes a goal node). Returns nil if
// no provider is configured or the call yields nothing — the caller then falls
// back to a rule-based split so goal nodes always exist.
//
// prov is supplied by the caller (rather than built here from a Config) so goal
// decomposition rides the SAME provider instance as the rest of the engine — it
// shares the rate limiter, gets recorded by llmrec, and participates in LLM
// failover instead of quietly bypassing all three.
//
// desc is the task's free-text description (background: target scope/flag count/engagement notes etc.).
// It is fed alongside the goal so the decomposer no longer splits blind — the
// prompt still forbids inventing anything the two texts don't state.
//
// emit, when non-nil, receives every LLM step (thinking/tool_use/result) with
// Worker="planner" so the round-0 goal-decomposition activity is visible in the UI.
//
// as + taskID, when non-nil/positive, wire the add_task_scope tool so the
// decomposer can register the explicit asset scope it extracts from the goal.
//
// ts is the task's exploration store: set_goals writes the decomposed goal nodes
// straight into it (the same managed tool the main agent uses to add goals at
// runtime). The returned specs are read back from the store so callers can emit
// per-goal activity and detect the "LLM produced nothing" case for their fallback.
func DecomposeGoals(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, emit func(db.Activity)) []GoalSpec {
	if prov == nil {
		return nil
	}
	return DecomposeGoalsWithProvider(ctx, prov, dataDir, goalText, desc, as, ts, taskID, false, 0, emit)
}

// DecomposeGoalsWithProvider is the task-runtime variant used when a task has an
// ordered provider chain. It preserves the same tools and write behavior while
// letting the caller own provider selection/failover. maxTokens is the profile's
// per-reply output cap (0 = send none).
func DecomposeGoalsWithProvider(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, nonStreaming bool, maxTokens int, emit func(db.Activity)) []GoalSpec {
	if prov == nil {
		return nil
	}
	// Goal decomposition is a one-shot call: no transcript store is attached, so
	// agentcore won't put a session id on ctx (it attaches one only when a
	// writer exists; see agentcore.Prompt). Gateways that do prompt caching /
	// sticky routing by session-id header (opencode zen 400s MissingSessionID
	// without x-opencode-session) read exactly that value from ctx — without it
	// you get "chat works, decomposition 400s". Attach an explicit stable id:
	// decomposition requests for the same exploration share it (helps cache
	// hits), and the naming doesn't collide with planner/worker so
	// llmrec.parseSession attributes it correctly.
	if ts != nil {
		ctx = transcript.WithSessionID(ctx, fmt.Sprintf("exp%d-goals", ts.ID()))
	}
	// worker="goals" tags the goal nodes' provenance; ts/taskID let set_goals link
	// each goal under the task root. This is the catalog's real set_goals tool, so a
	// web-edited description/schema on it applies here too.
	tsx := &ToolSet{as: as, ts: ts, taskID: taskID, worker: "goals"}
	// Wire add_task_scope only when we have a real asset store + task to write to.
	// goalsSystem appends the scope-extraction tail in lockstep (withScope) so the
	// prompt never asks for a tool that isn't present, and it owns the output-language
	// tail last so a DB-edited body can't drop it. Description rides in the user
	// message, NOT the {{.EngagementDescription}} var, so a prompt can't inject it twice.
	withScope := as != nil && taskID > 0
	sys := goalsSystem(dataDir, withScope)
	// set_constraints is always available (no asset store dependency): the body
	// already contains the "extract constraints first, then decompose goals"
	// step (wording editable on the agent edit page); here we only wire the tool.
	tools := []actool.CoreTool{tsx.setGoals(), tsx.setConstraints()}
	if withScope {
		tools = append(tools, tsx.addTaskScope())
	}
	userMsg := "Task goal:\n" + goalText
	if d := strings.TrimSpace(desc); d != "" {
		userMsg += "\n\nTask description (background info; may contain target scope/flag count/engagement notes; for reference only — do not invent anything it doesn't mention):\n" + d
	}
	// Use captureRun so every LLM step is emitted as an activity record (visible in
	// the plan tab under the round-0 marker). Falls back gracefully when emit is nil.
	captureEmit := func(r db.Activity) {
		if emit != nil {
			r.Worker = "planner"
			emit(r)
		}
	}
	captureRun(ctx, agentcore.Options{
		Provider:               prov,
		SystemPrompt:           []string{sys},
		Tools:                  tools,
		PermissionMode:         acperm.ModeBypass,
		DisableBackgroundTasks: true,
		// The 3 steps (extract constraints → register scope → decompose goals)
		// each need one tool call; give enough turns so set_goals isn't missed
		// before wrap-up.
		MaxTurns:     8,
		NonStreaming: nonStreaming, // use Provider.Complete when the profile selects non-streaming
		MaxTokens:    maxTokens,    // 0 = don't send the cap; server default applies
	}, userMsg, captureEmit)
	// set_goals persisted the goals directly; read them back so the caller sees what
	// was written (empty slice ⇒ the LLM produced nothing ⇒ caller falls back).
	if ts == nil {
		return nil
	}
	nodes, _ := ts.ListByKind(db.KindGoal, 10000)
	var out []GoalSpec
	for _, n := range nodes {
		var p struct {
			Text      string `json:"text"`
			VulnClass string `json:"vulnclass"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		if strings.TrimSpace(p.Text) != "" {
			out = append(out, GoalSpec{Text: p.Text, VulnClass: p.VulnClass})
		}
	}
	return out
}
