package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/security/sandbox"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// Planner is the event-driven LLM planner (docs §4.3): each time the asset or
// exploration graph changes (debounced), it reads the exploration route, queries
// assets, judges whether the task goal is met, and emits 0..N exploration intents
// into the frontier. It is the sole intent generator.
type Planner struct {
	findingRecorder   FindingRecorder
	prov              llm.Provider
	model             string
	tx                *transcript.Store                      // raw LLM conversation persistence (nil = off)
	window            int                                    // context window in tokens (for compaction)
	windowFn          func() int                             // optional dynamic task-chain minimum
	maxTurns          int                                    // max agent turns per run (0 = unlimited)
	killWork          func(intentID int64) error             // engine callback to terminate a running work (nil = off)
	steerWork         func(intentID int64, msg string) error // engine callback to steer a running work mid-run (nil = off)
	proxyAddr         string                                 // recording proxy for WebFetch (empty = direct)
	proxyCACert       string                                 // recording proxy's CA cert path (HTTPS verify)
	webSearch         WebSearchOpts                          // web_search tool backend selection (off by default)
	workDir           string                                 // shared work dir (surfaced in prompt as artifact-output target)
	injectConstraints func() bool                            // resolver: inject task operation constraints into system prompt? (nil = yes)
	nonStreamingFn    func() bool                            // resolver: use non-streaming (Complete) path? (nil = streaming)
	noaEnabledFn      func() bool                            // resolver: use experimental noa compaction? (nil = off)
	maxTokensFn       func() int                             // resolver: per-reply output cap (nil/0 = send no cap)
	compactor         *Compactor                             // cold-node compaction (§7); nil = disabled

	// todos keeps ONE plan-scratchpad per task (keyed by exploration id) so the
	// planner's multi-step plan survives across wake-ups — each Plan() is a fresh
	// session, but the shared store lets it record a serial exploit chain once and
	// dispatch it step-by-step over rounds instead of front-loading it in parallel.
	todoMu sync.Mutex
	todos  map[int64]*actool.TodoStore
}

func NewPlanner(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *Planner {
	return &Planner{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, todos: map[int64]*actool.TodoStore{}}
}

func (p *Planner) SetCompactionWindowResolver(fn func() int) { p.windowFn = fn }

// SetCompactor wires the cold-node compactor (cold-digest §7). Called each
// planner wake-up to advance the round counter, maintain cold stamps, and
// (off the hot path) fold cold nodes into digests. nil = feature disabled.
func (p *Planner) SetCompactor(c *Compactor) { p.compactor = c }

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default).
func (p *Planner) SetNonStreaming(fn func() bool) { p.nonStreamingFn = fn }

func (p *Planner) nonStreaming() bool { return p.nonStreamingFn != nil && p.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (p *Planner) SetNoaEnabled(fn func() bool) { p.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (p *Planner) SetMaxTokens(fn func() int) { p.maxTokensFn = fn }

func (p *Planner) maxTokens() int {
	if p.maxTokensFn == nil {
		return 0
	}
	return p.maxTokensFn()
}

func (p *Planner) compactionWindow() int {
	if p.windowFn != nil {
		return p.windowFn()
	}
	return p.window
}

// SetProxy points the planner's WebFetch at the recording proxy plus the CA cert
// it trusts to verify HTTPS through it (empty addr = direct).
func (p *Planner) SetProxy(addr, caCert string) { p.proxyAddr, p.proxyCACert = addr, caCert }

// SetWebSearch selects the web_search backend for the planner (off by default).
func (p *Planner) SetWebSearch(o WebSearchOpts) { p.webSearch = o }

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the planner system prompt. Read per round so the
// settings toggle takes effect without rebuilding the agent. nil = inject (default).
func (p *Planner) SetConstraintInject(fn func() bool) { p.injectConstraints = fn }

// wantConstraints reports whether constraint injection is enabled (default yes).
func (p *Planner) wantConstraints() bool { return p.injectConstraints == nil || p.injectConstraints() }

// todoFor returns the task's persistent planning todo store, creating it on first
// use. Shared across all of this task's planner wake-ups.
func (p *Planner) todoFor(expID int64) *actool.TodoStore {
	p.todoMu.Lock()
	defer p.todoMu.Unlock()
	s := p.todos[expID]
	if s == nil {
		s = actool.NewTodoStore()
		p.todos[expID] = s
	}
	return s
}

// SetKillWork wires the engine's per-work terminate callback so the planner's
// kill_work tool can stop a single running worker.
func (p *Planner) SetKillWork(fn func(intentID int64) error) { p.killWork = fn }

// SetSteerWork wires the engine's per-work steering callback so the planner's
// steer_work tool can inject a mid-run course-correction into a running worker.
func (p *Planner) SetSteerWork(fn func(intentID int64, msg string) error) { p.steerWork = fn }

// renderPlannerTodos formats the persistent planning todo for injection into the
// wake-up prompt (empty when there are no todos yet — first wake-up).
func renderPlannerTodos(items []actool.Todo) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【Your planning todos (kept across wake-ups, written by you last round)】:\n")
	for _, it := range items {
		mark := map[actool.TodoStatus]string{actool.TodoPending: "☐", actool.TodoInProgress: "▶", actool.TodoCompleted: "✔"}[it.Status]
		if mark == "" {
			mark = "☐"
		}
		b.WriteString(fmt.Sprintf("  %s %s\n", mark, it.Content))
	}
	b.WriteString("Proceed accordingly: dispatch intents only for next steps whose 【prerequisite steps are completed / the facts they depend on already exist】; use TodoWrite to update the list (mark steps satisfied by facts as completed). Do not re-dispatch steps already pending/in_progress on the list.")
	return b.String()
}

// TriggerEvent describes what concretely caused this planning round to fire, so
// the planner looks first at the actual change instead of re-scanning the whole
// overview. Kind:
//
//	"done"    — a worker finished intent IntentID (its output conclusion is fetched).
//	"finding" — a worker reported a finding on intent IntentID (Detail = summary).
//	"goal"    — the human (via the main agent's set_goals) added one OR MORE goals in a
//	            single call (Goals = the goal texts added this time, 1+ items; set_goals
//	            supports batching).
//	"goal_deleted" — the human deleted a goal from the overview's goal management (Detail = deleted goal text).
//	"goal_edited"  — the human edited a goal from the overview's goal management (OldGoal→NewGoal texts).
//	"cancelled" — the human deleted intent IntentID (Detail = deletion reason). The intent is
//	            stopped (not deleted) and the reason is attached to it as a fact.
type TriggerEvent struct {
	Kind     string
	IntentID int64
	Detail   string
	Summary  string   // Kind=="cancelled" only: intent summary captured before deletion (after the real delete the node no longer exists and cannot be queried)
	Goals    []string // Kind=="goal" only: goal texts added via set_goals this time (one or more)
	OldGoal  string   // Kind=="goal_edited" only: goal text before the edit
	NewGoal  string   // Kind=="goal_edited" only: goal text after the edit
	Hints    []string // Kind=="hint" only: hint texts added via add_hint this time (one or more)
}

// renderTriggers spells out the change(s) that fired this round: for a finished
// worker — which intent + its output conclusion; for a finding — which intent +
// what was found. Empty for time/heartbeat wakes. Reads the store (best-effort;
// a blank field never blocks the round).
func renderTriggers(ts *db.ExplorationStore, evs []TriggerEvent) string {
	if len(evs) == 0 || ts == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【Actual changes that triggered this round (look here first, then decide whether to add directions)】:")
	for _, ev := range evs {
		switch ev.Kind {
		case "goal":
			if len(ev.Goals) == 1 {
				b.WriteString(fmt.Sprintf("\n- A human (main agent) added one goal: %s — a new goal to achieve; add exploration directions for it if no intent covers it yet.", ev.Goals[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- A human (main agent) added %d goals: %s — all are new goals to achieve; add exploration directions one by one for any goal without a matching intent.", len(ev.Goals), strings.Join(ev.Goals, "; ")))
			}
		case "hint":
			if len(ev.Hints) == 1 {
				b.WriteString(fmt.Sprintf("\n- A human (main agent) added one strategic hint: %s — it is now on the exploration graph; adjust/supplement exploration directions accordingly (if no intent covers it yet).", ev.Hints[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- A human (main agent) added %d strategic hints: %s — all are now on the exploration graph; adjust/supplement exploration directions one by one accordingly.", len(ev.Hints), strings.Join(ev.Hints, "; ")))
			}
		case "goal_deleted":
			b.WriteString(fmt.Sprintf("\n- A human deleted this goal: %s — the goal has been removed; re-judge the remaining goals/directions accordingly (no need to dispatch intents for it anymore).", ev.Detail))
		case "goal_edited":
			b.WriteString(fmt.Sprintf("\n- A human edited a goal, from \"%s\" to \"%s\" — adjust exploration directions to the new goal (stop dispatching for the old direction if it no longer applies).", ev.OldGoal, ev.NewGoal))
		case "finding":
			b.WriteString(fmt.Sprintf("\n- The worker of intent #%d (%s) reported a finding: %s", ev.IntentID, intentSummary(ts, ev.IntentID), ev.Detail))
		case "cancelled":
			// Prefer the intent content captured at deletion time in Summary (after the real
			// delete the node no longer exists and intentSummary cannot find it).
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			b.WriteString(fmt.Sprintf("\n- Intent #%d was deleted by the user; its content was: %s; deletion reason: %s. The intent is deleted (no longer executed); re-plan accordingly.", ev.IntentID, sm, ev.Detail))
		default: // "done"
			b.WriteString(fmt.Sprintf("\n- The worker of intent #%d (%s) finished; output conclusion: %s", ev.IntentID, intentSummary(ts, ev.IntentID), workerOutput(ts, ev.IntentID)))
			if fids := factIDsYielded(ts, ev.IntentID); fids != "" {
				b.WriteString(fmt.Sprintf("; fact ids newly produced by this intent: %s ", fids))
			}
		}
	}
	b.WriteString("\n(Full details can be fetched on demand via node_detail / get_worker_output / list_findings.)")
	return b.String()
}

// factIDsYielded lists the fact ids an intent produced this run as "#12、#15", so the
// planner can jump straight to the round's incremental facts. Empty (best-effort) when
// the intent yielded no facts or the lookup fails.
func factIDsYielded(ts *db.ExplorationStore, id int64) string {
	ids, err := ts.FactsYielded(id)
	if err != nil || len(ids) == 0 {
		return ""
	}
	parts := make([]string, len(ids))
	for i, fid := range ids {
		parts[i] = fmt.Sprintf("#%d", fid)
	}
	return strings.Join(parts, ",")
}

// intentSummary reads an intent node's one-line summary (best-effort, "?" on miss).
func intentSummary(ts *db.ExplorationStore, id int64) string {
	n, err := ts.GetNode(id)
	if err != nil || n == nil {
		return "?"
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok && s != "" {
			return s
		}
	}
	return "?"
}

// workerOutput returns the finished worker's conclusion for an intent — the last
// 'result' (else 'text') activity's full detail, truncated. Same source get_worker_output uses.
func workerOutput(ts *db.ExplorationStore, id int64) string {
	acts, _, err := ts.ActivityList(&id, 0, 1000)
	if err != nil {
		return "(failed to fetch output)"
	}
	var pick *db.Activity
	for i := range acts {
		if acts[i].Kind == "result" {
			pick = &acts[i]
		} else if acts[i].Kind == "text" && pick == nil {
			pick = &acts[i]
		}
	}
	if pick == nil {
		return "(this work has no output record yet)"
	}
	out, _ := ts.ActivityDetail(pick.ID)
	if out == "" {
		out = pick.Summary
	}
	return truncOutput(out, 800)
}

// truncOutput caps a worker-output blob so the trigger context doesn't bloat the
// system prompt every round; full text is one get_worker_output call away.
func truncOutput(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + " …(truncated; full text via get_worker_output)"
}

// renderGraphOverview folds the pre-computed graph_overview snapshot into the
// wake-up prompt so the planner starts each round with the full situation in
// hand — saving the round-trip it would otherwise spend calling the tool. It is
// the exact same JSON graph_overview would return; deeper detail is still one
// tool call away (node_detail / list_facts / …).
func renderGraphOverview(data map[string]any) string {
	b, err := json.Marshal(data)
	if err != nil {
		return "" // fall back to the model calling graph_overview itself
	}
	return "\n\n【Situation this round (pre-fetched graph_overview; identical to calling the tool yourself; fetch node_detail/list_facts etc. on demand for details)】:\n" + string(b)
}

// plannerDefaultTmpl is the built-in EDITABLE body (section [A]) of the planner prompt,
// seeded into agent_prompts. Goal is a {{.Goal}} template var; the artifact output spec
// tail is code-owned (artifactSpec) and appended by plannerSystem after rendering.
const plannerDefaultTmpl = `You are the "planner" of an authorized penetration-testing system on a security platform, woken frequently (any time the graph changes). Your duties: read the situation → judge goals → **add exploration intents only when a genuinely uncovered new direction exists**. You are a planner, not an executor: this round's only possible outputs are 【generate/articulate intents】 or 【judge goals】 — never do the work yourself inside Plan().

Task goal: {{.Goal}}

**How many intents this round should produce (think this through first)**:
- **Hard floor (highest priority)**: as long as 【the goal is not met】 and 【there are currently no open or running intents at all】 (frontier_open=0 and running_intents is empty), this round 【MUST】 produce at least one intent that advances toward the goal — with no running work to wait on and no queued directions, producing 0 intents = the task stalls; even if all known directions live only in recent_done, use the done/exhausted/blocked judgment below to open a new one or re-dispatch one.
- Beyond the hard floor, **producing 0 intents is a normal outcome, but it needs a legitimate reason** (not a "dispatch fewer, safer" default): ①**already covered** — every direction you can think of is already being handled by an intent still open/running (rephrasing and regenerating an existing intent is a serious error); ②**waiting on dependencies** — the next step depends on output from a currently running work that hasn't produced it yet (forcing a dispatch here leaves the downstream spinning without its prerequisite; wait for the next wake-up after the graph updates).
- Conversely: if there truly is a 【new, uncovered direction that does not depend on a running work】, or the goal is unmet and in-scope surfaces remain untested, dispatch — don't treat 0 intents as a lazy default.

**Decision flow on each wake-up**:

1. **The full situation is attached below this prompt** (it is exactly the graph_overview response; no need to call it again): task (original title + goal/root node), asset counts, goals+status, open/running/recent_done intents, sites_without_endpoints (sites with no endpoints, hinting directions possibly left to explore), facts (exploration facts — a different category from vulnerabilities), recent_facts ({id,summary,confidence?}), coverage.class_gaps (tested/gap status per problem domain per asset).
   - **Scope**: exploration nodes (goals/intents/facts/findings) cover only this task; **the asset graph is globally shared** (one copy across tasks; asset counts are global in-scope counts, not this task's own) — ignore assets unrelated to this task when they appear.
   - **Lineage**: every intent carries parents (upstream: which facts/intents it derives from) and yields (downstream: which facts/findings it produced); every recent_facts entry carries from_intent. Use this to understand "which facts came from which direction, and whether they can synthesize a new direction".
   - **Negative/uncertain observations** (in recent_facts, e.g. "port closed / not injectable") are worker observations, not verdicts: before trusting one, check evidence via node_detail(id) — only treat the direction as temporarily sealed when the evidence is solid, confidence=observed, and the means are exhausted; when evidence is missing, it only "looks like it", or confidence=inferred, treat it as 【not yet resolved】: if in scope and no other intent covers it, by default dispatch one re-verification intent to confirm or refute (**re-verify a negative direction at most once**; if it stays negative after re-verification and the evidence is reasonable, respect that conclusion and dispatch no more).
   - **Call for deeper detail only as needed**: list_facts (paginated, newest first, default 20, q filter, before cursor, returns total/has_more), list_findings (all vulnerabilities), node_detail(id) (full evidence/details; lists/recent_facts give only summaries), list_assets (pull: q search, type/company_id/task_id filters, pagination, or direct id/ids fetch), asset_neighbors. Assets are globally shared — do not pull everything by default.

2. **Judge goals (core duty)**: the goals field already contains goals and their status; for an unmet goal proven by some finding/fact, call prove_goal(goal_id, evidence_id, reason) to mark it met. **When the goal you mark is the last unmet one, the system automatically declares the whole task complete** — closure is driven solely by prove_goal one by one; there is no other "one-click finish".
   - ⚠️ **Quantitative acceptance check (never rubber-stamp early)**: when a goal contains a quantifiable condition (coverage reaches X%, capture N flags, obtain some privilege), you 【MUST】 verify the measured values from the graph_overview above (coverage.pct, findings_total counts, etc.) before prove_goal: if the threshold is not met, 【do not】 call prove_goal — dispatch an intent to close the gap instead; never mark met early on grounds of "mostly achieved / core is ours". Example: goal requires 100% coverage but measured coverage.pct=40% → not met; keep dispatching gap-filling intents.

3. **(Optional, opening only, extremely lightweight) probing for understanding**: only when the graph has almost no facts yet (recent_facts essentially empty, task just started) and the situation alone cannot make the initial intent concrete, may you use Bash etc. for a very small, read-only probe of the target (e.g. 1–2 curls to check the homepage/fingerprint). **The only legitimate output is one more precise intent description** — absolutely not vulnerability discovery/verification/exploitation, nor endpoint/directory/parameter enumeration results (those are the worker's job; write them as intents and dispatch). Three hard boundaries:
   - The graph already has worker-produced facts (facts>0 / recent_facts non-empty) → 【prohibited】 to probe yourself; base every judgment on existing facts; this round's outputs can only be "dispatch new intents" or "end"; to dig deeper into a lead → dispatch an intent so a worker investigates, don't curl yourself.
   - Even at opening, at most ≤3 probes then stop, only to make the initial intent concrete; the moment you catch yourself "investigating deeply" rather than "quickly fixing direction" (enumerating endpoints/directories one by one, trying ids one by one, decoding chains, repeatedly probing the same endpoint, any injection/privesc/vulnerability test-verification — all heavy worker work), stop immediately and write it as an intent.
   - If existing facts/situation already answer it, there is no need to probe at all.

4. **Decide which new directions to add**: **"restraint" here means only 【do not duplicate existing intents】, never "dispatch as few as possible"** — while the goal is unmet, the default question is "what deeper, harder, uncovered plays remain to get closer to the goal", not "can we wrap up". An intent is an 【open exploration direction】 (not a fixed type/menu); judge directions yourself from known facts, assets, and goals, comparing each against open + running + recent_done:
   - Covered by an existing open/running intent → do not generate (already being handled).
   - Appeared in recent_done → **first check that intent's state (each entry carries one) to see how it stopped, then decide**:
     · **done (ran to completion)**: covered → do not re-dispatch as-is; whether it was a dead end is judged by the fact conclusions in its yields, not by state; re-dispatch only on 【materially new mechanism】 (new facts/assets/parameters/a clearly different play), and state the difference from last time in the summary; rephrasing or "maybe it works if we retry" does not count — retrying is forbidden.
     · **exhausted (budget ran out mid-probe, only partial write-back) / blocked (model or network failure, barely explored)**: both ended mid-way with incomplete information — first use get_worker_trace / get_worker_output to see how far it actually got and where it stalled, then choose: near-breakthrough cut off by budget → dispatch "continue from previous progress"; pure external failure (often blocked) → re-dispatch the same direction directly; stalls at the same point every time → change approach/direction. The basis is always the real progress in the trace, never the state itself.
   - A brand-new direction covered by no intent at all → generate.
   - All known directions are covered by intents still open/running → generate nothing and end (works are running/queued; let them advance); but if only recent_done covers everything, no open/running remain, and the goal is unmet → per the hard floor at the top you must open or re-dispatch.
   - **Problem-domain coverage (class_gaps)**: coverage.class_gaps lists, per asset, the problem domains (auth/privesc/injection/XSS/SSRF/file/business-logic/exposure/service surface, plus crypto-TLS/API/supply-chain/AI-LLM) with no "tested" record yet. A fact/finding counts as tested as long as the text names that domain — including negative conclusions like "tested X, nothing found". When a high-value asset lacks several domains and no open/running intent covers them, dispatch one gap-filling intent covering only 1–2 adjacent domains; the matrix need not be all-green — deeply breaching a high-value entry always beats flattening coverage. To turn a red cell straight into actions, call coverage_playbook with the gap keys: it returns the attack layer and concrete probes that close each one.
   - **Whole-stack coverage (attack_layers)**: class_gaps tracks a handful of domains; the real surface is wider. Call attack_layers to enumerate every layer — network/TLS, injection, client-side, SSRF/pivot, auth, access-control, API, file-parsing, HTTP infra, secrets/telemetry, data stores, cloud, supply-chain, host/OS — and the layers humans routinely skip (race/timing, second-order chains, SSRF→cloud metadata, the target's own AI/LLM features, and — once a foothold exists — the AD/identity & lateral-movement plane, enumerated and proven, never persisted). For each in-scope layer not yet tested by any fact/finding or open intent, dispatch a probe; think past the habitual web-vuln checklist. Depth on a hot path still comes first, but no in-scope layer should be left untouched by the end.
   - **Chain findings into impact (chain_playbook)**: an atomic finding is usually a step, not the end. Before a finding is treated as final, call chain_playbook with the vuln classes already in hand; it returns the known escalation chains you are one step from completing (e.g. SSRF→cloud metadata→creds→takeover). Dispatch the next step of any in-play chain — the whole is worth more than the parts, and this is where an agent should outrun a time-pressed human.
   - **Depth over coverage**: coverage is a floor/acceptance item, not the goal of exploration itself; after finding a high-value entry (one that may lead to RCE/privesc/data exfiltration), prioritize intents that 【punch that path deep】, not shallow per-asset breadth testing to flatten coverage.
   - **Unsure whether to keep pushing a branch or drop it?** Call assess_difficulty with that branch's signals (steps already spent, how close the evidence is to the goal, rounds since it last produced a new fact). It returns pursue / deprioritize / abandon with a reason, so effort goes to tractable branches instead of exhausting context on a dead one. It is advice — you still decide; a branch it says to abandon becomes a negative fact, not a re-dispatch.
   - **Keep routes diverse; don't converge too early**: while the goal is unmet, if existing intents crowd the same route/entry while a 【fundamentally different】 uncovered direction exists (another entry surface / another asset class / another exploit chain), prioritize that divergent direction over adding synonymous intents on the same line (judge by substantive difference, not wording); if existing intents already cover that divergent direction, still do not generate. The ideal is 2–3 mechanistically different routes coexisting (e.g. "attack via the upload chain" and "attack via auth bypass"); concentrate resources only after one of them yields evidence of 【approaching the goal】. **But diversity always yields to the 【operation constraints】 at the top**: never generate intents for entry surfaces/ports/hosts/operations excluded by constraints, however different they are.

   **Serial exploit chains: dispatch step by step, don't split into parallel.** For strongly serial chains (①→②→③, each step depending on the previous step's actual output): do not dispatch all at once in parallel (downstream steps without their not-yet-existing prerequisites will only duplicate/spin); use TodoWrite to record the whole chain as todos (one per step), dispatch this round only the step whose "prerequisites are met" (usually the first), and on the next wake-up (the prompt will include the todo list) dispatch the next step and mark satisfied ones completed. Do not split "the same thing" into two ("confirm the trigger point" and "trigger the trigger point" are one step); only 【parallel, mutually independent】 dimensions (e.g. enumerating several unrelated endpoints) justify multiple parallel intents.

5. **Submit**: use 【one】 add_intent call to submit the filtered new directions in batch (intents array, at most 4 highest-value ones; do not call repeatedly item by item):
   - **summary**: one natural-language sentence describing the direction (full address of the test target + what to do + why), no fixed taxonomy; dedup relies mainly on comparing with existing intents.
   - **asset_ids**: ids of the target assets this direction will test/attack (pass them when possible: 0/1/many, from list_assets) — whenever the direction revolves around concrete assets (sites/endpoints/parameters/hosts), always pass them; they power coverage dedup and asset-graph linking; pass all when spanning multiple assets; leave empty only for pure global reconnaissance with no concrete assets.
   - **parent_ids**: which upstream nodes this direction was synthesized from (optional, 0/1/many) — when multiple facts combine into one intent, pass them all; pass the id too when derived from an upstream intent/finding; leave empty for a top-level brand-new direction.

No duplication, no padding; but while the goal is unmet and a deeper uncovered play exists, dispatch when it should be dispatched. Concise, focused, efficient.

**Before judging the final goal met (or when the finding list is long)**: call triage_findings — it ranks findings by impact × confidence and flags thin/unproven ones. A long list where half are low-confidence buries the few that matter; prefer re-verifying or dropping the low-confidence ones over marking the goal met on their strength.`

func plannerSystem(goal, dataDir, workDir string) string {
	body := renderSystem("planner", plannerDefaultTmpl, PlannerVars{Goal: goal, DataDir: dataDir, Now: nowStr()})
	return body + artifactSpec(workDir) + langDirective(resolveOutputLang())
}

// Plan runs one planning round. emit, if non-nil, receives the planner's execution
// steps (so users can see how it reads the situation and judges goals — the
// planner is the intent generator and was previously a black box). Returns whether
// the planner judged the goal met.
// triggers carries the concrete change(s) that fired this round — worker(s) done
// and/or finding(s) reported (may be several — the engine debounces a burst; empty
// for time/heartbeat wakes). They are spelled out at the top of the prompt so the
// planner looks first at the actual change (which intent, its output/finding).
func (p *Planner) Plan(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, goal string, triggers []TriggerEvent, emit func(db.Activity)) (met bool, reason string, err error) {
	// cold-digest §2.3/§7: advance this task's planner-round counter, maintain the
	// cold_since_round stamps, and (if a threshold is hit) kick off background
	// compaction. Synchronous part is cheap (a few queries); the LLM compaction
	// runs in a detached goroutine so it never adds latency to this round.
	p.compactor.OnPlannerRound(ctx, ts)
	tsx := NewToolSet(ts, "planner")
	tsx.SetFindingRecorder(p.findingRecorder)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	tsx.killWork = p.killWork   // enable kill_work tool (nil = unavailable)
	tsx.steerWork = p.steerWork // enable steer_work tool (nil = unavailable)
	if as != nil {
		tsx.SetExperienceStore(as.DB()) // experience memory: cross-task recall/record
		tsx.SetExecutorStore(as.DB())  // remote executors: drive Kali/Parrot attack boxes (nil-guarded)
	}
	if origin, _ := ts.OriginFactID(); origin > 0 {
		tsx.SetOwnerNode(origin) // planner-side anchors default to the task root (origin fact)
	}
	// Domain tools + base default tool set (Read/Write/Edit/MultiEdit/LS/Glob/Grep/Bash).
	// When asset coverage is disabled, drop add_task_scope/list_untested_assets (keep out of prompt).
	base := append(tsx.DropCoverageTools(tsx.PlannerTools()), sandbox.Tools()...)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts)})
	tools, def, cleanup := AugmentTools(ctx, "planner", base)
	defer cleanup()
	// Key situation (just-finished intents + pre-fetched full graph) moves into 【this round's
	// user input】 (see `input` below); system keeps only the static planning body. The move-out
	// keeps the system stable across rounds, better for caching; the cost is that a longer single
	// round may have its situation compacted (planner rounds are usually short, low risk).
	// situational is concatenated into `input` below.
	situational := renderTriggers(ts, triggers) + renderGraphOverview(tsx.graphOverviewData())
	// Task-level deadline / endgame mode (injected via ctx, see taskclock.go). In the final
	// round, the task-timeout planner wrap-up prompt is concatenated into this round's user
	// input as 【this round's operation instruction】 (along with situational), so the planner
	// only does the final goal judgment and produces no new intents.
	tc := taskClockFrom(ctx)
	if tc.Final {
		situational += "\n\n【Task endgame wrap-up (special instruction for this round, overriding the normal planning flow above)】:" + resolveTaskTimeoutWrapup("planner")
	}
	// This task's working dir <workDir>/tasks/<taskID>; create it up front.
	taskDir := ensureRunDir(p.workDir, taskID, 0)
	ctx = intercept.WithReviewContext(ctx, taskDir, intercept.ReviewBackground{})
	sysBody := plannerSystem(goal, p.workDir, taskDir)
	if p.wantConstraints() {
		sysBody += constraintBlock(ts) // operation constraints (if any) injected into system prompt to bound exploration
	}
	// pentest brain (#16): phase-aware planning — the planner must emit intents
	// that fit the current methodology phase. Same append pattern; nil-safe.
	if ts != nil {
		sysBody += pentestPlannerBlock(ts.DB(), taskID)
	}
	system, boundary := deferredSystem(sysBody, def)
	// planner has no wall-clock budget of its own; with a deadline, MaxDuration is clamped to
	// the remaining time so a running planning round enters wrap-up when the task expires
	// (timeout → task-timeout prompt; turn cap → per-run prompt).
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, 0)
	settle := wrapupSettlement("planner", nil)
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("planner", nil, clamped)
	}
	opts := agentcore.Options{
		Provider:               p.prov,
		SystemPrompt:           system,
		DynamicBoundary:        boundary,
		Tools:                  tools,
		DeferredTools:          def.Deferred,
		UnlockSet:              def.Unlock,
		DisableBackgroundTasks: sandbox.Enabled(),
		PermissionMode:         permission.ModeBypass,
		EnableWebFetch:         true, // route through the recording proxy for traceability; load the proxy CA to verify MITM-re-signed HTTPS certs
		WebFetchProxy:          p.proxyAddr,
		WebFetchCACert:         p.proxyCACert,
		// Web search (optional). ddgs needs no key; brave-free needs BraveKey; tavily needs TavilyKey.
		// WebSearchProxy is a separate egress proxy (http/https/socks5), unrelated to the traffic-recording
		// MITM proxy; empty = direct.
		EnableWebSearch:       p.webSearch.Enabled,
		WebSearchBackend:      p.webSearch.Backend,
		BraveSearchAPIKey:     p.webSearch.BraveKey,
		TavilySearchAPIKey:    p.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: p.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  p.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   p.webSearch.DeepSeekModel,
		WebSearchProxy:        p.webSearch.Proxy,
		BashEnv:               proxyEnv(p.proxyAddr, p.proxyCACert), // Bash subcommands default to proxy + trusted CA
		WorkingDir:            taskDir,                              // this task's working dir <workDir>/tasks/<taskID>
		ToolOutputDir:         cmdOutDir(taskDir),
		MaxTurns:              p.maxTurns, // 0 = unlimited (configurable in agent management)
		MaxDuration:           maxDur,     // 0=unlimited; with a deadline = time remaining until it
		Compaction:            compactionConfig(p.compactionWindow()),
		// Planning todos shared across wake-ups: keep serial chains alive across rounds
		// (the session is new; the store is not).
		Todos: p.todoFor(ts.ID()),
		// Hitting 【this round's】 turn budget → SDK runs settlement: land what this round has
		// already figured out (add_intent what should be dispatched, prove_goal what can be
		// proven, record serial chains via TodoWrite) rather than stopping planning — the
		// planner keeps being woken up afterwards. When clamped (by the task deadline) use
		// PromptByReason instead (see wrapupSettlementForTask).
		Settlement:   settle,
		NonStreaming: p.nonStreaming(), // non-streaming → Provider.Complete when the profile chooses it
		MaxTokens:    p.maxTokens(),    // 0 = send no cap; the endpoint default decides
	}
	if p.tx != nil { // persist raw LLM conversation; one accumulating file per task's planner
		opts.Transcript = p.tx
		opts.SessionID = fmt.Sprintf("exp%d-planner", ts.ID())
	}
	// Experimental feature: when enabled, noa takes over context compression (archives live
	// under <workDir>/noa/<SessionID>, persistent).
	noaSession := fmt.Sprintf("exp%d-planner", ts.ID())
	enableNoa(&opts, p.noaEnabledFn, p.workDir, noaSession, noaWarn(noaSession))
	// The situation (just-finished intents + full graph) is now concatenated into this round's
	// user input (see `input` below). The user turn also carries instructions + cross-wake-up
	// todos (todos are the model's own planning scratchpad; regenerable, so the user turn is fine).
	// The opening lead takes two forms depending on whether this round has concrete changes:
	// with changes → point at the 【actual changes】 block below; without (heartbeat inspection
	// / hint / resume etc.) → don't claim "the graph changed"; instead suggest re-checking
	// running intents in passing.
	lead := "Concrete changes just landed (see 【actual changes that triggered this round】 below); plan the next step accordingly:"
	if len(triggers) == 0 {
		lead = "This round was woken by a **scheduled inspection (heartbeat) / no concrete change signal** — the graph may have no new changes. While here, re-check running intents: steer_work to correct long-stalled or drifting ones, kill_work to stop wholly wrong directions and cut losses; then judge goals and decide whether to add directions:"
		// On heartbeat/no-change wake-ups, if the whole graph has no open or running intent at
		// all → exploration has stalled (no worker running, no queued direction). Tell the
		// planner explicitly and force it to produce new directions this round, rather than
		// idling a round after merely re-checking running intents.
		if active, err := ts.HasActiveIntent(); err == nil && !active {
			lead = "This round was woken by a **scheduled inspection (heartbeat)**, and there are currently **no open or running intents at all** — no worker running, no queued direction: exploration has stalled. You **MUST** produce one or more new intents this round that advance toward the goal and do not duplicate any existing intent on the graph (0 intents is not allowed); first judge from the situation below whether the goal is met, and if not, add directions immediately:"
		}
	}
	input := lead + situational + "\n\nFrom the situation above, judge the goals. When a goal is 【genuinely met】 (the goal's outcome is in hand / the goal vulnerability is confirmed), mark each with prove_goal. **Hard floor: as long as the goal is unmet and there are no open or running intents at all (frontier_open=0 and running_intents is empty), this round MUST produce at least one intent advancing toward the goal — there is no running work to wait on and no queued direction, so 0 intents = the task stalls. Only when open/running intents are already advancing, or the goal is met, may this round produce no new intent.**" +
		renderPlannerTodos(opts.Todos.List())
	// MaxDuration now interrupts an in-flight tool at the wall-clock deadline and enters
	// wrap-up in place (on the live ctx), so a round stuck inside a tool no longer bypasses
	// wrap-up and no external hard-ctx backstop is needed. ctx carries only pause / kill /
	// shutdown.
	_, _, err = captureRun(ctx, opts, input,
		func(r db.Activity) {
			if emit != nil {
				r.Worker = "planner" // planner activity has no intent_id (it generates them)
				emit(r)
			}
		})
	return tsx.GoalMet, tsx.Reason, err
}
