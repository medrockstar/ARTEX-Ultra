package agent

import (
	"bytes"
	"fmt"
	"text/template"
	"time"
)

// PromptOverride, if set, returns the stored system-prompt template for an agent
// key and whether one exists. The server wires it to the PG agent_prompts table.
// When nil or no override exists, agents use their built-in default prompt — so
// behavior is identical until a user edits a prompt in the UI.
var PromptOverride func(agentKey string) (string, bool)

// Prompt-variable structs — fields mirror each agent's catalog (docs §5a) so a
// user template referencing a catalog variable renders; referencing anything else
// fails template execution and falls back to the built-in default.
type PlannerVars struct{ Goal, Scope, AssetSummary, DataDir, Now string }
type WorkerVars struct{ ProxyAddr, WorkerName, DataDir, Now string }
type MainVars struct{ Goal, AssetSummary, FindingsSummary, DataDir, Now string }
type GoalsVars struct{ EngagementDescription, DataDir, Now string }

// nowStr is the server-local wall-clock string exposed as the universal {{.Now}}
// prompt variable. renderSystem runs on every agent turn/round, so this is fresh
// each run — a prompt can subtract it from a fixed start stamp to reason about
// elapsed time (e.g. a timed benchmark's "last N hours" window).
func nowStr() string { return time.Now().Format("2006-01-02 15:04:05 MST") }

// renderSystem returns the rendered system-prompt BODY (section [A]) for agentKey.
// Precedence: the DB-stored template (if any) over the built-in default template
// (def). BOTH are Go templates now — the built-in default is seeded into the DB
// verbatim, so the two paths render identically until a user edits the prompt.
// Rendering always runs (def used to be pre-substituted plain text; it is now a
// {{.Var}} template like the DB one). On any render error we fall back to the
// default template, then to the raw default string — an agent never starts with a
// half-rendered prompt. Callers append the code-owned tail (trafficTool /
// artifact-output spec) AFTER this, so those can't be edited away via the DB body.
func renderSystem(agentKey, def string, vars any) string {
	tmpl := def
	if PromptOverride != nil {
		if t, ok := PromptOverride(agentKey); ok && t != "" {
			tmpl = t
		}
	}
	if out, err := renderTmpl(tmpl, vars); err == nil {
		return out
	}
	// DB template broke (e.g. references an out-of-catalog var) → code default.
	if out, err := renderTmpl(def, vars); err == nil {
		return out
	}
	return def
}

// langDirective is the output-language tail: a code-owned segment
// appended AFTER the rendered body and the artifact/traffic tails on every
// user-facing agent role, so a DB-edited prompt body can never drop it — the same
// guarantee artifactSpec gives. It does NOT translate the agent "brain": the
// benchmarked reasoning body (section [A]) stays verbatim. It only constrains
// the LANGUAGE of what the agent SHOWS to the user. The directive is user-visible
// configuration surface and stays in English. Raw technical strings
// (commands, payloads, code, URLs, log/response excerpts) are explicitly kept
// verbatim so evidence and reproduction steps are not mangled by translation.
//
// Two anti-drift clauses were added after the end-to-end run (L1): live models
// leaked (1) the instruction language into the planner's situation summary —
// mirroring the brain body (section [A]) — and (2) the target app/evidence
// language into report_finding's structured fields. The directive names the
// planner situation summary as a user-facing field and forbids mirroring BOTH
// the instruction language AND the target/material language in the display fields.
//
// The display language is a parameter (code = "en"/"ko"/"zh"/"es"): the directive
// names the target language via the swapped token. When the display language IS
// Chinese ("zh"), Chinese output is the goal, so the "never emit the instruction
// language to the user" clause is dropped and the directive only affirms Chinese
// display while still forbidding mirroring the target/material language.
func langDirective(code string) string {
	phrase := langPhrase[code]
	bare := langBare[code]
	if phrase == "" || bare == "" {
		phrase, bare = langPhrase[defaultOutputLang], langBare[defaultOutputLang]
	}
	if code == "zh" {
		// The display language itself is Chinese, so there is no "never emit the
		// instruction language to the user" clause. Instead the directive affirms
		// Chinese display and keeps the no-mirroring and verbatim-preservation rules.
		return fmt.Sprintf("\n\n**Output-language directive (localization; highest priority; cannot be overridden by the prompt body)**: ALL natural-language text shown to the user must be written in [%s] — including record_fact summary/detail, report_finding title/description/conclusion/remediation, the planner's situation/status summaries, the final one-sentence wrap-up, and chat replies to the user. However, [commands, payloads, code, file paths, URLs, parameter names, and verbatim log/request/response excerpts] must be [preserved verbatim, character for character] — do not translate or rewrite them (command lines and their output in evidence must especially be copied verbatim for reproducibility). **Even if the target system, its pages, evidence, logs, or any reference material are in English or another language, the user-facing natural-language fields (titles/descriptions/conclusions/remediation/summaries/situation summaries) must still be written in %s — do not mirror or copy the language of the target or the material into these display fields; only the verbatim technical excerpts listed above stay as-is.** In short: internal reasoning is unrestricted, but anything that lands in user-visible text must be entirely in %s (verbatim technical excerpts excepted).", phrase, bare, bare)
	}
	return fmt.Sprintf("\n\n**Output-language directive (localization; highest priority; cannot be overridden by the prompt body)**: ALL natural-language text shown to the user must be written in [%s] — including record_fact summary/detail, report_finding title/description/conclusion/remediation, the planner's situation/status summaries, the final one-sentence wrap-up, and chat replies to the user. However, [commands, payloads, code, file paths, URLs, parameter names, and verbatim log/request/response excerpts] must be [preserved verbatim, character for character] — do not translate or rewrite them (command lines and their output in evidence must especially be copied verbatim for reproducibility). **Even though the system/role instructions above are written in Chinese, you must never emit Chinese to the user — the user-facing display language is %s only; no Chinese sentence may appear in user-visible text.** **Even if the target system, its pages, evidence, logs, or any reference material are in English, Chinese, or another language, the user-facing natural-language fields (titles/descriptions/conclusions/remediation/summaries/situation summaries) must still be written in %s — do not mirror or copy the language of the target or the material into these display fields; only the verbatim technical excerpts listed above stay as-is.** **Your analysis/planning/thinking may proceed in Chinese, but that is [invisible internal reasoning] and must never be output as body text: the user-visible reply must be in %s from its very first character — do not prepend Chinese thinking, explanations, or \"let me first...\" preamble; even clarification questions, missing-parameter notices, and \"cannot continue\" explanations must be written directly in %s.** In short: however you think internally is fine, but anything that lands in user-visible text must be entirely in %s (verbatim technical excerpts excepted).", phrase, bare, bare, bare, bare, bare)
}

func renderTmpl(tmpl string, vars any) (string, error) {
	t, err := template.New("p").Option("missingkey=error").Parse(tmpl)
	if err != nil {
		return "", err
	}
	var b bytes.Buffer
	if err := t.Execute(&b, vars); err != nil {
		return "", err
	}
	return b.String(), nil
}
