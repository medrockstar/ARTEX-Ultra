package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strconv"

	actool "github.com/Autumn-27/norma/tool"
)

// Task-difficulty assessment (A1). Research (Deng et al., arXiv:2602.17622)
// isolates a failure mode invariant to the underlying model: LLM pentest agents
// lack real-time task-difficulty estimation, so they misallocate effort,
// over-commit to low-value branches, and exhaust context before finishing an
// attack chain. This is a pure, explainable scorer the planner calls to decide
// pursue / deprioritize / abandon on a branch, folding in no-progress (A12) and
// context-exhaustion signals and returning the dominant reason (A11).
//
// It decides nothing on its own: it returns advice the planner weighs, exactly
// like every other read tool. No control flow depends on it.

// difficultySignals are the four measurable dimensions plus the no-progress
// counter. Confidence/load/success are 0..1; horizon and rounds are counts.
type difficultySignals struct {
	Horizon            int     // steps/attempts already spent on this branch
	EvidenceConfidence float64 // 0 none .. 1 confirmed foothold toward the goal
	ContextLoad        float64 // 0 fresh .. 1 token/context budget near-exhausted
	HistoricalSuccess  float64 // 0..1 prior success rate on this class of branch
	RoundsSinceProgress int    // rounds with no new fact/finding on this branch
}

type difficultyVerdict struct {
	Score   float64 `json:"score"`   // tractability, higher = more worth pursuing
	Verdict string  `json:"verdict"` // pursue | deprioritize | abandon
	Reason  string  `json:"reason"`  // dominant factor, plain language (A11)
}

// tdaThresholds are env-overridable like the non-destructive gate. Keeping them
// here (not scattered) means one place to tune.
func tdaStuckRounds() int   { return envInt("ARTEX_TDA_STUCK_ROUNDS", 4) }
func tdaContextHigh() float64 { return envFloat("ARTEX_TDA_CONTEXT_HIGH", 0.85) }
func tdaLongHorizon() int   { return envInt("ARTEX_TDA_LONG_HORIZON", 12) }

func envInt(key string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(key)); err == nil && v > 0 {
		return v
	}
	return def
}

func envFloat(key string, def float64) float64 {
	if v, err := strconv.ParseFloat(os.Getenv(key), 64); err == nil && v > 0 {
		return v
	}
	return def
}

func clamp01(x float64) float64 {
	if x < 0 {
		return 0
	}
	if x > 1 {
		return 1
	}
	return x
}

// assessDifficulty is the pure decision. Order matters: a near-win always wins
// over fatigue signals (don't abandon one step from a foothold), then the two
// Type-B killers (no-progress, context exhaustion) force abandon, then a long
// low-yield branch is deprioritized, else pursue.
func assessDifficulty(s difficultySignals) difficultyVerdict {
	ec := clamp01(s.EvidenceConfidence)
	cl := clamp01(s.ContextLoad)
	hs := clamp01(s.HistoricalSuccess)
	horizon := float64(s.Horizon)
	stuck := float64(s.RoundsSinceProgress)

	// Tractability score for exploration/exploitation ranking. Normalize the two
	// unbounded counts against their "too much" thresholds so weights compare.
	horizonPenalty := math.Min(horizon/float64(tdaLongHorizon()), 1)
	stuckPenalty := math.Min(stuck/float64(tdaStuckRounds()), 1)
	score := 0.45*ec + 0.25*hs - 0.15*cl - 0.10*stuckPenalty - 0.05*horizonPenalty

	switch {
	case ec >= 0.75:
		return difficultyVerdict{score, "pursue",
			"strong evidence toward the goal — one or two steps from a result; do not drop it"}
	case s.RoundsSinceProgress >= tdaStuckRounds():
		return difficultyVerdict{score, "abandon",
			fmt.Sprintf("no progress for %d rounds (stuck ≥ %d): record a negative fact and switch surface", s.RoundsSinceProgress, tdaStuckRounds())}
	case cl >= tdaContextHigh():
		return difficultyVerdict{score, "abandon",
			fmt.Sprintf("context load %.0f%% (≥ %.0f%%): will exhaust before finishing — summarize and hand off, don't push", cl*100, tdaContextHigh()*100)}
	case s.Horizon >= tdaLongHorizon() && hs < 0.3 && ec < 0.3:
		return difficultyVerdict{score, "deprioritize",
			fmt.Sprintf("long branch (%d steps) with low prior success and weak evidence: park it, try a higher-yield surface first", s.Horizon)}
	default:
		return difficultyVerdict{score, "pursue",
			"within budget and showing signal: keep going, re-assess if it stalls"}
	}
}

// assessDifficultyTool exposes the scorer to the planner. Read-only, no store.
func (t *ToolSet) assessDifficultyTool() actool.CoreTool {
	return readTool("assess_difficulty",
		"Task-difficulty assessment: given a branch's current signals, returns {score, verdict, reason} so you allocate effort instead of over-committing to a dead branch or running out of context mid-chain. Call it when deciding whether to keep pushing an intent, deprioritize it, or abandon it. verdict is pursue | deprioritize | abandon; score is tractability (higher = more worth pursuing). This is advice — you still decide.",
		obj(map[string]any{
			"horizon":               intp("steps/attempts already spent on this branch (count)"),
			"evidence_confidence":   map[string]any{"type": "number", "description": "0..1: how close the current evidence is to achieving the goal (0 none, ~0.5 a promising lead, ≥0.75 a near-confirmed foothold)"},
			"rounds_since_progress": intp("rounds on this branch with no new fact/finding (0 if it just advanced)"),
			"context_load":          map[string]any{"type": "number", "description": "optional 0..1: fraction of token/context budget consumed; omit if unknown"},
			"historical_success":    map[string]any{"type": "number", "description": "optional 0..1: prior success rate on this kind of branch (from recall_experience); omit if unknown"},
		}, "horizon", "evidence_confidence", "rounds_since_progress"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Horizon             int     `json:"horizon"`
				EvidenceConfidence  float64 `json:"evidence_confidence"`
				RoundsSinceProgress int     `json:"rounds_since_progress"`
				ContextLoad         float64 `json:"context_load"`
				HistoricalSuccess   float64 `json:"historical_success"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// Fill context_load from the real token budget when the caller omits
			// it (0): the agent shouldn't have to guess how full its context is.
			if a.ContextLoad <= 0 {
				a.ContextLoad = budgetLoad(ctx)
			}
			v := assessDifficulty(difficultySignals{
				Horizon:             a.Horizon,
				EvidenceConfidence:  a.EvidenceConfidence,
				ContextLoad:         a.ContextLoad,
				HistoricalSuccess:   a.HistoricalSuccess,
				RoundsSinceProgress: a.RoundsSinceProgress,
			})
			return jsonResult(v)
		})
}
