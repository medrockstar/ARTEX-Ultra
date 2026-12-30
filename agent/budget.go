package agent

import (
	"context"
	"log"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// Per-engagement token budget (#44). The budget lives on tasks.token_budget
// (nil = unlimited); the authoritative spend always comes from the llm_usage
// ledger SUMmed per task — tasks.tokens_used is only a cached rollup refreshed
// at wrap-up. Enforcement is app-layer on purpose: the SDK Stop hook would hard
// kill the loop and skip the settlement phase (losing the write-back), while a
// gate before each run + an in-run alert keeps the graceful settlement path.
//
// - Gate: before a run starts, if tokens_used >= budget the run is refused
//   (returns ReasonMaxTurns → engine marks the intent "exhausted", same
//   semantics as a run that hits the turn limit) and an alert activity fires.
// - In-run: KindUsage events accumulate in the capture flow; crossing the
//   ceiling emits one overrun alert for the remainder of the run.
// - Wrap-up: one budget_report row (ROI = verified findings / tokens) +
//   tasks.tokens_used refresh.

// budgetKey carries the run's live budget state through ctx, mirroring taskClock.
type budgetKey struct{}

// budgetState is mutated by the capture loop (TokensUsed) and read by the
// alert decision; guarded by the single capture goroutine, so no mutex needed.
type budgetState struct {
	Budget     int  // 0 = unlimited
	TokensUsed int64
	OverrunAlerted bool
	Overrun    bool
}

// withBudget seeds the run's budget state. snapshot may be nil (no task row /
// DB hiccup) → budget disabled for this run.
func withBudget(ctx context.Context, snapshot *db.TaskBudgetSnapshot) context.Context {
	st := &budgetState{}
	if snapshot != nil && snapshot.TokenBudget != nil {
		st.Budget = *snapshot.TokenBudget
		st.TokensUsed = snapshot.TokensUsed
	}
	return context.WithValue(ctx, budgetKey{}, st)
}

func budgetFrom(ctx context.Context) *budgetState {
	st, _ := ctx.Value(budgetKey{}).(*budgetState)
	return st
}

// budgetExceeded reports whether the run must not start (budget already spent).
func budgetExceeded(ctx context.Context) bool {
	st := budgetFrom(ctx)
	return st != nil && st.Budget > 0 && st.TokensUsed >= int64(st.Budget)
}

// budgetLoad is the fraction of the token budget consumed, 0..1. Returns 0 when
// there is no budget set (unlimited/unknown) — used by assess_difficulty (A1) to
// fill its context_load dimension from the real budget instead of a guess.
func budgetLoad(ctx context.Context) float64 {
	st := budgetFrom(ctx)
	if st == nil || st.Budget <= 0 {
		return 0
	}
	return clamp01(float64(st.TokensUsed) / float64(st.Budget))
}

// budgetObserve folds one cumulative KindUsage reading into the state and fires
// a single overrun alert when the ceiling is crossed mid-run. best-effort: emit
// may be nil; a lost alert never aborts the run.
func budgetObserve(ctx context.Context, emit func(db.Activity), taskID int64, u llm.Usage) {
	st := budgetFrom(ctx)
	if st == nil || st.Budget <= 0 {
		return
	}
	// KindUsage is cumulative for the whole run, not a delta — take it as-is.
	total := int64(u.InputTokens + u.OutputTokens)
	if total > st.TokensUsed {
		st.TokensUsed = total
	}
	if st.TokensUsed >= int64(st.Budget) {
		st.Overrun = true
	}
	if st.Overrun && !st.OverrunAlerted {
		st.OverrunAlerted = true
		log.Printf("[budget] task %d exceeded token budget: %d/%d", taskID, st.TokensUsed, st.Budget)
		if emit != nil {
			emit(db.Activity{Kind: "budget_exceeded",
				Summary: firstLine("Token budget exhausted: " + strconv.FormatInt(st.TokensUsed, 10) + "/" + strconv.Itoa(st.Budget), 200),
				Detail: "This task's token budget of " + strconv.Itoa(st.Budget) + " has been reached/exceeded by the current cumulative usage of " +
					strconv.FormatInt(st.TokensUsed, 10) + "; no new run will be started after this round's wrap-up.",
			})
		}
	}
}

// budgetWrapUp records the ROI row and refreshes the cached rollup. Best-effort:
// errors are logged, never returned — a lost report must not fail the run.
func budgetWrapUp(ctx context.Context, store *db.ExplorationStore, taskID int64, startedAt time.Time, reason harness.TerminalReason) {
	st := budgetFrom(ctx)
	if store == nil || st == nil || st.Budget <= 0 {
		return
	}
	snap, err := store.DB().TaskBudgetState(taskID)
	if err != nil {
		log.Printf("[budget] task %d: wrap-up read failed: %v", taskID, err)
		return
	}
	overrun := st.Overrun || (snap.TokenBudget != nil && snap.TokensUsed >= int64(*snap.TokenBudget))
	if err := store.DB().RecordBudgetReport(taskID, snap.TokenBudget, snap.TokensUsed,
		int64(time.Since(startedAt).Seconds()), snap.Findings, snap.VerifiedFnd, overrun); err != nil {
		log.Printf("[budget] task %d: report write failed: %v", taskID, err)
	}
	log.Printf("[budget] task %d wrap-up: %d tokens / %d findings (%d verified), roi=%.4g, reason=%s",
		taskID, snap.TokensUsed, snap.Findings, snap.VerifiedFnd, roi(snap.TokensUsed, snap.VerifiedFnd), reason)
}

// roi = verified findings per 1k tokens (0 when nothing spent).
func roi(tokens, verified int64) float64 {
	if tokens <= 0 {
		return 0
	}
	return float64(verified) * 1000 / float64(tokens)
}

// budgetGateRefused is the terminal text injected when a run is refused at the
// gate so the trace explains why nothing happened.
const budgetGateRefused = "Task token budget exhausted (per-engagement budget): this run was not started. Raise tasks.token_budget or end the task."

// taskBudget reads the run's budget snapshot via the store's DB handle (already
// injected in Worker.execute as ts). nil store → nil (budget disabled).
func (w *Worker) taskBudget(ts *db.ExplorationStore, taskID int64) (*db.TaskBudgetSnapshot, error) {
	if taskID <= 0 || ts == nil {
		return nil, nil
	}
	return ts.DB().TaskBudgetState(taskID)
}

// budgetCaptureEnv extracts (taskID, emit) from RunInfo so captureRunSession can
// attribute overrun alerts without new plumbing. taskID=0 → observation no-ops.
func budgetCaptureEnv(ctx context.Context, emit func(db.Activity)) (int64, func(db.Activity)) {
	if ri := RunInfoFrom(ctx); ri.TaskID != 0 {
		return ri.TaskID, emit
	}
	return 0, nil
}
