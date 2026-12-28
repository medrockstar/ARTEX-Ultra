package agent

import (
	"context"
	"errors"
	"fmt"
)

// AbortCause names why an agent run's context was cancelled. Every cancellation
// site should attach one so the activity trace can report the real initiator.
type AbortCause struct {
	Code  string
	Short string
	Text  string
}

func (c *AbortCause) Error() string { return c.Text }

func cause(code, short, text string) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: text}
}

// Causef builds a cause that includes runtime-specific detail.
func Causef(code, short, format string, args ...any) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: fmt.Sprintf(format, args...)}
}

var (
	// Task-level execution context.
	AbortPausedByUser = cause("paused_by_user", "Task paused by the user",
		"Task paused via the task control API (POST /api/tasks/{id}/control, action=pause). This Planner/Worker run was actively cancelled; in-flight intents go back to the frontier(open) and will be re-claimed and re-executed from scratch after the task resumes")
	AbortPausedByOrchestrator = cause("paused_by_orchestrator", "Orchestrator agent paused the task",
		"An orchestrating agent called the pause_task tool to pause this task. This Planner/Worker run was actively cancelled; in-flight intents go back to the frontier(open) and will be re-executed after the task resumes")
	AbortTaskDeleted = cause("task_deleted", "Task deleted",
		"The task is being deleted (DELETE /api/tasks/{id}); the deletion barrier cancelled this task's running Planner, Worker, and main Agent. This run's results will no longer be used")
	AbortPausedOnReload = cause("paused_on_reload", "Backend restored the task's paused state",
		"On startup the backend restored the task's paused state from the persisted database record. This run was cancelled; normally there is no running agent during the restore phase")
	AbortGoalMet = cause("goal_met", "Planner marked the task goal as met",
		"The planner determined the task goal has been met and marked the task done, then cancelled still-running Workers; those intents are marked stopped, not failed")
	AbortSettleDrainTimeout = cause("settle_drain_timeout", "The task timeout's drain wait expired",
		"After the task reached its timeout, the engine waited for running Workers to shut down gracefully, but even the 90-second drain grace was not enough, so a hard cancel was performed; intents are marked exhausted. Facts and assets already written during the settle phase are preserved")

	// Per-work context.
	AbortKilledByPlanner = cause("killed_by_planner", "The planner terminated this intent",
		"The planner actively terminated this intent via kill_work, usually meaning the direction has gone off track or has no further value; the intent is marked stopped and will not be automatically re-claimed")
	AbortWorkPausedByUser = cause("work_paused_by_user", "The user paused this Worker intent",
		"The user paused a running Worker. This call was cancelled and the intent is marked paused; already-recorded intents, facts, findings, and activity records are all preserved, and it will be re-executed from scratch after the task resumes")
	AbortWorkCancelledByUser = cause("work_cancelled_by_user", "The user deleted this Worker intent",
		"The user deleted a running Worker. This call was cancelled; after the Worker exits its write region, the server processes the intent according to the user's chosen deletion mode — a soft delete only marks it deleted and preserves all outputs, while a hard delete cascades removal of the intent and any downstream nodes supported solely by it")
	AbortWorkFinished = cause("work_finished", "Worker finished normally and detached",
		"The Worker finished normally and the engine released its context resources in detachWork. This is not an interruption; if it appears in an interruption message, the cancel and the shutdown event raced each other")
	AbortPausedRaceGuard = cause("paused_race_guard", "New runs rejected during task pause",
		"While the task is paused, the engine refuses to issue new execution contexts to prevent a claim/pause race from letting Workers keep starting; already-claimed intents go back to the frontier")

	// Main Agent and standalone conversation contexts.
	AbortChatStoppedByUser = cause("chat_stopped_by_user", "The user stopped this chat turn",
		"The user clicked stop, actively aborting this main Agent or session Agent run. Activity records already produced are preserved, and the next message can still be sent")
	AbortChatPausedWithTask = cause("chat_paused_with_task", "Task pause also aborted the chat",
		"When the user paused the task, the running main Agent chat was cancelled in sync. Activity records already produced are preserved; after the task resumes this turn's messages will not be replayed automatically")
	AbortChatTurnFinished = cause("chat_turn_finished", "This chat turn finished and detached",
		"This chat turn finished normally and the server is releasing the turn's context resources. This is not an interruption; if it appears in an interruption message, the cancel and the shutdown event raced each other")

	// Process-level and per-run hard backstop.
	AbortShutdown = cause("shutdown", "Backend process is shutting down",
		"The backend process received SIGINT or SIGTERM and is restarting, updating, or shutting down. All running Agents are cancelled; after restart, leftover running intents are reset to open and re-executed")
	AbortRunHardTimeout = cause("run_hard_timeout", "The per-run hard-timeout fired",
		"A run exceeded its soft wall-clock budget plus extra grace, meaning a model request or some tool went unanswered for too long and the normal turn-boundary shutdown could not run. Check the last unanswered tool call before the interruption first")
)

// AbortReason resolves the named cause attached to a cancelled run context.
func AbortReason(ctx context.Context) (code, short, text string, ok bool) {
	c := context.Cause(ctx)
	if c == nil {
		return "", "", "", false
	}
	var ac *AbortCause
	if errors.As(c, &ac) {
		return ac.Code, ac.Short, ac.Text, true
	}
	switch {
	case errors.Is(c, context.DeadlineExceeded):
		return "deadline_exceeded", "Upstream context reached its deadline",
			"The upstream context reached its deadline, but the setter did not attach a named cause via WithTimeoutCause: " + c.Error(), true
	case errors.Is(c, context.Canceled):
		return "canceled_no_cause", "Canceller attached no named cause",
			"The upstream context was cancelled, but the canceller did not attach a named cause via context.WithCancelCause; register the cause in agent/cancelcause.go and wire it into that cancellation site", true
	default:
		return "other", firstLine(c.Error(), 80), c.Error(), true
	}
}
