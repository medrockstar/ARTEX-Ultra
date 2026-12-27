package server

import (
	"context"
	"log"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/security/sandbox"
	"github.com/Autumn-27/artex/security/scope"
)

// wireEgressScope connects the egress-scope RoE enforcement to the server:
// sandbox host-mode Bash calls consult the scope manager, and task runs supply
// their task id from agent.RunInfo. Non-task runs (chat, global agent) pass
// taskID=0, which the manager treats as unattributed and allows.
func (s *Server) wireEgressScope() {
	scope.Default().SetLLMEndpoint(s.llmHost())
	sandbox.ScopeCheck = scope.Default().Check
	sandbox.ScopeTaskID = func(ctx context.Context) int64 {
		return agent.RunInfoFrom(ctx).TaskID
	}
}

// refreshTaskScope recomputes and installs the task's egress allow-set from its
// registered assets (HostsByTask) plus the LLM endpoint exception. Called at
// task start; best-effort — a lookup failure only means the (deny-by-default)
// empty scope stays in force.
func (s *Server) refreshTaskScope(t *Task) {
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	m := scope.Default()
	m.SetLLMEndpoint(s.llmHost())
	targets := []string{}
	if as := s.m.Assets(); as != nil {
		if hosts, err := as.HostsByTask(taskID); err == nil {
			targets = hosts
		} else {
			log.Printf("[scope] task %s: asset host lookup failed, scope stays deny-by-default: %v", t.ID, err)
		}
	}
	m.SetTaskScope(taskID, targets)
}

// refreshAllTaskScopes is called at startup so resumed tasks are scoped before
// their first tool call of the process lifetime.
func (s *Server) refreshAllTaskScopes() {
	for _, t := range s.m.List() {
		s.refreshTaskScope(t)
	}
}
