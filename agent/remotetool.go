package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/security/remoteexec"
	"github.com/Autumn-27/artex/security/sandbox"
	"github.com/Autumn-27/artex/security/scope"
	actool "github.com/Autumn-27/norma/tool"
)

// ExecutorStore is the slice of *db.DB the remote_exec tool needs. Same
// pattern as XPStore: kept as an interface so tests can stub it and the
// catalog-seed shell ToolSet stays safe with nil.
type ExecutorStore interface {
	RemoteExecutors() ([]*db.RemoteExecutor, error)
	GetRemoteExecutor(id int64) (*db.RemoteExecutor, error)
	OpenRemoteExecutorAuth(stored string) (string, error)
}

// SetExecutorStore wires the remote-executor registry (nil = remote_exec
// reports unavailable).
func (t *ToolSet) SetExecutorStore(s ExecutorStore) { t.exec = s }

// remoteExec builds the remote_exec tool: run a command on a configured SSH
// attack box (Kali/Parrot/...) instead of the local host. This is how the
// agent drives dedicated pentest machines with their full tool arsenal
// (nmap, sqlmap, metasploit, hydra…) while evidence still lands in the task
// graph through normal tool-result wrapping.
//
// RoE note: egress scope applies to the command TEXT exactly like the local
// Bash boundary — best-effort extraction of destination hosts. Commands whose
// destinations are computed remotely (env indirection, DNS resolution on the
// box) are not visible from here by design; the executor host itself is
// trusted infrastructure configured by the operator.
func (t *ToolSet) remoteExec() actool.CoreTool {
	return writeTool("remote_exec",
		"Execute commands on a remote attack machine (SSH executor such as Kali/Parrot), to invoke the full attack toolchain (nmap/sqlmap/metasploit/hydra etc.) that only exists on the attack machine. executor=executor name, command=shell command to run, timeout_ms optional (default 120 s, cap 600 s). The command text is likewise bound by the RoE outbound scope.",
		obj(map[string]any{
			"executor":   str("SSH executor name (the attack machine configured by the operator in settings)"),
			"command":    str("shell command to execute on the attack machine"),
			"timeout_ms": intp("optional, timeout in milliseconds, default 120000, cap 600000"),
		},
			"executor", "command"),
		func(ctx context.Context, args json.RawMessage) (actool.Result, error) {
			if t.exec == nil {
				return actool.Errorf("remote_exec unavailable: no remote executor registry configured. Add an SSH attack machine in settings first."), nil
			}
			var in struct {
				Executor  string `json:"executor"`
				Command   string `json:"command"`
				TimeoutMS int    `json:"timeout_ms"`
			}
			if err := json.Unmarshal(args, &in); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			in.Executor = strings.TrimSpace(in.Executor)
			in.Command = strings.TrimSpace(in.Command)
			if in.Executor == "" || in.Command == "" {
				return actool.Errorf("executor and command are required"), nil
			}
			if r := sandbox.DestructiveRefusal(in.Command); r != "" {
				return actool.Errorf(r), nil
			}
			// Resolve by name; include the available names in the error so the
			// model can self-correct without another tool roundtrip.
			execs, err := t.exec.RemoteExecutors()
			if err != nil {
				return actool.Errorf(fmt.Sprintf("list executors: %v", err)), nil
			}
			var chosen *db.RemoteExecutor
			var names []string
			for _, e := range execs {
				names = append(names, e.Name)
				if strings.EqualFold(e.Name, in.Executor) && e.Enabled {
					chosen = e
				}
			}
			if chosen == nil {
				return actool.Errorf(fmt.Sprintf("unknown or disabled executor %q; available: %s", in.Executor, strings.Join(names, ", "))), nil
			}
			// RoE egress check on the command text (same best-effort boundary
			// as the local Bash tool). TaskID resolution reuses the sandbox hook.
			if sandbox.ScopeCheck != nil {
				var taskID int64
				if sandbox.ScopeTaskID != nil {
					taskID = sandbox.ScopeTaskID(ctx)
				}
				for _, host := range scope.ExtractHosts(in.Command) {
					if ok, reason := sandbox.ScopeCheck(taskID, host); !ok {
						return actool.Errorf(fmt.Sprintf("command refused by egress scope rules: %s would leave the task's engagement scope (%s)", host, reason)), nil
					}
				}
			}
			timeout := time.Duration(in.TimeoutMS) * time.Millisecond
			if timeout <= 0 || timeout > 600*time.Second {
				timeout = 120 * time.Second
				if in.TimeoutMS > 600000 {
					timeout = 600 * time.Second
				}
			}
			auth := ""
			if chosen.HasAuth {
				if auth, err = t.exec.OpenRemoteExecutorAuth(chosen.Auth); err != nil {
					return actool.Errorf(fmt.Sprintf("decrypt credential: %v", err)), nil
				}
			}
			keyPath := ""
			if chosen.HasKey {
				if kp, err := t.executorKeyPath(chosen.ID); err == nil {
					keyPath = kp
				}
			}
			client, err := remoteexec.Dial(ctx, chosen.Host, chosen.Port, chosen.Username, auth, keyPath)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("connect to %s: %v", chosen.Name, err)), nil
			}
			defer client.Close()
			out, runErr := client.Run(ctx, in.Command, timeout)
			// Non-zero exit status is part of the command result (like a local
			// shell), only annotate it; infrastructure errors surface as errors.
			if runErr != nil {
				out = strings.TrimSpace(out) + "\n[exit: " + runErr.Error() + "]"
			}
			if strings.TrimSpace(out) == "" {
				out = "(command produced no output)"
			}
			return actool.Text(out), nil
		})
}

// executorKeyPath fetches the stored key path for an executor. Kept separate
// so the ExecutorStore interface stays minimal (list/get/open-secret); the
// concrete *db.DB provides GetRemoteExecutor which already carries KeyPath.
func (t *ToolSet) executorKeyPath(id int64) (string, error) {
	e, err := t.exec.GetRemoteExecutor(id)
	if err != nil {
		return "", err
	}
	if !e.HasKey {
		return "", fmt.Errorf("no key configured")
	}
	// KeyPath lives in the struct after GetRemoteExecutor scan; expose it via
	// a second query-free path: GetRemoteExecutor already loaded it.
	return e.KeyPath, nil
}
