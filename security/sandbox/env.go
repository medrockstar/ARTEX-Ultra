package sandbox

import "strings"

// scrubEnviron removes secret-bearing variables from the operator environment
// before it is handed to an agent-controlled command. A pentest agent reads
// hostile target output, so leaking the operator's LLM keys or database password
// into a command's environment lets a target reach operator-level access
// (CaféSecurity/NebuSec, Dec 2026). Variables the caller sets explicitly (req.Env)
// are intentional and appended by the caller after this filter, so they are kept.
func scrubEnviron(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		name := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			name = kv[:i]
		}
		if isSecretEnvName(name) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func isSecretEnvName(name string) bool {
	u := strings.ToUpper(name)
	for _, p := range []string{"OPENAI_", "ANTHROPIC_", "ARTEX_"} {
		if strings.HasPrefix(u, p) {
			return true
		}
	}
	for _, s := range []string{"SECRET", "TOKEN", "PASSWORD", "PASSWD", "API_KEY", "APIKEY", "DSN", "CREDENTIAL", "PRIVATE_KEY"} {
		if strings.Contains(u, s) {
			return true
		}
	}
	return false
}
