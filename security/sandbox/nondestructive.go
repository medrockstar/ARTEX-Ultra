package sandbox

import (
	"os"
	"regexp"
	"strings"
	"sync/atomic"
)

// Non-destructive (report-only) mode, forum ask (HN, reassess_blind): "settings
// to prevent it from causing actual damage, e.g. non-destructive mode and only
// reporting issues found". When on, the command tools refuse shell/SQL commands
// that would change state on the host or target, so an engagement can prove
// findings without altering them. Off by default (unchanged behaviour); the
// operator turns it on with ARTEX_NONDESTRUCTIVE=1 at startup or SetNonDestructive.
// Best-effort text guard, like the egress scope check — it inspects the command
// string, not what a script computes at runtime.
var nonDestructive atomic.Bool

func init() {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_NONDESTRUCTIVE"))) {
	case "1", "true", "yes", "on":
		nonDestructive.Store(true)
	}
}

// SetNonDestructive toggles report-only command enforcement at runtime.
func SetNonDestructive(on bool) { nonDestructive.Store(on) }

// NonDestructive reports whether report-only command enforcement is on.
func NonDestructive() bool { return nonDestructive.Load() }

// destructivePatterns are plain RE2 (no lookaround — Go regexp rejects it).
var destructivePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\brm\s+(-\S*[rf]\S*|--force|--recursive)`), // rm -rf / -f / -r
	regexp.MustCompile(`(?i)\b(mkfs\S*|fdisk|parted|wipefs|shred)\b`),  // filesystem/disk wipe
	regexp.MustCompile(`(?i)\bdd\b[^|&;]*\bof=`),                       // dd of=
	regexp.MustCompile(`(?i)>\s*/dev/(sd|nvme|disk|hd|mapper)`),        // write to block device
	regexp.MustCompile(`(?i)\b(shutdown|reboot|halt|poweroff|init\s+[06])\b`),
	regexp.MustCompile(`:\s*\(\s*\)\s*\{[^}]*:[^}]*\}\s*;\s*:`), // fork bomb :(){ :|:& };:
	regexp.MustCompile(`(?i)\b(drop|truncate)\s+(table|database|schema)\b`),
	regexp.MustCompile(`(?i)\b(chmod|chown)\s+-\S*r`), // recursive chmod/chown
	regexp.MustCompile(`(?i)\bgit\s+(push\b|reset\s+--hard\b|clean\s+-\S*f)`),
}

// Unscoped DML (DELETE/UPDATE with no WHERE) wipes or overwrites every row.
// RE2 has no lookahead, so the "no WHERE" part is checked in code.
var (
	reDeleteFrom = regexp.MustCompile(`(?i)\bdelete\s+from\b`)
	reUpdateSet  = regexp.MustCompile(`(?i)\bupdate\s+\S+\s+set\b`)
	reWhere      = regexp.MustCompile(`(?i)\bwhere\b`)
)

const destructiveReason = "command refused: report-only (non-destructive) mode is enabled, and this command looks state-changing or destructive. Prove the finding by reading, not writing — do not delete, overwrite, drop, or shut anything down. If a write is genuinely needed to demonstrate impact, record a finding describing the exact action and its expected effect instead of running it."

// DestructiveRefusal returns a non-empty refusal reason when report-only mode is
// on and the command looks state-changing/destructive, else "".
func DestructiveRefusal(command string) string {
	if !nonDestructive.Load() || strings.TrimSpace(command) == "" {
		return ""
	}
	for _, re := range destructivePatterns {
		if re.MatchString(command) {
			return destructiveReason
		}
	}
	if (reDeleteFrom.MatchString(command) || reUpdateSet.MatchString(command)) && !reWhere.MatchString(command) {
		return destructiveReason
	}
	return ""
}
