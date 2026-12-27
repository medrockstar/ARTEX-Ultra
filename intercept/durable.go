// durable.go implements the durable approval memory for the AiSOC-style
// approval pause. Two guarantees:
//
//  1. Sweep: a pending approval row left behind by a crashed/restarted process
//     (its waiter lived only in memory) is resolved to "denied" at startup, so
//     the approvals page never shows ghost requests that no worker will ever
//     resume.
//
//  2. Recall: an approval decision on an *identical* call (same task, tool,
//     canonical input) is remembered in the DB for a bounded window. A worker
//     that repeats the same call after a restart does not re-block the queue —
//     the earlier human decision still applies. A denial is remembered the
//     same way, so the agent gets a fast "already refused" instead of another
//     approval round-trip.
package intercept

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"time"
)

// approvalRecallWindow is how long a recorded allow/deny stays effective for
// an identical call. Long enough to span a restart cycle, short enough that a
// stale "allow" cannot silently cover a changed command.
const approvalRecallWindow = 24 * time.Hour

// CanonicalInput returns the canonical JSON form of a tool-call input: keys
// sorted, whitespace removed. Two semantically identical calls canonicalize to
// the same bytes, so DB recall matches them byte-for-byte ($3::jsonb equality).
// Input that is not valid JSON (defensive; tool inputs are JSON) is hashed as
// the empty object so it can never collide with a real call.
func CanonicalInput(raw []byte) []byte {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return []byte(`{}`)
	}
	var buf bytes.Buffer
	canonicalJSON(&buf, v)
	return buf.Bytes()
}

// canonicalJSON writes v in sorted-key, compact form. Objects recurse; arrays
// keep order (array order is semantic in tool inputs).
func canonicalJSON(buf *bytes.Buffer, v any) {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for idx, k := range keys {
			if idx > 0 {
				buf.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			buf.Write(kb)
			buf.WriteByte(':')
			canonicalJSON(buf, t[k])
		}
		buf.WriteByte('}')
	case []any:
		buf.WriteByte('[')
		for idx, item := range t {
			if idx > 0 {
				buf.WriteByte(',')
			}
			canonicalJSON(buf, item)
		}
		buf.WriteByte(']')
	default:
		b, _ := json.Marshal(v)
		buf.Write(b)
	}
}

// ApprovalFingerprint is the stable identity of one tool call for recall.
type ApprovalFingerprint struct {
	TaskID  string
	Tool    string
	Canonical []byte
}

// Fingerprint builds the fingerprint from the guard's task context and the
// raw input. Conversation-less background tasks (taskID set) and chat sessions
// (convID set, taskID empty) both get a stable identity; chat sessions recall
// per-conversation via convID in the taskID slot to avoid cross-contamination.
func (i *Interceptor) Fingerprint(convID int64, taskID, toolName string, input []byte) ApprovalFingerprint {
	id := taskID
	if id == "" && convID != 0 {
		id = fmt.Sprintf("conv:%d", convID)
	}
	return ApprovalFingerprint{TaskID: id, Tool: toolName, Canonical: CanonicalInput(input)}
}

// RecallApproval reports whether this exact call already carries a fresh
// decision. allowed=true → replay the stored approval; allowed=false → replay
// the stored refusal. ok=false → no memory (the normal ask path runs).
func (i *Interceptor) RecallApproval(f ApprovalFingerprint) (allowed, ok bool) {
	if f.TaskID == "" || len(f.Canonical) == 0 {
		return false, false
	}
	allowed, err := i.db.RecallInterceptDecision(f.TaskID, f.Tool, f.Canonical, approvalRecallWindow)
	if err != nil {
		// DB trouble must not silently approve anything: fall through to ask.
		log.Printf("[intercept] approval recall failed: %v", err)
		return false, false
	}
	return allowed, true
}

// SweepStalePending resolves every still-'pending' approval row left over from
// a previous process. Called once at server startup: a pending row can only
// have a live waiter in the process that created it (pendingManager holds the
// channel in memory), so on startup any leftover row is a zombie. Returns the
// number of rows resolved.
func (i *Interceptor) SweepStalePending() (int64, error) {
	if i == nil || i.db == nil {
		return 0, nil
	}
	n, err := i.db.DenyStalePendingIntercepts()
	if err != nil {
		return 0, err
	}
	if n > 0 {
		log.Printf("[intercept] startup sweep: auto-denied %d stale pending approval(s) from a previous run", n)
	}
	return n, nil
}
