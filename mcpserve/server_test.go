package mcpserve

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

type stubBackend struct {
	lastPath string
	status   int
	body     string
}

func (s *stubBackend) Get(_ context.Context, path string) (int, []byte, error) {
	s.lastPath = path
	st := s.status
	if st == 0 {
		st = 200
	}
	return st, []byte(s.body), nil
}

func req(t *testing.T, method string, params any, id int) *rpcRequest {
	t.Helper()
	var raw json.RawMessage
	if params != nil {
		b, _ := json.Marshal(params)
		raw = b
	}
	return &rpcRequest{JSONRPC: "2.0", ID: json.RawMessage([]byte(itoa(id))), Method: method, Params: raw}
}

func itoa(i int) string { return string(rune('0' + i)) } // ids 0..9 are enough here

func TestInitializeAndToolsList(t *testing.T) {
	s := New("artex", "test", &stubBackend{})
	r := s.handle(context.Background(), req(t, "initialize", nil, 1))
	if r == nil || r.Error != nil {
		t.Fatalf("initialize failed: %+v", r)
	}
	r = s.handle(context.Background(), req(t, "tools/list", nil, 2))
	if r == nil || r.Error != nil {
		t.Fatalf("tools/list failed: %+v", r)
	}
	tools := r.Result.(map[string]any)["tools"].([]map[string]any)
	if len(tools) != len(SafeTools) {
		t.Fatalf("expected %d tools, got %d", len(SafeTools), len(tools))
	}
}

func TestNotificationNoReply(t *testing.T) {
	s := New("artex", "test", &stubBackend{})
	n := &rpcRequest{JSONRPC: "2.0", Method: "notifications/initialized"}
	if r := s.handle(context.Background(), n); r != nil {
		t.Errorf("notification must not get a reply, got %+v", r)
	}
}

func TestCallToolForwardsGet(t *testing.T) {
	be := &stubBackend{body: `{"ok":true}`}
	s := New("artex", "test", be)
	r := s.handle(context.Background(), req(t, "tools/call", map[string]any{
		"name": "get_finding", "arguments": map[string]any{"id": "42"},
	}, 3))
	if r == nil || r.Error != nil {
		t.Fatalf("call failed: %+v", r)
	}
	if be.lastPath != "/api/v1/findings/42" {
		t.Errorf("wrong path forwarded: %q", be.lastPath)
	}
	res := r.Result.(map[string]any)
	if res["isError"].(bool) {
		t.Errorf("unexpected isError: %+v", res)
	}
}

func TestCallToolQueryParams(t *testing.T) {
	be := &stubBackend{body: "[]"}
	s := New("artex", "test", be)
	s.handle(context.Background(), req(t, "tools/call", map[string]any{
		"name": "list_findings", "arguments": map[string]any{"task": "7"},
	}, 4))
	if be.lastPath != "/api/v1/findings?task=7" {
		t.Errorf("query not forwarded: %q", be.lastPath)
	}
}

func TestUnknownToolRejected(t *testing.T) {
	s := New("artex", "test", &stubBackend{})
	// A mutating-sounding name is simply not in the whitelist => error, no call.
	r := s.handle(context.Background(), req(t, "tools/call", map[string]any{
		"name": "delete_task", "arguments": map[string]any{"id": "1"},
	}, 5))
	if r == nil || r.Error == nil {
		t.Fatalf("unknown tool must error, got %+v", r)
	}
}

func TestMissingIDRejected(t *testing.T) {
	s := New("artex", "test", &stubBackend{})
	r := s.handle(context.Background(), req(t, "tools/call", map[string]any{
		"name": "get_task", "arguments": map[string]any{},
	}, 6))
	if r == nil || r.Error == nil {
		t.Fatalf("missing id must error, got %+v", r)
	}
}

func TestEveryToolIsGetOnly(t *testing.T) {
	// Guardrail: the whole v1 surface must be read-only. buildPath can only ever
	// yield a /api/v1 GET path; assert no tool name implies a write.
	for _, tl := range SafeTools {
		for _, bad := range []string{"create", "delete", "update", "pause", "resume", "retest", "post"} {
			if strings.Contains(tl.Name, bad) {
				t.Errorf("tool %q looks mutating; v1 must stay read-only", tl.Name)
			}
		}
	}
}
