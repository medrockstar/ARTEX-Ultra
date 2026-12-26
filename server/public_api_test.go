package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// newPublicAPITest spins the real HTTP mux (New → Handler) against a temp
// Postgres-backed manager, the same pattern as core_test.go. Returns the
// handler and a JWT-bearing request helper. Skips when PG is unavailable.
func newPublicAPITest(t *testing.T) (http.Handler, func(string, string, any) (int, map[string]any)) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	s := New(context.Background(), m, t.TempDir(), t.TempDir(), t.TempDir())
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	do := func(method, path string, body any) (int, map[string]any) {
		var rd *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		} else {
			rd = bytes.NewReader(nil)
		}
		r := httptest.NewRequest(method, path, rd)
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	return h, do
}

func TestPublicAPIRequiresAuth(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	h := New(context.Background(), m, t.TempDir(), t.TempDir(), t.TempDir()).Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/tasks", nil))
	if rec.Code != 401 {
		t.Fatalf("unauthenticated /api/v1/tasks: got %d, want 401", rec.Code)
	}
}

func TestPublicAPITaskLifecycle(t *testing.T) {
	_, do := newPublicAPITest(t)

	// list starts empty
	code, out := do("GET", "/api/v1/tasks", nil)
	if code != 200 {
		t.Fatalf("list tasks: %d %v", code, out)
	}

	// create → 201 (same DTO as the UI POST /api/tasks)
	code, out = do("POST", "/api/v1/tasks", map[string]string{"description": "v1 smoke", "goal": "demo"})
	if code != 201 {
		t.Fatalf("create task: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatalf("missing id: %v", out)
	}

	// get by id
	code, out = do("GET", "/api/v1/tasks/"+id, nil)
	if code != 200 || out["id"] != id {
		t.Fatalf("get task: %d %v", code, out)
	}

	// pause + resume (409 if terminal/not-started is fine — lifecycle races)
	code, _ = do("POST", "/api/v1/tasks/"+id+"/pause", nil)
	if code != 200 && code != 409 {
		t.Fatalf("pause: %d", code)
	}
	code, _ = do("POST", "/api/v1/tasks/"+id+"/resume", nil)
	if code != 200 && code != 409 {
		t.Fatalf("resume: %d", code)
	}

	// 404 for unknown task
	if code, _ := do("GET", "/api/v1/tasks/nonexistent", nil); code != 404 {
		t.Fatalf("unknown task: got %d, want 404", code)
	}

	// assets + findings lists respond
	if code, _ := do("GET", "/api/v1/assets?type=root_domain", nil); code != 200 {
		t.Fatalf("assets: %d", code)
	}
	if code, _ := do("GET", "/api/v1/findings?task="+id, nil); code != 200 {
		t.Fatalf("findings: %d", code)
	}
}

func TestPublicAPIStatsAndAudit(t *testing.T) {
	_, do := newPublicAPITest(t)
	code, out := do("GET", "/api/v1/stats", nil)
	if code != 200 || out["engine_mode"] == nil {
		t.Fatalf("stats: %d %v", code, out)
	}
	code, out = do("GET", "/api/v1/audit", nil)
	if code != 200 || out["entries"] == nil {
		t.Fatalf("audit: %d %v", code, out)
	}
	// security events (SIEM feed) shape
	code, out = do("GET", "/api/v1/security/events?limit=10", nil)
	if code != 200 || out["events"] == nil {
		t.Fatalf("security events: %d %v", code, out)
	}
}

func TestPublicAPIPermissionGate(t *testing.T) {
	// RBAC is enforced route-wide by requirePermission; assert the /api/v1 paths
	// map to the same capability model as their /api/* counterparts: a viewer
	// (read-only) cannot create tasks, an operator can.
	viewer := authIdentity{Username: "viewer1", Role: "viewer"}
	create := httptest.NewRequest("POST", "/api/v1/tasks", nil)
	if authorize(create, viewer) {
		t.Fatal("viewer must not create tasks")
	}
	list := httptest.NewRequest("GET", "/api/v1/tasks", nil)
	if !authorize(list, viewer) {
		t.Fatal("viewer must be able to list tasks")
	}
	operator := authIdentity{Username: "op1", Role: "operator"}
	if !authorize(create, operator) {
		t.Fatal("operator must be able to create tasks")
	}
	// pause/resume are mutating: viewer denied, operator allowed.
	pause := httptest.NewRequest("POST", "/api/v1/tasks/1/pause", nil)
	if authorize(pause, viewer) || !authorize(pause, operator) {
		t.Fatal("task control permission mapping is wrong")
	}
}
