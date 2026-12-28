package server

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGetRoadmapStates(t *testing.T) {
	dir := t.TempDir()

	// Disabled: no directory configured → 404, no leak of the local path.
	rr := httptest.NewRecorder()
	(&Server{}).getRoadmap(rr, httptest.NewRequest("GET", "/api/system/roadmap", nil))
	if rr.Code != 404 {
		t.Fatalf("disabled: code = %d, want 404", rr.Code)
	}

	// Missing file inside a configured dir → same 404, not a 500.
	rr = httptest.NewRecorder()
	(&Server{roadmap: roadmapState{dir: dir}}).getRoadmap(rr, httptest.NewRequest("GET", "/api/system/roadmap", nil))
	if rr.Code != 404 {
		t.Fatalf("missing: code = %d, want 404", rr.Code)
	}

	// A document without the marker is refused so -docs cannot read arbitrary files.
	if err := os.WriteFile(filepath.Join(dir, "ROADMAP-BACKLOG.md"), []byte("# Notes\nsecret"), 0o600); err != nil {
		t.Fatal(err)
	}
	rr = httptest.NewRecorder()
	(&Server{roadmap: roadmapState{dir: dir}}).getRoadmap(rr, httptest.NewRequest("GET", "/api/system/roadmap", nil))
	if rr.Code != 500 {
		t.Fatalf("markerless: code = %d, want 500", rr.Code)
	}

	// Happy path: the markdown is returned verbatim with a modification stamp.
	body := "# ROADMAP-BACKLOG\n\n## #16 anglicization\n- done\n"
	if err := os.WriteFile(filepath.Join(dir, "ROADMAP-BACKLOG.md"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	rr = httptest.NewRecorder()
	(&Server{roadmap: roadmapState{dir: dir}}).getRoadmap(rr, httptest.NewRequest("GET", "/api/system/roadmap", nil))
	if rr.Code != 200 {
		t.Fatalf("ok: code = %d, want 200", rr.Code)
	}
	var got struct {
		Markdown  string `json:"markdown"`
		Modified  string `json:"modified"`
		Available bool   `json:"available"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(got.Markdown) != strings.TrimSpace(body) {
		t.Fatalf("markdown mismatch: %q", got.Markdown)
	}
	if !got.Available || got.Modified == "" {
		t.Fatalf("metadata missing: %+v", got)
	}
}
