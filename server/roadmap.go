package server

import (
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// roadmapMarker is the header line a roadmap document must start with. The
// handler only serves files that carry it so -docs pointing at an arbitrary
// directory cannot turn into a generic file read.
const roadmapMarker = "ROADMAP"

// roadmapMaxBytes caps a served document. The backlog is a few hundred KB at
// most; anything larger is a mistake or an attempt to exhaust memory.
const roadmapMaxBytes = 4 << 20

// roadmapDir is the directory holding the roadmap document. Empty disables the
// endpoint, which is the default for images that ship without the file.
type roadmapState struct {
	mu  sync.RWMutex
	dir string
}

// SetRoadmapDir points the roadmap endpoint at dir. An empty string disables it.
func (s *Server) SetRoadmapDir(dir string) {
	s.roadmap.mu.Lock()
	s.roadmap.dir = dir
	s.roadmap.mu.Unlock()
}

func (s *Server) roadmapDirectory() string {
	s.roadmap.mu.RLock()
	defer s.roadmap.mu.RUnlock()
	return s.roadmap.dir
}

// getRoadmap returns the backlog document as markdown. The file is read on each
// request so editing it and reloading the page is enough to see the change; the
// document is small and the endpoint is operator-only.
func (s *Server) getRoadmap(w http.ResponseWriter, r *http.Request) {
	dir := s.roadmapDirectory()
	if dir == "" {
		writeErr(w, 404, "roadmap not available in this build")
		return
	}
	path := filepath.Join(dir, "ROADMAP-BACKLOG.md")
	raw, err := readRoadmapFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			writeErr(w, 404, "roadmap not available in this build")
			return
		}
		writeErr(w, 500, "roadmap unreadable: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"markdown":  string(raw),
		"modified":  roadmapModTime(path),
		"available": true,
	})
}

func readRoadmapFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > roadmapMaxBytes {
		return nil, errors.New("roadmap file too large")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	// Require the marker in the first 64 bytes so a symlink or a mis-typed
	// -docs value cannot leak an unrelated file through the API.
	head := raw
	if len(head) > 64 {
		head = head[:64]
	}
	if !containsBytes(head, []byte(roadmapMarker)) {
		return nil, errors.New("not a roadmap document")
	}
	return raw, nil
}

func containsBytes(haystack, needle []byte) bool {
	if len(needle) == 0 || len(needle) > len(haystack) {
		return false
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		match := true
		for j := range needle {
			if haystack[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func roadmapModTime(path string) string {
	if info, err := os.Stat(path); err == nil {
		return info.ModTime().UTC().Format(time.RFC3339)
	}
	return ""
}
