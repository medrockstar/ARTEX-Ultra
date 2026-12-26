package server

import "net/http"

// Public API v1 — a stable, automation-facing surface over the console
// endpoints. Everything the UI can do is callable by API, with the same JWT
// auth, the same RBAC gate and the same DTOs (see server.go Handler: the mux
// is wrapped in cors → requireAuth → requirePermission before these routes
// are reachable).
//
// Wiring: server.go Handler() must call s.registerPublicAPIRoutes(mux) next
// to s.registerSideRoutes(mux) — see docs/api/README.md for the one-line
// insertion.
func (s *Server) registerPublicAPIRoutes(mux *http.ServeMux) {
	// stats / audit / report (read-only)
	mux.HandleFunc("GET /api/v1/stats", s.stats)
	mux.HandleFunc("GET /api/v1/audit", s.getAudit)
	mux.HandleFunc("GET /api/v1/report", s.getReport)
	mux.HandleFunc("GET /api/v1/report/verify", s.secVerifyChain)

	// tasks — list, create, get, pause, resume
	mux.HandleFunc("GET /api/v1/tasks", s.listTasks)
	mux.HandleFunc("POST /api/v1/tasks", s.createTask)
	mux.HandleFunc("GET /api/v1/tasks/{id}", s.getTask)
	mux.HandleFunc("POST /api/v1/tasks/{id}/pause", s.pauseTaskV1)
	mux.HandleFunc("POST /api/v1/tasks/{id}/resume", s.resumeTaskV1)

	// assets — list, counts
	mux.HandleFunc("GET /api/v1/assets", s.listAssets)
	mux.HandleFunc("GET /api/v1/assets/counts", s.assetCounts)

	// findings — list (global or ?task=), detail, trigger a retest
	mux.HandleFunc("GET /api/v1/findings", s.findings)
	mux.HandleFunc("GET /api/v1/findings/{id}", s.getFinding)
	mux.HandleFunc("GET /api/v1/findings/{id}/retests", s.listFindingRetests)
	mux.HandleFunc("POST /api/v1/findings/{id}/retest", s.startFindingRetest)

	// audit event stream (SIEM/SOAR): already registered on /api/v1/security/* in
	// server.go (events, export, verify, health) — do not duplicate here.
}

// pauseTaskV1 / resumeTaskV1 delegate to the same applyTaskControl the UI
// control endpoint uses; responses are identical taskControlResult payloads.
func (s *Server) pauseTaskV1(w http.ResponseWriter, r *http.Request) { s.controlTaskV1(w, r, "pause") }

func (s *Server) resumeTaskV1(w http.ResponseWriter, r *http.Request) { s.controlTaskV1(w, r, "resume") }

func (s *Server) controlTaskV1(w http.ResponseWriter, r *http.Request, action string) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	result, err := s.applyTaskControl(t, action)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, result)
}
