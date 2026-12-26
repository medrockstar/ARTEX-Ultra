package server

// GET /api/cockpit/{taskID} — realtime cockpit dashboard payload for a single
// attack task: lifecycle status, goal completion, findings, linked-asset count
// and the last useful audit events. All read-only; each field group queries the
// DB independently so a partial failure degrades to empty arrays, never a 500.

import (
	"net/http"
	"time"
)

// registerCockpitRoutes is called from Handler() (server.go) — one-line insertion
// documented in the commit message.
func (s *Server) registerCockpitRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/cockpit/{taskID}", s.cockpitGet)
}

type cockpitGoal struct {
	Title string `json:"title"`
	Met   bool   `json:"met"`
}

type cockpitFinding struct {
	ID        int64  `json:"id"`
	VulnClass string `json:"vulnclass"`
	Name      string `json:"name"`
	Severity  string `json:"severity"`
	Status    string `json:"status"`
	// verified | unverified | disputed — derived from verified_at / disputed_at.
	Verified string `json:"verified"`
}

type cockpitEvent struct {
	ID        int64     `json:"id"`
	Worker    string    `json:"worker"`
	Kind      string    `json:"kind"`
	Tool      string    `json:"tool"`
	Summary   string    `json:"summary"`
	IsError   bool      `json:"is_error"`
	CreatedAt time.Time `json:"created_at"`
}

type cockpitTimelinePoint struct {
	CreatedAt time.Time `json:"created_at"`
	Text      string    `json:"text"`
	Worker    string    `json:"worker"`
	IsError   bool      `json:"is_error"`
}

type cockpitResponse struct {
	TaskStatus   string                 `json:"task_status"`
	ElapsedSec   int64                  `json:"elapsed_seconds"`
	Goals        []cockpitGoal          `json:"goals"`
	Findings     []cockpitFinding       `json:"findings"`
	AssetsCount  int64                  `json:"assets_count"`
	RecentEvents []cockpitEvent         `json:"recent_events"`
	Timeline     []cockpitTimelinePoint `json:"timeline"`
}

// cockpitGet serves the whole cockpit state for one task in a single response so
// the UI can poll at a 3s cadence without N round-trips.
func (s *Server) cockpitGet(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "taskID")
	if !ok {
		writeErr(w, 400, "task id required")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	out := cockpitResponse{
		Goals:        []cockpitGoal{},
		Findings:     []cockpitFinding{},
		RecentEvents: []cockpitEvent{},
		Timeline:     []cockpitTimelinePoint{},
	}

	// 1) task row: status + elapsed window (first_run → completed_at or now).
	var tName, tStatus string
	var tFirst, tDone time.Time
	err := pg.QueryRow(`SELECT name, status, COALESCE(first_run_at, created_at), completed_at
		FROM tasks WHERE id=$1`, taskID).
		Scan(&tName, &tStatus, &tFirst, &tDone)
	if err != nil {
		writeErr(w, 404, "task not found")
		return
	}
	_ = tName // task display name already comes from GET /api/tasks/{id}; cockpit only needs status
	out.TaskStatus = tStatus
	end := time.Now()
	if !tDone.IsZero() {
		end = tDone
	}
	out.ElapsedSec = int64(end.Sub(tFirst).Seconds())
	if out.ElapsedSec < 0 {
		out.ElapsedSec = 0
	}

	// 2) goals — kind='goal' nodes; payload->>'text' is the human title.
	goals, err := s.cockpitGoals(taskID)
	if err == nil {
		out.Goals = goals
	}

	// 3) findings — verified/unverified/disputed from the verification timestamps.
	frows, err := pg.Query(`SELECT id, vulnclass, name, severity, status,
			(verified_at IS NOT NULL), (disputed_at IS NOT NULL)
		FROM findings WHERE task_id=$1 ORDER BY id DESC LIMIT 50`, taskID)
	if err == nil {
		defer frows.Close()
		for frows.Next() {
			var f cockpitFinding
			var verified, disputed bool
			if err := frows.Scan(&f.ID, &f.VulnClass, &f.Name, &f.Severity, &f.Status, &verified, &disputed); err == nil {
				switch {
				case disputed:
					f.Verified = "disputed"
				case verified:
					f.Verified = "verified"
				default:
					f.Verified = "unverified"
				}
				out.Findings = append(out.Findings, f)
			}
		}
	}

	// 4) linked assets.
	_ = pg.QueryRow(`SELECT COUNT(*) FROM task_asset_links WHERE task_id=$1`, taskID).Scan(&out.AssetsCount)

	// 5) last 20 useful audit events (summary-bearing, tool_result noise dropped).
	evs, err := s.cockpitEvents(taskID)
	if err == nil {
		out.RecentEvents = evs
		for _, e := range evs {
			out.Timeline = append(out.Timeline, cockpitTimelinePoint{
				CreatedAt: e.CreatedAt, Text: e.Summary, Worker: e.Worker, IsError: e.IsError,
			})
		}
	}

	writeJSON(w, 200, out)
}

// cockpitGoals lists goal nodes of the task's exploration with their met state.
func (s *Server) cockpitGoals(taskID int64) ([]cockpitGoal, error) {
	pg := s.pg(nil)
	if pg == nil {
		return []cockpitGoal{}, nil
	}
	rows, err := pg.Query(`SELECT COALESCE(NULLIF(payload->>'text',''),'(untitled goal)'), (state='met')
		FROM exploration_nodes WHERE exploration_id=(SELECT exploration_id FROM tasks WHERE id=$1) AND kind='goal'
		ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []cockpitGoal{}
	for rows.Next() {
		var g cockpitGoal
		if err := rows.Scan(&g.Title, &g.Met); err == nil {
			out = append(out, g)
		}
	}
	return out, rows.Err()
}

// cockpitEvents queries the activity table (audit trail) for the task's
// exploration, skipping empty summaries and tool_result echoes.
func (s *Server) cockpitEvents(taskID int64) ([]cockpitEvent, error) {
	pg := s.pg(nil)
	if pg == nil {
		return nil, nil
	}
	rows, err := pg.Query(`SELECT id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''),
			COALESCE(summary,''), is_error, created_at
		FROM activity
		WHERE exploration_id=(SELECT exploration_id FROM tasks WHERE id=$1)
		  AND COALESCE(summary,'') <> '' AND kind <> 'tool_result'
		ORDER BY id DESC LIMIT 20`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []cockpitEvent{}
	for rows.Next() {
		var e cockpitEvent
		if err := rows.Scan(&e.ID, &e.Worker, &e.Kind, &e.Tool, &e.Summary, &e.IsError, &e.CreatedAt); err == nil {
			out = append(out, e)
		}
	}
	return out, rows.Err()
}
