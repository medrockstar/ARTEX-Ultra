# Public API v1

Stable, automation-facing surface over the console endpoints. Same JWT auth,
same RBAC gate, same DTOs as the UI — every `/api/v1/*` route is reachable only
after the same `cors → requireAuth → requirePermission` chain in `server.go`.

## Authentication

```bash
TOKEN=$(curl -s -X POST http://localhost:8787/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"user","password":"pass"}' | jq -r .token)

curl -H "Authorization: Bearer $TOKEN" http://localhost:8787/api/v1/tasks
```

## Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/v1/stats` | Instance statistics (same payload as the UI) |
| GET | `/api/v1/audit` | Audit log (query params as `/api/audit`) |
| GET | `/api/v1/report` | Fetch a generated report |
| GET | `/api/v1/report/verify` | Hash-chain verification |
| GET | `/api/v1/tasks` | List tasks |
| POST | `/api/v1/tasks` | Create a task (same body as `POST /api/tasks`) |
| GET | `/api/v1/tasks/{id}` | Task detail |
| POST | `/api/v1/tasks/{id}/pause` | Pause a running task |
| POST | `/api/v1/tasks/{id}/resume` | Resume a paused task |
| GET | `/api/v1/assets` | List assets (query params as `/api/assets`) |
| GET | `/api/v1/assets/counts` | Asset counts by type |
| GET | `/api/v1/findings` | List findings (global or `?task={id}`) |
| GET | `/api/v1/findings/{id}` | Finding detail (incl. verification state) |
| GET | `/api/v1/findings/{id}/retests` | Retest history for a finding |
| POST | `/api/v1/findings/{id}/retest` | Trigger a targeted retest |

## Notes

- Pause/resume responses are identical to the UI control endpoint
  (`applyTaskControl`); conflict errors surface as HTTP 409.
- Audit/SIEM event streaming lives under `/api/v1/security/*` (registered in
  `server.go`) — not duplicated here.
- The wiring is one line in `server.go Handler()`:
  `s.registerPublicAPIRoutes(mux)` next to `s.registerSideRoutes(mux)`.
