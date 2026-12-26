# ARTEX — Ticketing integrations (Jira / Linear / GitHub Issues)

Export ARTEX findings as tickets and keep their status in sync. The mapping
`ticket-map.json` guarantees dedup: re-runs never create duplicates, they
update the existing ticket (title/body, and state when the finding moves to
`confirmed` / `resolved` / `fixed` / `false_positive` / ...).

## Install

Pure Python 3 stdlib. Nothing to install. The DB is read through
`docker exec ... psql` (read-only, same pattern as `benchmark/run.py`).

## Configuration

```bash
cp integrations/config.example.json integrations/config.json
# edit integrations/config.json (no tokens here!)

export ARTEX_TICKET_TOKEN=...        # Jira PAT / Linear API key / GitHub PAT
# optional:
export ARTEX_PG_CONTAINER=artex-ultra-postgres-1
```

### Jira Cloud

1. Create an API token: https://id.atlassian.com/manage-profile/security/api-tokens
2. In `config.json` set `"jira": {"base_url": "https://<yourorg>.atlassian.net", "project": "<PROJECTKEY>"}`.
3. `ARTEX_TICKET_TOKEN` is the API token. Auth uses `Bearer <token>` (works on
   Jira Cloud; for self-hosted Jira with basic auth, see Advanced below).

### Linear

1. Create a personal API key: Linear → Settings → API → Personal API keys.
2. `config.json`: `"linear": {"project": "<team UUID>"}` (Linear → team → URL contains the UUID; you can also use `linear teams --json` via the CLI to find it).
3. `ARTEX_TICKET_TOKEN` is the API key. Priority mapping: low=1, medium=2, high=3, critical=4 (urgent).

### GitHub Issues

1. Create a fine-grained PAT with `issues: read/write` on the target repo.
2. `config.json`: `"github": {"project": "owner/repo"}`.
3. `ARTEX_TICKET_TOKEN` is the PAT.

## Usage

```bash
# Preview payloads without calling any API (uses integrations/fixtures/):
python3 integrations/ticketing.py --task-id 7 --dest jira --dry-run

# Real export of verified high+ findings for task 7 to Jira:
python3 integrations/ticketing.py --task-id 7 --dest jira --severity-min high --only-verified

# GitHub Issues:
python3 integrations/ticketing.py --task-id 7 --dest github --severity-min critical

# Re-run the same command later: existing findings are updated (status sync),
# new ones are created. Mapping lives in integrations/ticket-map.json.
```

Options: `--task-id` (required), `--dest jira|linear|github`,
`--severity-min low|medium|high|critical` (default `medium`),
`--only-verified`, `--pg-container`, `--dry-run`, `--fixtures <dir>`.

## Ticket content

- Title: `[SEVERITY] <finding name>`
- Body: summary + evidence (code block) + recommendation + link to the ARTEX report
  (`report_base_url` in config, e.g. `https://artex.example.com/tasks/7/findings/101`).
- Severity → priority: Jira `Highest/High/Medium/Low`; Linear `4/3/2/1`; GitHub `critical/high/medium/low` labels.

## Status sync

On re-run, the ticket state follows the finding status:

| Finding status | Jira | Linear | GitHub |
|---|---|---|---|
| pending | To Do | Todo | open |
| confirmed | In Progress | In Progress | open |
| resolved / fixed | Done | Done | closed |
| false_positive / duplicate / ignored / risk_accepted | Done | Done | closed |

## Advanced

- **Self-hosted Jira basic auth**: use `Authorization: Basic base64(email:token)`
  — set env `ARTEX_TICKET_USER` and adapt `jira_create`/`jira_update` headers
  if your instance rejects Bearer tokens.
- **Linear team name instead of UUID**: resolve once via
  `POST /graphql {teams { nodes { id name } }}` and paste the UUID in config.
- **dry-run**: loads `fixtures/finding-*.json` (or `--fixtures DIR`), prints the
  exact create/update payloads (including the `transition` block for Jira /
  GitHub `state`), writes nothing.

## Files

- `ticketing.py` — the exporter.
- `config.example.json` — copy to `config.json` (git-ignored).
- `ticket-map.json` — created at first real run (finding_id → ticket URL/key).
- `fixtures/` — 3 fake findings for `--dry-run`.
