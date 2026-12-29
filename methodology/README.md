# ARTEX Pentest Methodology — PTES-Skeleton Phase Engine

Every pentest engagement in ARTEX runs a canonical 10-phase pipeline. The phase
engine is stored in PostgreSQL (`task_phases`), surfaced to the agent through the
`ask_methodology` tool, and documented here — one Markdown file per phase.

## The 10 phases (canonical order)

| # | Phase key | File | Purpose |
|---|-----------|------|---------|
| 1 | `preengagement` | [01-preengagement.md](01-preengagement.md) | Scope, RoE, authorization, kickoff |
| 2 | `recon` | [02-recon.md](02-recon.md) | Passive/external reconnaissance |
| 3 | `enum` | [03-enum.md](03-enum.md) | Service & content enumeration |
| 4 | `vuln-analysis` | [04-vuln-analysis.md](04-vuln-analysis.md) | Vulnerability identification & validation |
| 5 | `exploitation` | [05-exploitation.md](05-exploitation.md) | Gaining initial access |
| 6 | `post-exploit` | [06-post-exploit.md](06-post-exploit.md) | Post-exploitation foothold & discovery |
| 7 | `privesc` | [07-privesc.md](07-privesc.md) | Local privilege escalation |
| 8 | `lateral` | [08-lateral.md](08-lateral.md) | Lateral movement & pivoting |
| 9 | `looting` | [09-looting.md](09-looting.md) | Evidence collection & impact demonstration |
| 10 | `reporting` | [10-reporting.md](10-reporting.md) | Findings, evidence, remediation |

## How exit criteria work

A phase is **closed** only through `ask_methodology(action=advance)` with a
non-empty `exit_note`. The note is the *proof*: which exit criteria were met and
what was observed. The DB enforces two invariants:

1. **No proof-skip** — `done` without an `exit_note` is refused (`db.ErrPhaseNoExitNote`).
2. **Sequential pipeline** — a phase can only become `active`/`done`/`skipped`
   when every earlier phase is `done` or `skipped` (`db.ErrPhaseNotSequential`).
   A phase whose exit criteria are genuinely out of scope for the engagement
   (e.g. `privesc` when no foothold was obtained) is **skipped**, with the reason
   recorded in the note.

Every phase file ends with an explicit "phase is done when…" checklist — the
agent should quote it in the `exit_note`.

## How the agent uses it

```
ask_methodology(action=status)                          # see pipeline + current phase
ask_methodology(action=note, note="…")                  # annotate current phase
ask_methodology(action=advance, note="…exit proof…")    # close + open next
```

`status` lists each phase with its status (`pending`/`active`/`done`/`skipped`)
and its guide file. `advance` refuses to run without the note.

## Customizing

Phases are per-task rows in `task_phases`; the canonical key list lives in
`db/methodology.go` (`MethodologyPhaseKeys`) and is mirrored by the schema CHECK
constraint in `db/schema.sql`. To tailor the methodology for your organization:

- Edit any `methodology/*.md` — the agent is told to read the file matching the
  current phase (`methodology/NN-<phase>.md`), so edits apply to future runs
  without code changes.
- To change the phase *set* itself, update both `MethodologyPhaseKeys` and the
  CHECK constraints (two places), then run the schema migration. Existing
  per-task rows are preserved; `EnsureTaskPhases` only inserts missing keys.
- To extend the arsenal per phase, keep tool names aligned with what the
  deployment actually ships — see the per-phase "Tools to prefer" sections.

Each phase doc ends with a **MITRE ATT&CK mapping** (tactic + representative
Enterprise technique IDs); pre-engagement and reporting carry no ATT&CK coverage
and say so. Map each confirmed finding to the technique(s) of the phase it was
proven in so the client report carries ATT&CK IDs.
