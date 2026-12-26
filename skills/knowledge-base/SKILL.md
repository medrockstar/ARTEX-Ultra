name: knowledge-base
description: >
  Before attacking a target type, consult intel/knowledge/ for techniques that
  worked on similar targets in public CTF / bug-bounty writeups. Also the
  workflow for contributing your own lessons learned after a task.
---

# Knowledge Base (Public Writeup Ingestion)

## Purpose

ARTEX maintains a growing knowledge base of **techniques extracted from public
CTF and bug-bounty writeups** (HackerOne hacktivity, GitHub writeup repos).
Use it to avoid rediscovering known attack paths on a target type.

## Consultation workflow (before attacking)

1. **Before planning** an engagement against a target type (web, api, windows,
   linux, cloud, ctf, bounty), read `intel/knowledge/INDEX.md` first:
   - look for rows where `target_type` matches your target;
   - check `techniques` — these are vulnerability classes and MITRE-ish TTPs
     that actually worked in recent public writeups.
2. Open the matching `intel/knowledge/writeups-<YYYY-MM-DD>.json` files for
   details: `techniques`, `tools_used` (commands observed in the writeups),
   and `source_url` to read the full writeup if needed.
3. Combine with your own recon: the knowledge base is a *prior*, not a
   substitute for testing. Techniques that worked elsewhere may be patched
   here.
4. For TTPs with an ID (`T1003.001`, `T1059.001`, ...), cross-reference
   `purple/purple_check.py --list-ttps` for the benign reference command and
   the corresponding detection mapping.

## Contributing lessons learned (after a task)

At the **end of every engagement**, if you discovered something reusable:

```bash
python3 intel/writeup-ingest.py --fixtures   # offline test only, not for real lessons
```

Instead, write a plain markdown file directly:

```bash
echo "# <short title>\n\n<what worked / what failed / target type>\n" \
  > intel/knowledge/lessons/<YYYYMMDD-HHMM>-<slug>.md
```

Rules:
- One file per lesson, named `<timestamp>-<slug>.md`.
- State the **target type** explicitly (web / api / windows / linux / ...).
- Describe the technique, the tool commands used, and why it worked or failed.
- No credentials, no client data, no unauthorized targets — lessons are
  technique-level only.

## Regenerating the knowledge base

```bash
python3 intel/writeup-ingest.py            # fetch HackerOne + GitHub, dedup, save
python3 intel/writeup-ingest.py --fixtures # offline run against intel/fixtures/
```

The index `intel/knowledge/INDEX.md` is regenerated on every run. Storage is
incremental and de-duplicated by `source_url`, so repeated runs only add new
writeups.
