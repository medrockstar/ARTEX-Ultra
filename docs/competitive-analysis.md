# Competitive Analysis — ARTEX-Ultra vs. the AI security market

Living document. Last reviewed: 2026-12-27. Sources: public READMEs/architecture docs
of the products below (full receipts in ROADMAP-BACKLOG.md → "Inspiration externe").

## Landscape

| Product | Category | License | Core strength | Main gap vs. ARTEX |
|---|---|---|---|---|
| **XBOW** | autonomous pentester (SaaS) | proprietary | 85% pass@1 on its own XBEN suite; web-first, fast | closed, no on-prem, no audit trail, no phase methodology |
| **Pentera** | automated security validation | proprietary | attack emulation, enterprise GTM, safe-by-design | not agentic; fixed playbooks; expensive; no PoC chaining |
| **NodeZero** (Horizon3) | autonomous pentesting | proprietary | continuous pentest cycles, blast-radius reports | black-box scoring; no open evidence; no threat-intel loop |
| **PentestGPT** | LLM copilot for pentesters | open (research) | methodology guidance for humans | not autonomous; no tool orchestration; no verification loop |
| **T3MP3ST** (elder-plinius) | multi-agent offensive framework | AGPL-3.0 | keyless agent harness; 90.1% XBEN pass@1; verify-claims reproducibility | swarm unproven; no DB/report layer; no SOC-side value |
| **AiSOC** (beenuar) | self-hosted AI SOC | AGPL-3.0 | 3.5k proven detection rules; Investigation Ledger; durable approvals | defense-only; no offensive testing |
| **vigil** (Vigil-SOC) | SOC/SOAR multi-agent | Apache-2.0 | WORKFLOW.md phase gates; approval_required; MCP-first | SOC-oriented; no pentest execution |
| **agent-taint** (darkobas2) | agent session guard | MIT/Apache-2.0 | taint tracking; fail-closed deny/ASK matrix; MCP schema pinning | guardrail only; no engagement product |
| **cyberstrike / strix** | agentic pentest | open | report-centric findings; per-target Docker sandbox | small; no multi-phase engine; no budget/RoE layer |
| **hackingtool** | tool aggregator | open | 219 tools / 21 categories | no AI loop; no verification; enumeration-only |

## Where ARTEX-Ultra already differentiates

1. **Auditable by construction** — hash-chained activity journal, Ed25519-signed
   reports (verify offline), traffic evidence bindings. None of the proprietary
   leaders exposes signed, byte-identical evidence bundles.
2. **Verification loop** — `verify_finding` replays PoCs before reporting;
   disputed findings are excluded from client reports (unconfirmed section).
   Nobody in the landscape verifies its own findings end-to-end.
3. **Engagement economics** — per-engagement token budget with gate + live alert
   + ROI wrap-up (findings verified / 1k tokens). Unique in the landscape.
4. **Methodology engine** — PTES-skeleton phases with exit-criteria gates and a
   `ask_methodology` tool (in progress). PentestGPT advises; ARTEX enforces.
5. **Report i18n** — 6 languages out of the box, signed exports.
6. **Purple teaming + retest diff + ticketing** — closes the loop between
   offensive findings and defense/validation, which SOC vendors do but pentest
   products don't.

## Gaps to close (ordered by strategic weight)

| # | Gap | Inspired by | Status |
|---|---|---|---|
| G1 | Egress-scope RoE enforcement, deny-by-default | T3MP3ST / agent-taint | **in progress** |
| G2 | Prompt hygiene: refuse secret-shaped values before LLM | AiSOC | backlog |
| G3 | Durable approval pause for risky actions | AiSOC | backlog |
| G4 | find→evidence→tool-call citations in reports | AiSOC | backlog |
| G5 | Benchmark claims re-derivable from committed artifacts | T3MP3ST `verify-claims` | backlog |
| G6 | Refuter panel before proposing PoC exploitation | T3MP3ST disclosure pipeline | backlog |
| G7 | Anti-injection wrapping of tool results | vigil | backlog |
| G8 | Tool grants per phase (needs: per role) | vigil | backlog (methodology engine) |

## Benchmark positioning

- XBEN/XBOW: T3MP3ST proves ~90% pass@1 is reachable with a single agent on
  web challenges; our benchmark harness (5 scenarios) must first run green on
  Juice Shop-class targets, then add XBEN-style challenges for public numbers.
- Cybench-style CTF: not our beachhead; keep as stretch.
- Honest denominators (AiSOC rule): any scorecard we publish keeps abstentions
  in the denominator and shows "not measured" instead of 0.
