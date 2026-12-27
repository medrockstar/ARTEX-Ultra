package report

import (
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// FindingsPhasesMarkdown renders the engagement methodology section appended
// to the findings summary export (server findingsExport, md-single only). It
// reports the canonical PTES phase pipeline as it actually ran: phase order,
// status, entry/exit timestamps and the exit notes that double as the proof
// each phase's exit criteria were met.
//
// The section is emitted only when the task actually recorded phases — callers
// pass whatever db.ListTaskPhases returned; an empty (or nil) list yields an
// empty string so the export layout stays byte-identical for tasks that never
// engaged the methodology engine.
func FindingsPhasesMarkdown(phases []*db.TaskPhase) string {
	if len(phases) == 0 {
		return ""
	}

	var b strings.Builder
	fmt.Fprintf(&b, "## %s\n\n", tr("methodology_section_title"))
	fmt.Fprintf(&b, "| # | %s | %s | %s | %s | %s |\n| --- | --- | --- | --- | --- | --- |\n",
		tr("methodology_phase_col"), tr("methodology_phase_status"),
		tr("methodology_phase_entered"), tr("methodology_phase_exited"), tr("methodology_phase_note"))
	for _, p := range phases {
		fmt.Fprintf(&b, "| %d | %s | %s | %s | %s | %s |\n",
			p.Position, phaseLabel(p.PhaseKey), phaseStatusLabel(p.Status),
			phaseTime(p.EnteredAt), phaseTime(p.ExitedAt), escapePipe(nz(p.ExitNote, "—")))
	}
	// Per-phase exit criteria notes, below the table, so long notes stay
	// readable instead of being crushed into a table cell.
	b.WriteString("\n")
	for _, p := range phases {
		if note := strings.TrimSpace(p.ExitNote); note == "" {
			continue
		} else {
			fmt.Fprintf(&b, "- **%d. %s**: %s\n", p.Position, phaseLabel(p.PhaseKey), note)
		}
	}
	return b.String() + "\n"
}

// phaseLabel translates a canonical phase key; unknown keys fall back to the
// key itself so a future schema addition degrades gracefully.
func phaseLabel(key string) string {
	if v, ok := catalog[resolveLang()]["mphase_"+key]; ok && v != "" {
		return v
	}
	return key
}

// phaseStatusLabel localizes one of pending/active/done/skipped.
func phaseStatusLabel(status string) string {
	return tr("mphase_status_" + nz(status, db.PhasePending))
}

// phaseTime renders an optional timestamp; nil renders as an em dash cell.
func phaseTime(t *time.Time) string {
	if t == nil {
		return "—"
	}
	return t.Format("2006-01-02 15:04:05")
}

// escapePipe keeps exit notes from breaking the Markdown table.
func escapePipe(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", " ")
}
