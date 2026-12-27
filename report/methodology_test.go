package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// TestFindingsPhasesMarkdownEmpty pins the omit-when-empty contract: tasks
// that never engaged the methodology engine must not grow a phases section.
func TestFindingsPhasesMarkdownEmpty(t *testing.T) {
	if out := FindingsPhasesMarkdown(nil); out != "" {
		t.Fatalf("nil phases → %q, want empty", out)
	}
	if out := FindingsPhasesMarkdown([]*db.TaskPhase{}); out != "" {
		t.Fatalf("empty phases → %q, want empty", out)
	}
}

// TestFindingsPhasesMarkdownRenders pins the English skeleton: title, table
// header order, localized phase label, status, timestamps and exit note.
func TestFindingsPhasesMarkdownRenders(t *testing.T) {
	entered := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	exited := entered.Add(2 * time.Hour)
	phases := []*db.TaskPhase{
		{TaskID: 7, PhaseKey: "recon", Status: db.PhaseDone, EnteredAt: &entered, ExitedAt: &exited, ExitNote: "full sweep done", Position: 2},
		{TaskID: 7, PhaseKey: "enum", Status: db.PhaseActive, EnteredAt: &entered, Position: 3},
	}
	out := FindingsPhasesMarkdown(phases)

	if !strings.Contains(out, "## Engagement Methodology") {
		t.Errorf("missing section title:\n%s", out)
	}
	if !strings.Contains(out, "| 2 | Reconnaissance | Done | 2026-12-25 10:00:00 | 2026-12-25 12:00:00 | full sweep done |") {
		t.Errorf("missing done-phase row:\n%s", out)
	}
	if !strings.Contains(out, "| 3 | Enumeration | Active | 2026-12-25 10:00:00 | — | — |") {
		t.Errorf("missing active-phase row (no exit):\n%s", out)
	}
	if strings.Count(out, "## Engagement Methodology") != 1 {
		t.Errorf("expected exactly one section title:\n%s", out)
	}
}

// TestFindingsPhasesMarkdownPipeEscape checks that exit notes containing a
// pipe cannot break the Markdown table.
func TestFindingsPhasesMarkdownPipeEscape(t *testing.T) {
	phases := []*db.TaskPhase{{TaskID: 1, PhaseKey: "recon", Status: db.PhaseDone, ExitNote: "a|b\nc", Position: 2}}
	out := FindingsPhasesMarkdown(phases)
	if strings.Contains(out, " a|b ") {
		t.Errorf("unescaped pipe in table row:\n%s", out)
	}
	if !strings.Contains(out, `a\|b c`) {
		t.Errorf("expected escaped pipe + flattened newline:\n%s", out)
	}
}

// TestFindingsPhasesMarkdownUnknownKeyDegraded: a future/unrecognized phase
// key renders as-is instead of crashing the export.
func TestFindingsPhasesMarkdownUnknownKeyDegraded(t *testing.T) {
	phases := []*db.TaskPhase{{TaskID: 1, PhaseKey: "future-phase", Status: "pending", Position: 11}}
	out := FindingsPhasesMarkdown(phases)
	if !strings.Contains(out, "future-phase") {
		t.Errorf("unknown phase key should render verbatim:\n%s", out)
	}
}

// TestFindingsPhasesMarkdownPerLanguage pins the section title across all six
// catalogue languages, mirroring the report_localized_test convention.
func TestFindingsPhasesMarkdownPerLanguage(t *testing.T) {
	titles := map[string]string{
		"en": "Engagement Methodology",
		"ko": "수행 방법론",
		"zh": "执行方法论",
		"es": "Metodología del engagement",
		"ja": "エンゲージメント方法論",
		"fr": "Méthodologie de l'engagement",
	}
	phases := []*db.TaskPhase{{TaskID: 1, PhaseKey: "recon", Status: db.PhaseDone, ExitNote: "ok", Position: 2}}
	for lang, want := range titles {
		lang := lang
		t.Run(lang, func(t *testing.T) {
			Language = func() string { return lang }
			defer func() { Language = nil }()
			out := FindingsPhasesMarkdown(phases)
			if !strings.Contains(out, "## "+want) {
				t.Errorf("[%s] missing localized title %q:\n%s", lang, want, out)
			}
			if strings.Contains(out, "mphase_") {
				t.Errorf("[%s] untranslated key leaked:\n%s", lang, out)
			}
		})
	}
}
