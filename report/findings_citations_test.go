package report

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func citationTestFinding(nodeID int64) *db.DBFinding {
	return &db.DBFinding{
		ID: 7, TaskID: nil, NodeID: &nodeID,
		VulnClass: "sqli", Name: "Login bypass", Severity: "high",
		Summary: "sqlmap found boolean-based injection",
		Status:  db.FindingConfirmed,
	}
}

func TestCitationLineFormat(t *testing.T) {
	c := db.FindingCitation{CallID: 123, Tool: "bash", ToolUseID: "tu_01", Summary: "ran sqlmap\nsecond line"}
	line := c.CitationLine()
	for _, want := range []string{"[call #123]", "bash", "tu_01", "ran sqlmap"} {
		if !strings.Contains(line, want) {
			t.Fatalf("citation line missing %q: %s", want, line)
		}
	}
	if strings.Contains(line, "second line") {
		t.Fatalf("summary not cut to first line: %s", line)
	}
}

func TestCitationLineErrorFlag(t *testing.T) {
	c := db.FindingCitation{CallID: 5, Tool: "bash", IsError: true}
	if line := c.CitationLine(); !strings.Contains(line, "[error]") {
		t.Fatalf("error flag missing: %s", line)
	}
}

// FindingsMarkdown without citations must stay byte-identical to the legacy
// layout: no evidence-trail section may appear.
func TestFindingsMarkdownWithoutCitations(t *testing.T) {
	f := citationTestFinding(9)
	out := FindingsMarkdown([]*db.DBFinding{f}, testTime)
	if strings.Contains(out, "citations_label") || strings.Contains(out, "[call #") {
		t.Fatalf("citations leaked into legacy layout: %s", out)
	}
	// localized label must render when citations ARE passed
	out = FindingsMarkdown([]*db.DBFinding{f}, testTime, Citations{9: {{CallID: 42, Tool: "bash", Summary: "injected"}}})
	if !strings.Contains(out, "[call #42]") {
		t.Fatalf("citations not rendered: %s", out)
	}
}

func TestSingleFindingMarkdownCitations(t *testing.T) {
	f := citationTestFinding(9)
	out := SingleFindingMarkdown(f, testTime, Citations{9: {
		{CallID: 1, Tool: "traffic_search", Summary: "found the login form"},
		{CallID: 2, Tool: "bash", ToolUseID: "tu_x", Summary: "ran sqlmap -u http://x"},
	}})
	if !strings.Contains(out, "[call #1] traffic_search") || !strings.Contains(out, "[call #2] bash") {
		t.Fatalf("evidence trail missing: %s", out)
	}
	// nil node id → no section, no panic
	orphan := citationTestFinding(9)
	orphan.NodeID = nil
	if out := SingleFindingMarkdown(orphan, testTime, Citations{9: {{CallID: 1, Tool: "bash"}}}); strings.Contains(out, "[call #1]") {
		t.Fatalf("citations rendered for node-less finding: %s", out)
	}
}
