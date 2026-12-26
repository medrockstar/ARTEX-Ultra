// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node
}

type findingView struct {
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{p.VulnClass, p.Name, p.Severity, p.Summary, p.Evidence.PoC}
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", trf("report_title", nz(in.Title, tr("untitled_task"))))
	fmt.Fprintf(&b, "- **%s**: %s\n", tr("task_goal"), nz(in.Goal, "(—)"))
	fmt.Fprintf(&b, "- **%s**: %s\n\n", tr("generated_at"), in.GeneratedAt.Format("2006-01-02 15:04:05"))

	// summary
	fmt.Fprintf(&b, "## %s\n\n", tr("section_summary"))
	fmt.Fprintf(&b, "%s\n\n", trf("confirmed_findings", len(in.Findings)))
	b.WriteString(tr("assets_label"))
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	// findings
	fmt.Fprintf(&b, "## %s\n\n", tr("section_findings"))
	if len(in.Findings) == 0 {
		b.WriteString(tr("no_findings_note") + "\n\n")
	} else {
		fs := make([]findingView, 0, len(in.Findings))
		for _, n := range in.Findings {
			fs = append(fs, parseFinding(n))
		}
		sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, tr("unclassified"))))
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			if f.PoC != "" {
				fmt.Fprintf(&b, "**%s**\n\n```\n%s\n```\n\n", tr("poc_evidence"), f.PoC)
			}
		}
	}

	// Report Integrity: when the signing key is configured, the finished
	// deliverable carries an Ed25519 signature so the client can verify it
	// offline (docs §15 P5 deliverable authenticity). Unsigned reports just
	// omit the section — a missing key is a configuration choice, not an
	// error, and must never block delivery.
	b.WriteString(SignatureBlock(SignReport([]byte(b.String()))))

	return b.String()
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
