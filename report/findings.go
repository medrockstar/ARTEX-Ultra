package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// 취약점 페이지의 「내보내기」용 렌더링: 여러 건의 findings 테이블 행을 요약 Markdown,
// 개별 Markdown, 또는 CSV 로 렌더링한다. JSON 은 server 계층이 DTO 로 직접 직렬화하므로
// 여기서는 다루지 않는다.

// sortFindingsForExport 는 심각도 내림차순, 그다음 시각 역순으로 정렬한다. 요약 보고서의 그룹화와 동일하다.
func sortFindingsForExport(fs []*db.DBFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := sevRank[fs[i].Severity], sevRank[fs[j].Severity]
		if ri != rj {
			return ri < rj // sevRank 는 값이 작을수록 심각하다
		}
		return fs[i].CreatedAt.After(fs[j].CreatedAt)
	})
}

// findingTitle 은 취약점의 사람이 읽을 수 있는 제목을 고른다: 이름 → 유형 → 미분류 라벨.
func findingTitle(f *db.DBFinding) string {
	return nz(f.Name, nz(f.VulnClass, tr("unclassified")))
}

// Citations carries the per-finding tool-call trails for one export. A nil
// Citations keeps the report byte-identical to the pre-G4 layout (callers that
// have no exploration context pass nil), so unrelated exports never grow a
// stray empty section.
type Citations map[int64][]db.FindingCitation

// citationSection renders the evidence-trail block for one finding: each cited
// tool call with its stable activity id. Emitted only when the finding has a
// producing intent — standalone or lineage-lost findings get no section.
func (c Citations) citationSection(f *db.DBFinding) string {
	if c == nil || f.NodeID == nil {
		return ""
	}
	calls := c[*f.NodeID]
	if len(calls) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "**%s**\n\n", tr("citations_label"))
	for _, call := range calls {
		fmt.Fprintf(&b, "- %s\n", call.CitationLine())
	}
	b.WriteString("\n")
	return b.String()
}

// FindingsMarkdown 은 여러 건의 findings 를 하나의 요약 보고서로 통합한다(요약 + 심각도별
// 그룹화, 각 건은 유형/상태/소속 작업/증거/상세 보고서를 포함).
//
// Findings whose PoC failed re-verification (disputed_at set) are excluded from
// the main report body and listed — title, date and dispute note only — in a
// dedicated "unconfirmed" section, so the client sees what was dropped and why
// without the dropped items counting as reportable vulnerabilities.
//
// The optional variadic citations (G4) adds a per-finding evidence trail: the
// tool calls that established the finding, each cited by its stable activity
// id. Pass report.Citations(s.FindingCitationsForTask(fs)) when an exploration
// store is available; omit it to keep the legacy layout byte-for-byte.
func FindingsMarkdown(fs []*db.DBFinding, generatedAt time.Time, citations ...Citations) string {
	cite := Citations(nil)
	if len(citations) > 0 {
		cite = citations[0]
	}
	items := append([]*db.DBFinding(nil), fs...)
	disputed := make([]*db.DBFinding, 0, len(items))
	kept := items[:0:0]
	for _, f := range items {
		if f.DisputedAt != nil {
			disputed = append(disputed, f)
			continue
		}
		kept = append(kept, f)
	}
	items = kept
	sortFindingsForExport(items)

	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", tr("findings_report_title"))
	fmt.Fprintf(&b, "- **%s**: %s\n", tr("generated_at"), generatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "%s\n\n", trf("findings_total", len(items)))
	// 요약: 심각도별 집계.
	counts := map[string]int{}
	for _, f := range items {
		counts[f.Severity]++
	}
	fmt.Fprintf(&b, "## %s\n\n", tr("section_summary"))
	fmt.Fprintf(&b, "| %s | %s |\n| --- | --- |\n", tr("table_severity"), tr("table_count"))
	for _, s := range []struct{ key, label string }{
		{"critical", tr("sev_critical")}, {"high", tr("sev_high")},
		{"medium", tr("sev_medium")}, {"low", tr("sev_low")},
	} {
		fmt.Fprintf(&b, "| %s | %d |\n", s.label, counts[s.key])
	}
	b.WriteString("\n")

	if len(items) == 0 {
		fmt.Fprintf(&b, "_%s_\n", tr("no_matching_note"))
		return b.String()
	}

	// Report Integrity: sign the finished export when the key is configured
	// (same scheme as report.Markdown — see signing.go).
	b.WriteString(SignatureBlock(SignReport([]byte(b.String()))))

	fmt.Fprintf(&b, "## %s\n\n", tr("section_detail"))
	for i, f := range items {
		fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
		if f.VulnClass != "" {
			fmt.Fprintf(&b, "- **%s**: %s\n", tr("label_type"), f.VulnClass)
		}
		fmt.Fprintf(&b, "- **%s**: %s\n", tr("label_status"), nz(f.Status, "pending"))
		if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
			fmt.Fprintf(&b, "- **%s**: %s\n", tr("label_task"), desc)
		}
		fmt.Fprintf(&b, "- **%s**: %s\n\n", tr("label_found_at"), f.CreatedAt.Format("2006-01-02 15:04:05"))
		if s := strings.TrimSpace(f.Summary); s != "" {
			fmt.Fprintf(&b, "%s\n\n", s)
		}
		if e := strings.TrimSpace(f.Evidence); e != "" {
			fmt.Fprintf(&b, "**%s**\n\n```\n%s\n```\n\n", tr("evidence_label"), e)
		}
		b.WriteString(cite.citationSection(f))
		if rep := strings.TrimSpace(f.Report); rep != "" {
			fmt.Fprintf(&b, "**%s**\n\n", tr("detailed_report"))
			b.WriteString(rep)
			b.WriteString("\n\n")
		}
		b.WriteString(findingTrafficMarkdown(f, false))
		b.WriteString("---\n\n")
	}

	// Unconfirmed section: disputed findings are listed for transparency but
	// carry no severity/evidence detail — they are not reportable findings.
	if len(disputed) > 0 {
		fmt.Fprintf(&b, "## %s\n\n", tr("section_unconfirmed"))
		fmt.Fprintf(&b, "_%s_\n\n", tr("unconfirmed_note"))
		for _, f := range disputed {
			fmt.Fprintf(&b, "- **%s** — %s %s\n", findingTitle(f), tr("unconfirmed_disputed_at"), f.DisputedAt.Format("2006-01-02 15:04:05"))
			if note := strings.TrimSpace(f.VerificationNote); note != "" {
				fmt.Fprintf(&b, "  - %s: %s\n", tr("verification_note_label"), strings.ReplaceAll(note, "\n", " "))
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

// disputedCSVStatus returns the CSV status cell: the raw status, suffixed with
// a stable marker when the finding failed re-verification (disputed_at set).
func disputedCSVStatus(f *db.DBFinding) string {
	status := nz(f.Status, "pending")
	if f.DisputedAt != nil {
		return status + "/disputed"
	}
	return status
}

// SingleFindingMarkdown 은 개별 취약점을 독립된 Markdown 한 건으로 렌더링한다(「취약점 하나당 파일 하나」 묶음에 사용).
func SingleFindingMarkdown(f *db.DBFinding, generatedAt time.Time, citations ...Citations) string {
	cite := Citations(nil)
	if len(citations) > 0 {
		cite = citations[0]
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# [%s] %s\n\n", strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
	if f.VulnClass != "" {
		fmt.Fprintf(&b, "- **%s**: %s\n", tr("label_type"), f.VulnClass)
	}
	fmt.Fprintf(&b, "- **%s**: %s\n", tr("label_severity"), nz(f.Severity, "info"))
	fmt.Fprintf(&b, "- **%s**: %s\n", tr("label_status"), nz(f.Status, "pending"))
	if f.DisputedAt != nil {
		fmt.Fprintf(&b, "- **%s**: %s %s\n", tr("section_unconfirmed"), tr("unconfirmed_disputed_at"), f.DisputedAt.Format("2006-01-02 15:04:05"))
	}
	if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
		fmt.Fprintf(&b, "- **%s**: %s\n", tr("label_task"), desc)
	}
	fmt.Fprintf(&b, "- **%s**: %s\n", tr("label_found_at"), f.CreatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **%s**: %s\n\n", tr("generated_at"), generatedAt.Format("2006-01-02 15:04:05"))
	if s := strings.TrimSpace(f.Summary); s != "" {
		fmt.Fprintf(&b, "## %s\n\n%s\n\n", tr("section_overview"), s)
	}
	if e := strings.TrimSpace(f.Evidence); e != "" {
		fmt.Fprintf(&b, "## %s\n\n```\n%s\n```\n\n", tr("section_evidence"), e)
	}
	b.WriteString(cite.citationSection(f))
	if rep := strings.TrimSpace(f.Report); rep != "" {
		fmt.Fprintf(&b, "## %s\n\n", tr("detailed_report_section"))
		b.WriteString(rep)
		b.WriteString("\n")
	}
	b.WriteString(findingTrafficMarkdown(f, true))
	return b.String()
}

var unsafeFilenameChars = regexp.MustCompile(`[^\p{Han}\p{L}\p{N}._-]+`)

// FindingFilename 은 「취약점 하나당 파일 하나」를 위해 안전한 .md 파일 이름을 생성한다.
// 예: `critical_SQL주입_#123.md`. 경로 구분자와 제어 문자를 제거하여 zip 내 비정상 경로를 막는다.
func FindingFilename(f *db.DBFinding) string {
	sev := nz(f.Severity, "info")
	title := findingTitle(f)
	name := fmt.Sprintf("%s_%s_#%d", sev, title, f.ID)
	name = unsafeFilenameChars.ReplaceAllString(name, "_")
	name = strings.Trim(name, "._")
	if name == "" {
		name = fmt.Sprintf("finding_%d", f.ID)
	}
	// 방어적 처리: 경로를 한 번 더 벗겨 zip slip 을 차단한다.
	name = path.Base(name)
	if len(name) > 120 {
		name = name[:120]
	}
	return name + ".md"
}

// FindingsCSV 는 여러 건의 findings 를 CSV 로 렌더링한다(UTF-8 BOM 포함, Excel 이 한글을
// 올바르게 인식하도록). 긴 report/evidence 전문은 담지 않고 요약 성격의 필드만 넣는다.
// 전문이 필요하면 Markdown/JSON 으로 내보낸다.
func FindingsCSV(fs []*db.DBFinding) []byte {
	items := append([]*db.DBFinding(nil), fs...)
	// Keep disputed rows in the CSV (it is a raw data export, not the client
	// report) but mark their status so downstream filtering stays possible.
	sortFindingsForExport(items)

	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF") // UTF-8 BOM
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{
		tr("csv_id"), tr("csv_name"), tr("csv_type"), tr("csv_severity"), tr("csv_status"),
		tr("csv_task"), tr("csv_found_at"), tr("csv_overview"),
		tr("csv_traffic_count"), tr("csv_traffic_ids"),
	})
	for _, f := range items {
		_ = w.Write([]string{
			fmt.Sprintf("%d", f.ID),
			findingTitle(f),
			f.VulnClass,
			nz(f.Severity, "info"),
			nz(f.Status, "pending"),
			disputedCSVStatus(f),
			f.TaskDescription,
			f.CreatedAt.Format("2006-01-02 15:04:05"),
			strings.TrimSpace(f.Summary),
			fmt.Sprint(len(f.TrafficBindings)), findingTrafficIDs(f),
		})
	}
	w.Flush()
	return buf.Bytes()
}

func findingTrafficIDs(f *db.DBFinding) string {
	ids := make([]string, 0, len(f.TrafficBindings))
	for _, b := range f.TrafficBindings {
		ids = append(ids, fmt.Sprint(b.ID))
	}
	return strings.Join(ids, ",")
}

func findingTrafficMarkdown(f *db.DBFinding, attachments bool) string {
	stale := f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion
	if len(f.TrafficBindings) == 0 && !stale {
		return ""
	}
	var out strings.Builder
	fmt.Fprintf(&out, "\n## %s\n\n", tr("section_traffic"))
	fmt.Fprintf(&out, "%s\n\n", trf("traffic_meta", f.EvidenceVersion, len(f.TrafficBindings)))
	if stale {
		fmt.Fprintf(&out, "%s\n\n", tr("traffic_stale"))
	}
	for i, b := range f.TrafficBindings {
		fmt.Fprintf(&out, "%s\n", trf("traffic_item", i+1, b.ID, b.Role, b.Snapshot.Method, strings.ReplaceAll(b.Snapshot.URL, "`", "%60"), b.Snapshot.Status))
		if b.Note != "" {
			fmt.Fprintf(&out, "   %s\n", strings.ReplaceAll(b.Note, "\n", "\n   "))
		}
		if attachments {
			fmt.Fprintf(&out, "   %s · %s\n", trf("traffic_request", f.ID, b.ID), trf("traffic_response", f.ID, b.ID))
		}
	}
	out.WriteString("\n")
	return out.String()
}
