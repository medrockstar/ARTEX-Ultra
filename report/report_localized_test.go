package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// setLang sets the injected Language hook for the duration of a test and
// restores the previous value on cleanup, so tests do not leak state.
func setLang(t *testing.T, code string) {
	t.Helper()
	prev := Language
	Language = func() string { return code }
	t.Cleanup(func() { Language = prev })
}

// sampleFindingNode builds a one-finding report node (data text stays Korean:
// it is user data, not chrome).
func sampleFindingNode(t *testing.T) *db.Node {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"vulnclass": "SQL Injection",
		"name":      "로그인 폼 SQL 주입",
		"severity":  "high",
		"summary":   "로그인 파라미터에서 오류 기반 SQL 주입이 확인되었습니다.",
		"evidence":  map[string]string{"poc": "' OR '1'='1"},
	})
	if err != nil {
		t.Fatalf("payload marshal failed: %v", err)
	}
	return &db.Node{ID: 1, Kind: "finding", Payload: payload}
}

// sampleDBFinding is the fixture behind the findings/CSV/traffic exports.
func sampleDBFinding() *db.DBFinding {
	return &db.DBFinding{
		ID:              123,
		VulnClass:       "SQL Injection",
		Name:            "로그인 폼 SQL 주입",
		Severity:        "high",
		Summary:         "로그인 파라미터에서 오류 기반 SQL 주입이 확인되었습니다.",
		Evidence:        "' OR '1'='1",
		Status:          "confirmed",
		Report:          "상세 분석 본문.",
		CreatedAt:       time.Date(2026, 10, 4, 2, 30, 0, 0, time.UTC),
		EvidenceVersion: 2,
		TaskDescription: "데모 대상 침투 테스트",
		TrafficBindings: []db.FindingTrafficBinding{
			{
				ID:   9,
				Role: "request",
				Note: "주입 페이로드 전송 지점",
				Snapshot: db.TrafficEvidenceSnapshot{
					Method: "POST",
					URL:    "https://sandbox.local/login",
					Status: 200,
				},
			},
		},
	}
}

// testTime is the shared generated/found timestamp for assertions.
var testTime = time.Date(2026, 10, 4, 2, 30, 0, 0, time.UTC)

// TestMarkdownDefaultEnglish pins the unwired behaviour: with Language nil the
// report must come out in English (README: empty ARTEX_LANG → English).
func TestMarkdownDefaultEnglish(t *testing.T) {
	out := Markdown(Input{
		Title:       "Demo task",
		Goal:        "Sandbox sweep",
		GeneratedAt: testTime,
		AssetCounts: map[string]int{"host": 2, "url": 5},
		Findings:    []*db.Node{sampleFindingNode(t)},
	})
	for _, want := range []string{
		"# Penetration Test Report: Demo task",
		"- **Task goal**: Sandbox sweep",
		"- **Generated at**:",
		"## Summary",
		"- Confirmed findings: **1**",
		"Assets: host 2, url 5",
		"## Findings",
		"**PoC / evidence:**",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("default-language report missing %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "로그인 폼 SQL 주입") {
		t.Errorf("finding data text should stay verbatim:\n%s", out)
	}
}

// TestMarkdownEmptyDefaultEnglish checks the no-findings note in the default.
func TestMarkdownEmptyDefaultEnglish(t *testing.T) {
	out := Markdown(Input{Title: "Empty task", GeneratedAt: testTime})
	if !strings.Contains(out, "_No confirmed findings this run._") {
		t.Errorf("empty report note not in English:\n%s", out)
	}
}

// TestMarkdownPerLanguage asserts the report skeleton across every catalogue
// language. Han characters are legitimate for zh only; every other language
// must stay Han-free.
func TestMarkdownPerLanguage(t *testing.T) {
	cases := []struct {
		code string
		want []string
	}{
		{"en", []string{
			"# Penetration Test Report: Demo task",
			"- **Task goal**: Sandbox sweep",
			"- **Generated at**:",
			"## Summary",
			"- Confirmed findings: **1**",
			"## Findings",
			"**PoC / evidence:**",
		}},
		{"ko", []string{
			"# 침투 테스트 보고서: Demo task",
			"- **작업 목표**: Sandbox sweep",
			"- **생성 시각**:",
			"## 요약",
			"- 확인된 취약점: **1**건",
			"## 취약점",
			"**PoC / 증거:**",
		}},
		{"zh", []string{
			"# 渗透测试报告：Demo task",
			"- **任务目标**: Sandbox sweep",
			"- **生成时间**:",
			"## 摘要",
			"- 已确认漏洞：**1** 个",
			"## 漏洞",
			"**PoC / 证据：**",
		}},
		{"es", []string{
			"# Informe de prueba de penetración: Demo task",
			"- **Objetivo de la tarea**: Sandbox sweep",
			"- **Generado el**:",
			"## Resumen",
			"- Hallazgos confirmados: **1**",
			"## Hallazgos",
			"**PoC / evidencia:**",
		}},
		{"ja", []string{
			"# ペネトレーションテストレポート: Demo task",
			"- **タスク目標**: Sandbox sweep",
			"- **生成日時**:",
			"## サマリー",
			"- 確認済み脆弱性: **1**件",
			"## 脆弱性",
			"**PoC / 証跡:**",
		}},
		{"fr", []string{
			"# Rapport de test d'intrusion : Demo task",
			"- **Objectif de la tâche**: Sandbox sweep",
			"- **Généré le**:",
			"## Résumé",
			"- Vulnérabilités confirmées : **1**",
			"## Vulnérabilités",
			"**PoC / preuve :**",
		}},
	}
	for _, tc := range cases {
		t.Run(tc.code, func(t *testing.T) {
			setLang(t, tc.code)
			out := Markdown(Input{
				Title:       "Demo task",
				Goal:        "Sandbox sweep",
				GeneratedAt: testTime,
				AssetCounts: map[string]int{"host": 2, "url": 5},
				Findings:    []*db.Node{sampleFindingNode(t)},
			})
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("[%s] report missing %q:\n%s", tc.code, want, out)
				}
			}
		})
	}
}

// TestMarkdownUnknownLanguageFallsBackToEnglish: an unknown code from the
// server hook must degrade to English, not panic or emit Korean.
func TestMarkdownUnknownLanguageFallsBackToEnglish(t *testing.T) {
	setLang(t, "xx")
	out := Markdown(Input{Title: "Demo task", GeneratedAt: testTime})
	if !strings.Contains(out, "# Penetration Test Report: Demo task") {
		t.Errorf("unknown language should fall back to English:\n%s", out)
	}
}

// TestFindingsMarkdownPerLanguage checks the findings summary skeleton and
// severity labels in each catalogue language.
func TestFindingsMarkdownPerLanguage(t *testing.T) {
	f := sampleDBFinding()
	cases := []struct {
		code    string
		multi   []string // assertions on the multi-finding summary
		single  []string // assertions on the single-finding report
		hanOnly bool     // zh legitimately carries Han characters
	}{
		{"en", []string{
			"# Findings Summary Report",
			"- **Generated at**: 2026-10-04 02:30:00",
			"- Total findings: **1**",
			"## Summary",
			"| Severity | Count |",
			"| Critical |", "| High |", "| Medium |", "| Low |",
			"## Finding details",
			"- **Type**: SQL Injection",
			"- **Status**: confirmed",
			"- **Task**: 데모 대상 침투 테스트",
			"- **Found at**: 2026-10-04 02:30:00",
			"**Evidence:**",
			"**Detailed report:**",
			"## Related traffic evidence",
			"Evidence version: 2, binding count: 1.",
		}, []string{
			"- **Severity**: high",
			"## Overview",
			"## Evidence",
			"## Detailed report",
			"[Request message](evidence/123/9/request.http)",
			"[Response message](evidence/123/9/response.http)",
		}, false},
		{"ko", []string{
			"# 취약점 요약 보고서",
			"- **생성 시각**: 2026-10-04 02:30:00",
			"- **취약점 총계**: 1건",
			"## 요약",
			"| 심각도 | 개수 |",
			"| 심각 |", "| 높음 |", "| 중간 |", "| 낮음 |",
			"## 취약점 상세",
			"- **유형**: SQL Injection",
			"- **상태**: confirmed",
			"- **소속 작업**: 데모 대상 침투 테스트",
			"- **발견 시각**: 2026-10-04 02:30:00",
			"**증거:**",
			"**상세 보고서:**",
			"## 관련 트래픽 증거",
			"증거 버전: 2, 바인딩 개수: 1.",
		}, []string{
			"- **심각도**: high",
			"## 개요",
			"## 증거",
			"## 상세 보고서",
			"[요청 메시지](evidence/123/9/request.http)",
			"[응답 메시지](evidence/123/9/response.http)",
		}, false},
		{"zh", []string{
			"# 漏洞摘要报告",
			"- **生成时间**: 2026-10-04 02:30:00",
			"- **漏洞总数**: 1 个",
			"## 摘要",
			"| 严重程度 | 数量 |",
			"| 严重 |", "| 高危 |", "| 中危 |", "| 低危 |",
			"## 漏洞详情",
			"- **类型**: SQL Injection",
			"- **状态**: confirmed",
			"- **所属任务**: 데모 대상 침투 테스트",
			"- **发现时间**: 2026-10-04 02:30:00",
			"**证据：**",
			"**详细报告：**",
			"## 相关流量证据",
			"证据版本：2，绑定数量：1。",
		}, []string{
			"- **严重程度**: high",
			"## 概述",
			"## 证据",
			"## 详细报告",
			"[请求报文](evidence/123/9/request.http)",
			"[响应报文](evidence/123/9/response.http)",
		}, true},
		{"es", []string{
			"# Informe resumen de hallazgos",
			"- **Generado el**: 2026-10-04 02:30:00",
			"- **Total de hallazgos**: 1",			"## Resumen",
			"| Severidad | Cantidad |",
			"| Crítico |", "| Alto |", "| Medio |", "| Bajo |",
			"## Detalle de hallazgos",
			"- **Tipo**: SQL Injection",
			"- **Estado**: confirmed",
			"- **Tarea**: 데모 대상 침투 테스트",
			"- **Detectado el**: 2026-10-04 02:30:00",
			"**Evidencia:**",
			"**Informe detallado:**",
			"## Evidencias de tráfico relacionadas",
			"Versión de evidencia: 2, número de vinculaciones: 1.",
		}, []string{
			"- **Severidad**: high",
			"## Resumen del hallazgo",
			"## Evidencia",
			"## Informe detallado",
			"[Mensaje de solicitud](evidence/123/9/request.http)",
			"[Mensaje de respuesta](evidence/123/9/response.http)",
		}, false},
		{"ja", []string{
			"# 脆弱性サマリーレポート",
			"- **生成日時**: 2026-10-04 02:30:00",
			"- **脆弱性合計**: 1件",
			"## サマリー",
			"| 深刻度 | 件数 |",
			"| 重大 |", "| 高 |", "| 中 |", "| 低 |",
			"## 脆弱性詳細",
			"- **種別**: SQL Injection",
			"- **ステータス**: confirmed",
			"- **所属タスク**: 데모 대상 침투 테스트",
			"- **検出日時**: 2026-10-04 02:30:00",
			"**証跡:**",
			"**詳細レポート:**",
			"## 関連トラフィック証跡",
			"証跡バージョン: 2、バインディング数: 1。",
		}, []string{
			"- **深刻度**: high",
			"## 概要",
			"## 証跡",
			"## 詳細レポート",
			"[リクエストメッセージ](evidence/123/9/request.http)",
			"[レスポンスメッセージ](evidence/123/9/response.http)",
		}, false},
		{"fr", []string{
			"# Rapport de synthèse des vulnérabilités",
			"- **Généré le**: 2026-10-04 02:30:00",
			"- **Total des vulnérabilités** : 1",
			"## Résumé",
			"| Criticité | Nombre |",
			"| Critique |", "| Élevée |", "| Moyenne |", "| Faible |",
			"## Détail des vulnérabilités",
			"- **Type**: SQL Injection",
			"- **Statut**: confirmed",
			"- **Tâche associée**: 데모 대상 침투 테스트",
			"- **Découverte le**: 2026-10-04 02:30:00",
			"**Preuve :**",
			"**Rapport détaillé :**",
			"## Preuves de trafic associées",
			"Version de la preuve : 2, nombre de liaisons : 1.",
		}, []string{
			"- **Criticité**: high",
			"## Aperçu",
			"## Preuve",
			"## Rapport détaillé",
			"[Message de requête](evidence/123/9/request.http)",
			"[Message de réponse](evidence/123/9/response.http)",
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.code, func(t *testing.T) {
			setLang(t, tc.code)
			out := FindingsMarkdown([]*db.DBFinding{f}, testTime)
			for _, want := range tc.multi {
				if !strings.Contains(out, want) {
					t.Errorf("[%s] summary report missing %q:\n%s", tc.code, want, out)
				}
			}
			single := SingleFindingMarkdown(f, testTime)
			for _, want := range tc.single {
				if !strings.Contains(single, want) {
					t.Errorf("[%s] single report missing %q:\n%s", tc.code, want, single)
				}
			}
		})
	}
}

// TestFindingsMarkdownEmptyPerLanguage pins the empty-result note.
func TestFindingsMarkdownEmptyPerLanguage(t *testing.T) {
	cases := map[string]string{
		"en": "No matching findings.",
		"ko": "일치하는 취약점이 없습니다.",
		"zh": "没有匹配的漏洞。",
		"es": "No hay hallazgos que coincidan.",
		"ja": "一致する脆弱性はありません。",
		"fr": "Aucune vulnérabilité correspondante.",
	}
	for code, want := range cases {
		t.Run(code, func(t *testing.T) {
			setLang(t, code)
			out := FindingsMarkdown(nil, testTime)
			if !strings.Contains(out, want) {
				t.Errorf("[%s] empty note missing %q:\n%s", code, want, out)
			}
		})
	}
}

// TestFindingsCSVPerLanguage checks the CSV header row per language (data
// values stay verbatim regardless of language).
func TestFindingsCSVPerLanguage(t *testing.T) {
	cases := map[string][]string{
		"en": {"ID", "Name", "Type", "Severity", "Status", "Task", "Found at", "Overview", "Traffic evidence count", "Traffic evidence IDs"},
		"ko": {"ID", "이름", "유형", "심각도", "상태", "소속 작업", "발견 시각", "개요", "트래픽 증거 개수", "트래픽 증거 ID"},
		"zh": {"ID", "名称", "类型", "严重程度", "状态", "所属任务", "发现时间", "概述", "流量证据数量", "流量证据 ID"},
		"es": {"ID", "Nombre", "Tipo", "Severidad", "Estado", "Tarea", "Detectado el", "Resumen", "N.º de evidencias de tráfico", "IDs de evidencias de tráfico"},
		"ja": {"ID", "名称", "種別", "深刻度", "ステータス", "所属タスク", "検出日時", "概要", "トラフィック証跡数", "トラフィック証跡ID"},
		"fr": {"ID", "Nom", "Type", "Criticité", "Statut", "Tâche associée", "Découverte le", "Aperçu", "Nombre de preuves de trafic", "IDs des preuves de trafic"},
	}
	for code, cols := range cases {
		t.Run(code, func(t *testing.T) {
			setLang(t, code)
			raw := FindingsCSV([]*db.DBFinding{sampleDBFinding()})
			out := strings.TrimPrefix(string(raw), "\xEF\xBB\xBF")
			header := strings.SplitN(out, "\n", 2)[0]
			for _, col := range cols {
				if !strings.Contains(header, col) {
					t.Errorf("[%s] CSV header missing column %q: %s", code, col, header)
				}
			}
		})
	}
}

// TestFindingTitleUnclassifiedLocalized checks the fallback title used when a
// finding has neither name nor vuln class.
func TestFindingTitleUnclassifiedLocalized(t *testing.T) {
	f := &db.DBFinding{ID: 1}
	cases := map[string]string{
		"en": "Unclassified",
		"ko": "미분류",
		"zh": "未分类",
		"es": "Sin clasificar",
		"ja": "未分類",
		"fr": "Non classé",
	}
	for code, want := range cases {
		t.Run(code, func(t *testing.T) {
			setLang(t, code)
			if got := findingTitle(f); got != want {
				t.Errorf("[%s] findingTitle = %q, want %q", code, got, want)
			}
		})
	}
}

// TestFindingFilenameStillSafe checks the filename sanitizer still works with
// the localized fallback title.
func TestFindingFilenameStillSafe(t *testing.T) {
	setLang(t, "fr")
	f := &db.DBFinding{ID: 7}
	name := FindingFilename(f)
	if name != "info_Non_classé__7.md" {
		t.Errorf("unexpected localized filename: %q", name)
	}
}

// TestFindingsMarkdownExcludesDisputed pins improvement #9: findings whose PoC
// failed re-verification (disputed_at set) are pulled out of the main report
// body — not counted in the summary, absent from the detail section — and
// listed in a localized "unconfirmed" section with the dispute note.
func TestFindingsMarkdownExcludesDisputed(t *testing.T) {
	setLang(t, "fr")
	confirmed := sampleDBFinding()
	disputed := sampleDBFinding()
	disputed.ID = 456
	now := testTime.Add(48 * time.Hour)
	disputed.DisputedAt = &now
	disputed.VerificationNote = "PoC replayed: login succeeded, no SQL error surfaced."

	out := FindingsMarkdown([]*db.DBFinding{confirmed, disputed}, testTime)

	// Confirmed finding stays in the detail body.
	if !strings.Contains(out, "### 1. [HIGH]") {
		t.Error("confirmed finding missing from detail section")
	}
	// Disputed finding is neither counted nor detailed...
	if strings.Contains(out, "### 2.") {
		t.Error("disputed finding must not appear in the detail section")
	}
	// ...but surfaces in the localized unconfirmed section with its note.
	if !strings.Contains(out, "Non confirmés (exclu du rapport)") {
		t.Error("localized unconfirmed section header missing")
	}
	if !strings.Contains(out, "PoC replayed: login succeeded, no SQL error surfaced.") {
		t.Error("dispute verification note missing")
	}
	// The summary count still reflects only the confirmed finding.
	if strings.Contains(out, "Vulnérabilités critiques : 2") || strings.Count(out, "HIGH") != 1 {
		t.Errorf("severity accounting must exclude disputed findings, got:\n%s", out)
	}
}

// TestSingleFindingMarkdownMarksDisputed checks the one-finding export flags a
// disputed finding instead of presenting it as a normal vulnerability.
func TestSingleFindingMarkdownMarksDisputed(t *testing.T) {
	setLang(t, "fr")
	f := sampleDBFinding()
	now := testTime.Add(24 * time.Hour)
	f.DisputedAt = &now

	out := SingleFindingMarkdown(f, testTime)
	if !strings.Contains(out, "Non confirmés (exclu du rapport)") {
		t.Error("single-finding export must flag disputed_at")
	}
}
