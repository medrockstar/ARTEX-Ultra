package report

import (
	"fmt"
	"strings"
)

// Language, when wired by the server, returns the active user-facing output
// language ("en"/"ko"/"zh"/"es"/"ja", plus "fr") for every string this package
// renders into client-facing Markdown/CSV reports. Kept as an injected func so
// the package stays standard-library-only (same shape as notify.Lang and
// agent.OutputLanguage). The server wires it to the same closure it hands to
// agent.OutputLanguage and config.CurrentLanguage (server.go), so reports follow
// the runtime language setting the user picks in the UI, layered over the
// bootstrap default (ARTEX_LANG > config file > English).
var Language func() string

// reportLangs lists the language codes the catalogue covers. English first: it
// is the zero-config default (README: "generated output default to English").
// ko/zh/es/ja are the four UI-selectable alternates; fr is extra, for this
// deployment's user (not in the 5 UI languages — the catalog simply carries it).
var reportLangs = []string{"en", "ko", "zh", "es", "ja", "fr"}

// resolveLang returns the active catalogue language. Precedence follows the
// repo-wide pattern: the server-wired hook first (nil when standalone/unwired,
// e.g. `go test ./report/...` without the server), then nothing to inherit —
// so the result is the English default. An unknown code from the hook degrades
// to English here; the Korean fallback lives at lookup time (tr) so the Korean
// golden strings stay reachable for the unwired legacy default only via the
// explicit "ko" code. This matches the README: empty/absent config → English.
func resolveLang() string {
	if Language != nil {
		if v := strings.TrimSpace(Language()); v != "" {
			code := strings.ToLower(v)
			for _, c := range reportLangs {
				if c == code {
					return c
				}
			}
		}
	}
	return "en"
}

// catalog is the per-language string table. The Korean column keeps the exact
// pre-localization wording (byte-for-byte from report.go/findings.go) so the
// Korean golden tests and existing Korean reports stay reproducible.
var catalog = map[string]map[string]string{
	"en": {
		"report_title":          "Penetration Test Report: %s",
		"untitled_task":         "Unnamed task",
		"task_goal":             "Task goal",
		"generated_at":          "Generated at",
		"section_summary":       "Summary",
		"confirmed_findings":    "- Confirmed findings: **%d**",
		"assets_label":          "Assets: ",
		"section_findings":      "Findings",
		"no_findings_note":      "_No confirmed findings this run._",
		"no_matching_note":      "No matching findings.",
		"poc_evidence":          "PoC / evidence:",
		"findings_report_title": "Findings Summary Report",
		"findings_total":        "- Total findings: **%d**",
		"table_severity":        "Severity",
		"table_count":           "Count",
		"sev_critical":          "Critical",
		"sev_high":              "High",
		"sev_medium":            "Medium",
		"sev_low":               "Low",
		"section_detail":        "Finding details",
		"label_type":            "Type",
		"label_status":          "Status",
		"label_task":            "Task",
		"label_found_at":        "Found at",
		"label_severity":        "Severity",
		"evidence_label":        "Evidence:",
		"detailed_report":       "Detailed report:",
		"detailed_report_section": "Detailed report",
		"section_overview":      "Overview",
		"section_evidence":      "Evidence",
		"section_integrity":     "Report Integrity",
		"unclassified":          "Unclassified",
		"csv_id":                "ID",
		"csv_name":              "Name",
		"csv_type":              "Type",
		"csv_severity":          "Severity",
		"csv_status":            "Status",
		"csv_task":              "Task",
		"csv_found_at":          "Found at",
		"csv_overview":          "Overview",
		"csv_traffic_count":     "Traffic evidence count",
		"csv_traffic_ids":       "Traffic evidence IDs",
		"section_traffic":       "Related traffic evidence",
		"traffic_meta":          "Evidence version: %d, binding count: %d.",
		"traffic_stale":         "Evidence has changed; the detailed report needs a refresh.",
		"traffic_item":          "%d. **Evidence #%d · %s**: `%s %s`, status code %d",
		"traffic_request":       "[Request message](evidence/%d/%d/request.http)",
		"traffic_response":      "[Response message](evidence/%d/%d/response.http)",
	},
	"ko": {
		"report_title":          "침투 테스트 보고서: %s",
		"untitled_task":         "이름 없는 작업",
		"task_goal":             "작업 목표",
		"generated_at":          "생성 시각",
		"section_summary":       "요약",
		"confirmed_findings":    "- 확인된 취약점: **%d**건",
		"assets_label":          "자산: ",
		"section_findings":      "취약점",
		"no_findings_note":      "_이번에 확인된 취약점이 없습니다._",
		"no_matching_note":      "일치하는 취약점이 없습니다.",
		"poc_evidence":          "PoC / 증거:",
		"findings_report_title": "취약점 요약 보고서",
		"findings_total":        "- **취약점 총계**: %d건",
		"table_severity":        "심각도",
		"table_count":           "개수",
		"sev_critical":          "심각",
		"sev_high":              "높음",
		"sev_medium":            "중간",
		"sev_low":               "낮음",
		"section_detail":        "취약점 상세",
		"label_type":            "유형",
		"label_status":          "상태",
		"label_task":            "소속 작업",
		"label_found_at":        "발견 시각",
		"label_severity":        "심각도",
		"evidence_label":        "증거:",
		"detailed_report":       "상세 보고서:",
		"detailed_report_section": "상세 보고서",
		"section_overview":      "개요",
		"section_evidence":      "증거",
		"section_integrity":     "보고서 무결성",
		"unclassified":          "미분류",
		"csv_id":                "ID",
		"csv_name":              "이름",
		"csv_type":              "유형",
		"csv_severity":          "심각도",
		"csv_status":            "상태",
		"csv_task":              "소속 작업",
		"csv_found_at":          "발견 시각",
		"csv_overview":          "개요",
		"csv_traffic_count":     "트래픽 증거 개수",
		"csv_traffic_ids":       "트래픽 증거 ID",
		"section_traffic":       "관련 트래픽 증거",
		"traffic_meta":          "증거 버전: %d, 바인딩 개수: %d.",
		"traffic_stale":         "증거가 변경되어 상세 보고서를 갱신해야 합니다.",
		"traffic_item":          "%d. **증거 #%d · %s**: `%s %s`, 상태 코드 %d",
		"traffic_request":       "[요청 메시지](evidence/%d/%d/request.http)",
		"traffic_response":      "[응답 메시지](evidence/%d/%d/response.http)",
	},
	"zh": {
		"report_title":          "渗透测试报告：%s",
		"untitled_task":         "未命名任务",
		"task_goal":             "任务目标",
		"generated_at":          "生成时间",
		"section_summary":       "摘要",
		"confirmed_findings":    "- 已确认漏洞：**%d** 个",
		"assets_label":          "资产：",
		"section_findings":      "漏洞",
		"no_findings_note":      "_本次未发现已确认的漏洞。_",
		"no_matching_note":      "没有匹配的漏洞。",
		"poc_evidence":          "PoC / 证据：",
		"findings_report_title": "漏洞摘要报告",
		"findings_total":        "- **漏洞总数**: %d 个",
		"table_severity":        "严重程度",
		"table_count":           "数量",
		"sev_critical":          "严重",
		"sev_high":              "高危",
		"sev_medium":            "中危",
		"sev_low":               "低危",
		"section_detail":        "漏洞详情",
		"label_type":            "类型",
		"label_status":          "状态",
		"label_task":            "所属任务",
		"label_found_at":        "发现时间",
		"label_severity":        "严重程度",
		"evidence_label":        "证据：",
		"detailed_report":       "详细报告：",
		"detailed_report_section": "详细报告",
		"section_overview":      "概述",
		"section_evidence":      "证据",
		"section_integrity":     "报告完整性",
		"unclassified":          "未分类",
		"csv_id":                "ID",
		"csv_name":              "名称",
		"csv_type":              "类型",
		"csv_severity":          "严重程度",
		"csv_status":            "状态",
		"csv_task":              "所属任务",
		"csv_found_at":          "发现时间",
		"csv_overview":          "概述",
		"csv_traffic_count":     "流量证据数量",
		"csv_traffic_ids":       "流量证据 ID",
		"section_traffic":       "相关流量证据",
		"traffic_meta":          "证据版本：%d，绑定数量：%d。",
		"traffic_stale":         "证据已变更，详细报告需要更新。",
		"traffic_item":          "%d. **证据 #%d · %s**：`%s %s`，状态码 %d",
		"traffic_request":       "[请求报文](evidence/%d/%d/request.http)",
		"traffic_response":      "[响应报文](evidence/%d/%d/response.http)",
	},
	"es": {
		"report_title":          "Informe de prueba de penetración: %s",
		"untitled_task":         "Tarea sin nombre",
		"task_goal":             "Objetivo de la tarea",
		"generated_at":          "Generado el",
		"section_summary":       "Resumen",
		"confirmed_findings":    "- Hallazgos confirmados: **%d**",
		"assets_label":          "Activos: ",
		"section_findings":      "Hallazgos",
		"no_findings_note":      "_No se confirmaron hallazgos en esta ejecución._",
		"no_matching_note":      "No hay hallazgos que coincidan.",
		"poc_evidence":          "PoC / evidencia:",
		"findings_report_title": "Informe resumen de hallazgos",
		"findings_total":        "- **Total de hallazgos**: %d",
		"table_severity":        "Severidad",
		"table_count":           "Cantidad",
		"sev_critical":          "Crítico",
		"sev_high":              "Alto",
		"sev_medium":            "Medio",
		"sev_low":               "Bajo",
		"section_detail":        "Detalle de hallazgos",
		"label_type":            "Tipo",
		"label_status":          "Estado",
		"label_task":            "Tarea",
		"label_found_at":        "Detectado el",
		"label_severity":        "Severidad",
		"evidence_label":        "Evidencia:",
		"detailed_report":       "Informe detallado:",
		"detailed_report_section": "Informe detallado",
		"section_overview":      "Resumen del hallazgo",
		"section_evidence":      "Evidencia",
		"section_integrity":     "Integridad del informe",
		"unclassified":          "Sin clasificar",
		"csv_id":                "ID",
		"csv_name":              "Nombre",
		"csv_type":              "Tipo",
		"csv_severity":          "Severidad",
		"csv_status":            "Estado",
		"csv_task":              "Tarea",
		"csv_found_at":          "Detectado el",
		"csv_overview":          "Resumen",
		"csv_traffic_count":     "N.º de evidencias de tráfico",
		"csv_traffic_ids":       "IDs de evidencias de tráfico",
		"section_traffic":       "Evidencias de tráfico relacionadas",
		"traffic_meta":          "Versión de evidencia: %d, número de vinculaciones: %d.",
		"traffic_stale":         "La evidencia cambió; el informe detallado debe actualizarse.",
		"traffic_item":          "%d. **Evidencia #%d · %s**: `%s %s`, código de estado %d",
		"traffic_request":       "[Mensaje de solicitud](evidence/%d/%d/request.http)",
		"traffic_response":      "[Mensaje de respuesta](evidence/%d/%d/response.http)",
	},
	"ja": {
		"report_title":          "ペネトレーションテストレポート: %s",
		"untitled_task":         "名称未設定タスク",
		"task_goal":             "タスク目標",
		"generated_at":          "生成日時",
		"section_summary":       "サマリー",
		"confirmed_findings":    "- 確認済み脆弱性: **%d**件",
		"assets_label":          "資産: ",
		"section_findings":      "脆弱性",
		"no_findings_note":      "_今回確認された脆弱性はありません。_",
		"no_matching_note":      "一致する脆弱性はありません。",
		"poc_evidence":          "PoC / 証跡:",
		"findings_report_title": "脆弱性サマリーレポート",
		"findings_total":        "- **脆弱性合計**: %d件",
		"table_severity":        "深刻度",
		"table_count":           "件数",
		"sev_critical":          "重大",
		"sev_high":              "高",
		"sev_medium":            "中",
		"sev_low":               "低",
		"section_detail":        "脆弱性詳細",
		"label_type":            "種別",
		"label_status":          "ステータス",
		"label_task":            "所属タスク",
		"label_found_at":        "検出日時",
		"label_severity":        "深刻度",
		"evidence_label":        "証跡:",
		"detailed_report":       "詳細レポート:",
		"detailed_report_section": "詳細レポート",
		"section_overview":      "概要",
		"section_evidence":      "証跡",
		"section_integrity":     "レポート完全性",
		"unclassified":          "未分類",
		"csv_id":                "ID",
		"csv_name":              "名称",
		"csv_type":              "種別",
		"csv_severity":          "深刻度",
		"csv_status":            "ステータス",
		"csv_task":              "所属タスク",
		"csv_found_at":          "検出日時",
		"csv_overview":          "概要",
		"csv_traffic_count":     "トラフィック証跡数",
		"csv_traffic_ids":       "トラフィック証跡ID",
		"section_traffic":       "関連トラフィック証跡",
		"traffic_meta":          "証跡バージョン: %d、バインディング数: %d。",
		"traffic_stale":         "証跡が変更されたため、詳細レポートの更新が必要です。",
		"traffic_item":          "%d. **証跡 #%d · %s**: `%s %s`、ステータスコード %d",
		"traffic_request":       "[リクエストメッセージ](evidence/%d/%d/request.http)",
		"traffic_response":      "[レスポンスメッセージ](evidence/%d/%d/response.http)",
	},
	"fr": {
		"report_title":          "Rapport de test d'intrusion : %s",
		"untitled_task":         "Tâche sans nom",
		"task_goal":             "Objectif de la tâche",
		"generated_at":          "Généré le",
		"section_summary":       "Résumé",
		"confirmed_findings":    "- Vulnérabilités confirmées : **%d**",
		"assets_label":          "Actifs : ",
		"section_findings":      "Vulnérabilités",
		"no_findings_note":      "_Aucune vulnérabilité confirmée lors de cette exécution._",
		"no_matching_note":      "Aucune vulnérabilité correspondante.",
		"poc_evidence":          "PoC / preuve :",
		"findings_report_title": "Rapport de synthèse des vulnérabilités",
		"findings_total":        "- **Total des vulnérabilités** : %d",
		"table_severity":        "Criticité",
		"table_count":           "Nombre",
		"sev_critical":          "Critique",
		"sev_high":              "Élevée",
		"sev_medium":            "Moyenne",
		"sev_low":               "Faible",
		"section_detail":        "Détail des vulnérabilités",
		"label_type":            "Type",
		"label_status":          "Statut",
		"label_task":            "Tâche associée",
		"label_found_at":        "Découverte le",
		"label_severity":        "Criticité",
		"evidence_label":        "Preuve :",
		"detailed_report":       "Rapport détaillé :",
		"detailed_report_section": "Rapport détaillé",
		"section_overview":      "Aperçu",
		"section_evidence":      "Preuve",
		"section_integrity":     "Intégrité du rapport",
		"unclassified":          "Non classé",
		"csv_id":                "ID",
		"csv_name":              "Nom",
		"csv_type":              "Type",
		"csv_severity":          "Criticité",
		"csv_status":            "Statut",
		"csv_task":              "Tâche associée",
		"csv_found_at":          "Découverte le",
		"csv_overview":          "Aperçu",
		"csv_traffic_count":     "Nombre de preuves de trafic",
		"csv_traffic_ids":       "IDs des preuves de trafic",
		"section_traffic":       "Preuves de trafic associées",
		"traffic_meta":          "Version de la preuve : %d, nombre de liaisons : %d.",
		"traffic_stale":         "La preuve a changé ; le rapport détaillé doit être régénéré.",
		"traffic_item":          "%d. **Preuve #%d · %s** : `%s %s`, code de statut %d",
		"traffic_request":       "[Message de requête](evidence/%d/%d/request.http)",
		"traffic_response":      "[Message de réponse](evidence/%d/%d/response.http)",
	},
}

// tr looks up the message key in the active language's table. Korean is the
// fallback for an unknown language code or a missing key, so a half-covered
// catalogue degrades to the historical Korean wording rather than an empty
// string. resolveLang guarantees the code is one of the six supported values,
// so the fallback only triggers on a catalogue entry forgotten by future edits.
func tr(key string) string {
	lang := resolveLang()
	if m, ok := catalog[lang]; ok {
		if v, ok := m[key]; ok && v != "" {
			return v
		}
	}
	return catalog["ko"][key]
}

// trf is tr with fmt.Sprintf applied. Kept separate so call sites read like the
// old hard-coded Fprintf lines.
func trf(key string, args ...any) string {
	return fmt.Sprintf(tr(key), args...)
}
