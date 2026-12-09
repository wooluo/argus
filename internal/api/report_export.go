package api

// report_export.go: 报告的结构化导出（借鉴 redcell 报告导出矩阵，原创实现）。
//   - SARIF 2.1.0：直接进 GitHub Code Scanning / 企业扫描器生态；
//     severity 映射 critical|high→error、medium→warning、low|info→note；
//     误报（false_positive）不进结果集；每条结果带 PoC/证据摘要与状态属性。
//   - JSON：项目 + 发现 + 资产统计的结构化打包，留给 SIEM/工单等下游对接。
//
// 挂在既有 ExportReport 的 format 参数上（GET /api/projects/{id}/report/export?format=sarif|json）。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/wooluo/argus/internal/store"
)

// sarifLevel 严重度 → SARIF level。
func sarifLevel(sev string) string {
	switch sev {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

// sarifRuleID 发现名 → 稳定的规则 ID（非字母数字折叠成连字符）。
func sarifRuleID(name string) string {
	var b strings.Builder
	lastHyphen := true
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastHyphen = false
		} else if !lastHyphen {
			b.WriteByte('-')
			lastHyphen = true
		}
	}
	id := strings.Trim(b.String(), "-")
	if id == "" {
		return "finding"
	}
	return id
}

// buildSARIF 从项目发现构建 SARIF 2.1.0 文档。
func (a *API) buildSARIF(projectID int64) (map[string]any, error) {
	var name string
	_ = a.DB.QueryRow(`SELECT COALESCE(name,'') FROM projects WHERE id=?`, projectID).Scan(&name)
	type sarifFinding struct {
		ID, Name, Severity, Target, Detail, Evidence, Status string
		POE                                                  int
		Proof, Verification                                  string
	}
	var rows []sarifFinding
	rrows, err := a.DB.Query(`SELECT id,name,severity,COALESCE(target,''),COALESCE(detail,''),COALESCE(evidence,''),status,poe,COALESCE(proof,''),COALESCE(verification,'')
		FROM findings WHERE project_id=? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rrows.Close()
	for rrows.Next() {
		var f sarifFinding
		if err := rrows.Scan(&f.ID, &f.Name, &f.Severity, &f.Target, &f.Detail, &f.Evidence, &f.Status, &f.POE, &f.Proof, &f.Verification); err != nil {
			return nil, err
		}
		rows = append(rows, f)
	}

	ruleIndex := map[string]int{} // ruleID → rules 序号
	rules := []map[string]any{}
	results := []map[string]any{} // 空结果也要序列化为 [] 而非 null（SARIF 规范）
	for _, f := range rows {
		if f.Status == "false_positive" {
			continue // 误报不进 SARIF（GitHub 会当成需要修的问题）
		}
		rid := sarifRuleID(f.Name)
		if _, seen := ruleIndex[rid]; !seen {
			ruleIndex[rid] = len(rules)
			rules = append(rules, map[string]any{
				"id":               rid,
				"shortDescription": map[string]any{"text": f.Name},
				"helpUri":          "https://cwe.mitre.org/", // 类别级参考；逐条 CWE 需要分类模型，暂不做
			})
		}
		// 位置：target 是 URL 时给 uri（GitHub 要求仓库相对或绝对 URI；外部
		// 绝对 URI 合法），纯主机/网段目标放在 properties 里
		uri := f.Target
		if u, perr := url.Parse(f.Target); perr == nil && u.Host != "" {
			uri = u.String()
		}
		msg := fmt.Sprintf("[%s] %s @ %s", strings.ToUpper(f.Severity), f.Name, f.Target)
		if f.Detail != "" {
			msg += "\n" + runesPrefix(f.Detail, 500)
		}
		if f.Evidence != "" {
			msg += "\n证据: " + runesPrefix(f.Evidence, 300)
		}
		if f.Verification == "verified" {
			msg += "\n证明强度: 服务端已逐字复核绑定流量（POE " + fmt.Sprint(f.POE) + "）"
		} else if f.Verification == "unverified" {
			msg += "\n证明强度: 证据绑定未逐字命中（POE " + fmt.Sprint(f.POE) + "）"
		}
		results = append(results, map[string]any{
			"ruleId":  rid,
			"level":   sarifLevel(f.Severity),
			"message": map[string]any{"text": msg},
			"locations": []map[string]any{{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{"uri": uri},
				},
			}},
			"properties": map[string]any{
				"finding_id":   f.ID,
				"severity":     f.Severity,
				"status":       f.Status,
				"target":       f.Target,
				"needs_review": f.Status == "pending" || f.Status == "",
				// 证据链（ARTEX evidence-first 语义）：POE 自评 + 逐字校验 +
				// 服务端绑定复核结论，消费方可按 proof-strength 过滤
				"poe":          f.POE,
				"proof":        f.Proof,
				"verification": f.Verification,
			},
		})
	}

	return map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{
				"driver": map[string]any{
					"name":           "argus",
					"informationUri": "https://github.com/wooluo/argus",
					"rules":          rules,
					"organization":   name,
				},
			},
			"properties": map[string]any{
				"project_id":   projectID,
				"project_name": name,
				"generated_at": time.Now().UTC().Format(time.RFC3339),
				"note":         "AI 渗透测试结果：pending 状态的发现未经人工复现，needs_review=true",
			},
			"results": results,
		}},
	}, nil
}

// buildReportJSON 项目结果的结构化打包（发现 + 资产统计 + 任务清单）。
func (a *API) buildReportJSON(projectID int64) (map[string]any, error) {
	out := map[string]any{"generated_at": time.Now().UTC().Format(time.RFC3339)}

	var pname, pdesc string
	if err := a.DB.QueryRow(`SELECT COALESCE(name,''),COALESCE(description,'') FROM projects WHERE id=?`, projectID).
		Scan(&pname, &pdesc); err == nil {
		out["project"] = map[string]any{"id": projectID, "name": pname, "description": pdesc}
	}

	findings := []store.Finding{}
	frows, err := a.DB.Query(`SELECT id,project_id,name,severity,target,COALESCE(detail,''),COALESCE(evidence,''),COALESCE(poc,''),status,read_at,source,created_at,COALESCE(proof,''),poe,COALESCE(verification,'') FROM findings WHERE project_id=? ORDER BY id DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer frows.Close()
	for frows.Next() {
		var f store.Finding
		var readAt sqlNull
		if err := frows.Scan(&f.ID, &f.ProjectID, &f.Name, &f.Severity, &f.Target, &f.Detail, &f.Evidence, &f.PoC, &f.Status, &readAt, &f.Source, &f.CreatedAt, &f.Proof, &f.POE, &f.Verification); err != nil {
			return nil, err
		}
		f.ReadAt = readAt.value()
		f.MarkUnread()
		findings = append(findings, f)
	}
	out["findings"] = findings

	// 资产类型统计（全量资产太重，统计 + 类型计数）
	stats := map[string]int{}
	arows, err := a.DB.Query(`SELECT type, COUNT(*) FROM assets WHERE project_id=? GROUP BY type`, projectID)
	if err != nil {
		return nil, err
	}
	defer arows.Close()
	total := 0
	for arows.Next() {
		var typ string
		var n int
		if arows.Scan(&typ, &n) == nil {
			stats[typ] = n
			total += n
		}
	}
	out["assets"] = map[string]any{"total": total, "by_type": stats}
	return out, nil
}

// exportSARIF / exportJSON 的响应写出（Attachment 下载）。
func writeExport(w http.ResponseWriter, name, ext, contentType string, v any) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%s.%s", name, ext))
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
