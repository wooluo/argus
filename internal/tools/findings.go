package tools

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// ===== 漏洞上报/管理（对应 builtin/report_finding.py + manage_findings.py） =====
//
// 原版直连 SQLAlchemy；argus 节点体系下经 Reporter 落 server（去重由 server 侧负责）。

var sevSet = map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "info": true}

// ReportFindingTool report_finding：Agent 主动创建漏洞条目。
type ReportFindingTool struct{}

func (ReportFindingTool) Name() string { return "report_finding" }
func (ReportFindingTool) Description() string {
	return "创建（上报）一个新漏洞条目——凡是你通过工具验证确认的漏洞（注入回显、响应差异、" +
		"CSRF、XSS、信息泄露、配置错误等），**必须**用本工具入库。已有条目改状态才用 update_finding。" +
		"上报后系统自动去重（同名+同目标只保留一条）。**证据绑定**：http_fetch/web_login 的结果里带 " +
		"traffic_ref（如 T3）——在 evidence_refs 里引用它并摘录响应原文，平台会在服务端对绑定流量" +
		"逐字复核摘录，复核命中的发现才标 verified（poe≥3 时）。"
}
func (ReportFindingTool) Parameters() map[string]any {
	return Schema(map[string]any{
		"name":     Prop("string", "漏洞名称，如「DVWA 命令注入（exec 模块）」"),
		"severity": PropEnum("严重度", "critical", "high", "medium", "low", "info"),
		"target":   Prop("string", "漏洞位置 URL（尽量精确到参数）"),
		"detail":   Prop("string", "原理与影响描述（中文）"),
		"evidence": Prop("string", "关键证据原文（回显内容/响应差异摘录）"),
		"poc":      Prop("string", "复现请求（METHOD URL + 参数）"),
		"status":   PropEnum("已验证到证据即 confirmed，默认 confirmed", "confirmed", "pending"),
		"poe": Prop("integer", "证明强度自评 0-4：0=仅推测；1=扫描器告警未复核；2=间接特征（行为差异/旁证）；"+
			"3=响应原文回显/明确差异；4=可稳定复现的完整利用链。平台按它决定 verified 标注（≥3 且摘录复核命中）"),
		"evidence_refs": map[string]any{
			"type": "array",
			"description": "证据绑定列表（可选但强烈建议）：ref 填 http_fetch/web_login 返回的 traffic_ref（T 编号），" +
				"quote 填该响应正文里的原文摘录（服务端逐字复核），role 填 request/response/corroboration（缺省 response）。" +
				"最多 4 条",
			"items": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"ref":   Prop("string", "流量编号，如 T3"),
					"quote": Prop("string", "该流量响应正文中的原文摘录（逐字复制，勿改写）"),
					"role":  PropEnum("证据角色", "response", "request", "corroboration"),
				},
				"required": []string{"ref", "quote"},
			},
		},
	}, "name", "severity", "target", "detail")
}
func (ReportFindingTool) Execute(ctx context.Context, args map[string]any, tc *Context) (string, error) {
	name := strings.TrimSpace(ArgString(args, "name", ""))
	target := strings.TrimSpace(ArgString(args, "target", ""))
	if name == "" || target == "" {
		return "", Errorf("name 与 target 必填")
	}
	severity := ArgString(args, "severity", "high")
	if !sevSet[severity] {
		return "", Errorf("severity 必须是 critical/high/medium/low/info")
	}
	status := ArgString(args, "status", "confirmed")
	if status != "confirmed" && status != "pending" {
		status = "confirmed"
	}
	f := Finding{
		Name:     Truncate(name, 256),
		Severity: severity,
		Target:   Truncate(target, 512),
		Detail:   Truncate(ArgString(args, "detail", ""), 20000),
		Evidence: Truncate(ArgString(args, "evidence", ""), 20000),
		PoC:      Truncate(ArgString(args, "poc", ""), 20000),
		Source:   "agent",
		Status:   status,
	}
	// POE 证明强度自评（钳到 0-4）
	if p := ArgInt(args, "poe", 0); p >= 0 && p <= 4 {
		f.POE = p
	}
	// 证据绑定（最多 4 条；quote 截断防爆）
	for _, e := range parseEvidenceRefs(args) {
		f.EvidenceRefs = append(f.EvidenceRefs, e)
	}
	// 三轴指纹 + 逐字证据校验（finding_fp.go）：指纹用于节点/server 双端归并
	// 改名重复上报；proof 记录证据强度，随发现入库在报告里展示。
	f.Fingerprint = FindingFingerprint(f)
	proof := tc.VerifyEvidence(f.Evidence)
	f.Proof = proof
	fid, err := tc.Reporter.SaveFinding(ctx, f)
	if err != nil {
		return "", err
	}
	proofNote := ""
	switch proof {
	case "verbatim":
		proofNote = "证据已逐字命中最近录制的响应原文（proof=verbatim）。"
	case "normalized":
		proofNote = "证据经空白归一后命中响应原文（proof=normalized）。"
	default:
		proofNote = "⚠ 证据未在最近录制的 HTTP 响应原文中命中（proof 为空）。" +
			"若证据来自 kali/nuclei 等外部工具输出属正常；若来自 http_fetch 的响应，" +
			"请核对摘录是否为真实回显——编造或臆测的证据会在报告里失去证明强度标注。"
	}
	bindNote := ""
	if n := len(f.EvidenceRefs); n > 0 {
		bindNote = fmt.Sprintf("已绑定 %d 条流量证据（服务端复核后定 verified/unverified）。", n)
	}
	return MustJSON(map[string]any{
		"ok": true, "finding_id": fid, "proof": proof, "poe": f.POE,
		"note": "已入库（同名同目标或同指纹只保留一条）。" + proofNote + bindNote +
			"接下来用 finding_step 记录利用链步骤、update_finding 更新状态",
	}), nil
}

// parseEvidenceRefs 解析 report_finding/update_finding 的 evidence_refs 参数
// （模型常把 ref 传成数字或漏 role；宽容解析，quote 截断 4096）。
func parseEvidenceRefs(args map[string]any) []EvidenceBinding {
	raw, ok := args["evidence_refs"].([]any)
	if !ok {
		return nil
	}
	var out []EvidenceBinding
	for _, it := range raw {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		// ref 宽容解析：模型常传数字（T 编号的 n）
		ref := strings.TrimSpace(ArgString(m, "ref", ""))
		if ref == "" {
			if n := ArgInt(m, "ref", 0); n > 0 {
				ref = strconv.Itoa(n)
			}
		}
		quote := strings.TrimSpace(ArgString(m, "quote", ""))
		if ref == "" || quote == "" {
			continue
		}
		role := ArgString(m, "role", "response")
		if role != "request" && role != "response" && role != "corroboration" {
			role = "response"
		}
		out = append(out, EvidenceBinding{
			Ref: Truncate(ref, 32), Quote: Truncate(quote, 4096), Role: role,
		})
		if len(out) >= 4 {
			break
		}
	}
	return out
}

func init() { Register(ReportFindingTool{}) }

// UpdateFindingTool update_finding：更新已有条目状态（对应 manage_findings.py）。
type UpdateFindingTool struct{}

func (UpdateFindingTool) Name() string { return "update_finding" }
func (UpdateFindingTool) Description() string {
	return "更新**已存在**漏洞条目的状态（确认为真 confirmed / 误报 false_positive）。" +
		"⚠ 只能更新漏洞库里已有的条目；你新验证出来的漏洞请先用 report_finding 创建入库，" +
		"再用本工具或 finding_step 补充。"
}
func (UpdateFindingTool) Parameters() map[string]any {
	return Schema(map[string]any{
		"finding_id": Prop("integer", "漏洞 ID"),
		"status":     PropEnum("目标状态", "confirmed", "false_positive"),
		"note":       Prop("string", "验证说明 / 误报原因：写清依据（复核了什么、看到什么），会附在该条目的详情里"),
		"poe":        Prop("integer", "修正证明强度自评 0-4（可选；report_finding 时已评过则无需重复）"),
		"evidence_refs": map[string]any{
			"type":        "array",
			"description": "补充证据绑定（可选）：ref 填 http_fetch/web_login 返回的 traffic_ref（T 编号），quote 为响应正文原文摘录。整体替换该条目原有绑定",
			"items": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"ref":   Prop("string", "流量编号，如 T3"),
					"quote": Prop("string", "响应正文中的原文摘录"),
					"role":  PropEnum("证据角色", "response", "request", "corroboration"),
				},
			},
		},
	}, "finding_id", "status", "note")
}
func (UpdateFindingTool) Execute(ctx context.Context, args map[string]any, tc *Context) (string, error) {
	fid := int64(ArgInt(args, "finding_id", 0))
	status := ArgString(args, "status", "")
	if status != "confirmed" && status != "false_positive" {
		return "", Errorf("status 只能是 confirmed 或 false_positive")
	}
	note := ArgString(args, "note", "")
	patch := map[string]any{"status": status}
	if note != "" {
		patch["note"] = note
	}
	if _, ok := args["poe"]; ok {
		if p := ArgInt(args, "poe", 0); p >= 0 && p <= 4 {
			patch["poe"] = p
		}
	}
	if refs := parseEvidenceRefs(args); len(refs) > 0 {
		patch["evidence_refs"] = refs
	}
	if err := tc.Reporter.UpdateFinding(ctx, fid, patch); err != nil {
		return "", err
	}
	return MustJSON(map[string]any{
		"ok": true, "finding_id": fid, "status": status,
		"note": "状态与验证说明已写回该条目，并同步到 server 的发现库",
	}), nil
}

func init() { Register(UpdateFindingTool{}) }
