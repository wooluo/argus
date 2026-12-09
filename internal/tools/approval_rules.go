package tools

// approval_rules.go: 审批规则引擎（参考 ARTEX approval-gate 的 argv 前缀语法
// 与裁决归因语义，原创实现）。规则存 settings approvals.rules、随 Poll 下发，
// 节点在 agent 执行前评估——allow 直接放行、deny 直接拦截（都不再等人）、
// ask / 名单命中转人工。每次自动裁决都落审计（decision_source=rule）。
//
// argv_prefix 只匹配「单一简单命令」：命令含管道/列表/重定向/命令替换/子 shell
// 等元字符时一律不命中——前缀授权绝不能被包装命令继承（`bash -c "rm -rf /"`
// 不该命中 `["bash"]` 前缀）。

import (
	"encoding/json"
	"regexp"
	"strings"
)

// ApprovalRule 一条审批规则。
type ApprovalRule struct {
	Name      string `json:"name"`       // 规则名（审计里显示 rule:<name>）
	Tool      string `json:"tool"`       // 工具名；空 = 匹配所有工具
	MatchType string `json:"match_type"` // name | arg_contains | arg_regex | argv_prefix
	Pattern   string `json:"pattern"`    // name: 无用；arg_contains: 子串；arg_regex: 正则；argv_prefix: JSON 数组 1-8 tokens
	Action    string `json:"action"`     // allow | deny | ask
}

// EvaluateApprovalRules 按配置顺序评估，首条命中即返回（allow/deny/ask）。
// 无命中返回 (nil, false)——调用方回落「名单 + 人工门」路径。
func EvaluateApprovalRules(rules []ApprovalRule, tool string, args map[string]any) (ApprovalRule, bool) {
	for _, r := range rules {
		if !r.Matches(tool, args) {
			continue
		}
		switch r.Action {
		case "allow", "deny", "ask":
			return r, true
		}
	}
	return ApprovalRule{}, false
}

// Matches 规则是否命中本次工具调用。
func (r ApprovalRule) Matches(tool string, args map[string]any) bool {
	if r.Tool != "" && r.Tool != tool {
		return false
	}
	switch r.MatchType {
	case "", "name":
		return true
	case "arg_contains":
		return r.Pattern != "" && argsContain(args, r.Pattern)
	case "arg_regex":
		if r.Pattern == "" {
			return false
		}
		re, err := regexp.Compile(r.Pattern)
		return err == nil && re.MatchString(argsText(args))
	case "argv_prefix":
		return argvPrefixMatch(r.Pattern, args)
	}
	return false
}

// argsContain 任一字符串参数值包含子串。
func argsContain(args map[string]any, sub string) bool {
	sub = strings.ToLower(sub)
	for _, v := range args {
		if s, ok := v.(string); ok && strings.Contains(strings.ToLower(s), sub) {
			return true
		}
	}
	return false
}

// argsText 全部字符串参数拼接（正则匹配面）。
func argsText(args map[string]any) string {
	var parts []string
	for _, v := range args {
		if s, ok := v.(string); ok {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, " ")
}

// commandOf 取命令类工具的命令串（kali_exec/run_script/exploitdb_fetch 等）。
func commandOf(args map[string]any) string {
	for _, k := range []string{"cmd", "command", "script", "shell"} {
		if s, ok := args[k].(string); ok && strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

// shellMetachars 简单命令不允许出现的元字符（成串出现即视为复合命令）。
var shellMetachars = []string{"|", "&", ";", "`", "$(", "${", "<", ">", "\n", "&&", "||"}

// isSimpleCommand 是否为单一简单命令（无管道/列表/重定向/替换/子 shell）。
func isSimpleCommand(cmd string) bool {
	for _, m := range shellMetachars {
		if strings.Contains(cmd, m) {
			return false
		}
	}
	return true
}

// argvPrefixMatch argv 前缀匹配：pattern 是 JSON 字符串数组（1-8 个 token），
// 命令必须是单一简单命令且其 token 序列以前缀开头。
func argvPrefixMatch(pattern string, args map[string]any) bool {
	var tokens []string
	if err := json.Unmarshal([]byte(pattern), &tokens); err != nil ||
		len(tokens) == 0 || len(tokens) > 8 {
		return false
	}
	cmd := commandOf(args)
	if cmd == "" || !isSimpleCommand(cmd) {
		return false
	}
	argv := strings.Fields(cmd)
	if len(argv) < len(tokens) {
		return false
	}
	for i, t := range tokens {
		if argv[i] != t {
			return false
		}
	}
	return true
}

// ---------- 风险评分（待审批条目的确定性分级） ----------

// highRiskTools 命令执行 / 利用类：默认高风险。
var highRiskTools = map[string]bool{
	"kali_exec": true, "run_script": true, "sqlmap_detect": true,
	"kali_install": true,
}

// lowRiskTools 只读侦察类：默认低风险。
var lowRiskTools = map[string]bool{
	"http_fetch": true, "http_alive": true, "web_crawl": true, "js_extract": true,
	"url_history": true, "wayback_history": true, "doc_metadata": true,
	"ip_intel": true, "email_intel": true, "username_hunt": true, "osint_lookup": true,
	"github_search": true, "github_fetch": true, "exploitdb_search": true, "msf_search": true,
	"fofa_search": true, "graph_overview": true, "knowledge_search": true, "skill_get": true,
	"subfinder": true, "httpx_probe": true, "katana_crawl": true, "payload_search": true,
}

// riskKeywords 参数里的破坏性/提权关键词：命中升级为高。
var riskKeywords = []string{
	"rm -rf", "mkfs", "shutdown", "reboot", "dd if=", "> /dev/sd", ":(){",
	"--dump", "--os-shell", "--os-pwn", "chmod 777", "useradd", "passwd ",
	"echo \"\" > /etc", "crontab", "/etc/shadow", "id_rsa",
}

// RiskScore 确定性风险分级（low/medium/high）：工具静态分类 + 参数关键词加权。
// 只影响待审批列表的展示排序，不影响放行逻辑。
func RiskScore(tool string, args map[string]any) string {
	text := strings.ToLower(argsText(args))
	for _, k := range riskKeywords {
		if strings.Contains(text, k) {
			return "high"
		}
	}
	switch {
	case highRiskTools[tool]:
		return "high"
	case lowRiskTools[tool]:
		return "low"
	default:
		return "medium"
	}
}
