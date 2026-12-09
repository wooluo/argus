package tools

import (
	"testing"
)

// TestApprovalRuleMatching 四种匹配语义：name / arg_contains / arg_regex /
// argv_prefix（只认单一简单命令，前缀授权不能被管道/包装命令继承）。
func TestApprovalRuleMatching(t *testing.T) {
	cases := []struct {
		name, matchType, pattern, tool string
		args                           map[string]any
		want                           bool
	}{
		{"name 命中", "name", "", "http_fetch", nil, true},
		{"name 限定工具", "name", "", "http_fetch", nil, true},
		{"contains 命中", "arg_contains", "admin", "http_fetch", map[string]any{"url": "http://t/admin"}, true},
		{"contains 未命中", "arg_contains", "zzz", "http_fetch", map[string]any{"url": "http://t/a"}, false},
		{"regex 命中", "arg_regex", `id=\d+`, "http_fetch", map[string]any{"url": "http://t/?id=42"}, true},
		{"argv 前缀命中", "argv_prefix", `["nmap","-sn"]`, "kali_exec", map[string]any{"cmd": "nmap -sn 10.0.0.0/24"}, true},
		{"argv 前缀不全", "argv_prefix", `["nmap","-sV"]`, "kali_exec", map[string]any{"cmd": "nmap -sn 10.0.0.0/24"}, false},
		{"argv 管道不命中", "argv_prefix", `["nmap"]`, "kali_exec", map[string]any{"cmd": "nmap -sn x | sh"}, false},
		{"argv 重定向不命中", "argv_prefix", `["cat"]`, "kali_exec", map[string]any{"cmd": "cat /etc/passwd > /tmp/x"}, false},
		{"argv 命令替换不命中", "argv_prefix", `["echo"]`, "kali_exec", map[string]any{"cmd": "echo $(rm -rf /)"}, false},
		{"argv 无命令参数不命中", "argv_prefix", `["curl"]`, "http_fetch", map[string]any{"url": "http://t"}, false},
	}
	for _, c := range cases {
		r := ApprovalRule{Name: c.name, Tool: "", MatchType: c.matchType, Pattern: c.pattern, Action: "ask"}
		if c.name == "name 限定工具" {
			r.Tool = "http_fetch"
		}
		if got := r.Matches(c.tool, c.args); got != c.want {
			t.Errorf("%s: Matches = %v, want %v", c.name, got, c.want)
		}
	}
	// 工具限定
	r := ApprovalRule{Tool: "kali_exec", MatchType: "name", Action: "ask"}
	if r.Matches("http_fetch", nil) {
		t.Error("tool 限定的规则不应命中其它工具")
	}
}

// TestEvaluateApprovalRules 首条命中即裁决、无命中回落名单。
func TestEvaluateApprovalRules(t *testing.T) {
	rules := []ApprovalRule{
		{Name: "nmap-ok", Tool: "kali_exec", MatchType: "argv_prefix", Pattern: `["nmap","-sn"]`, Action: "allow"},
		{Name: "deny-rm", Tool: "", MatchType: "arg_contains", Pattern: "rm -rf", Action: "deny"},
	}
	if r, ok := EvaluateApprovalRules(rules, "kali_exec", map[string]any{"cmd": "nmap -sn x"}); !ok || r.Action != "allow" {
		t.Errorf("应命中 allow 规则: %+v ok=%v", r, ok)
	}
	if r, ok := EvaluateApprovalRules(rules, "run_script", map[string]any{"script": "rm -rf /tmp/x"}); !ok || r.Action != "deny" {
		t.Errorf("应命中 deny 规则: %+v ok=%v", r, ok)
	}
	if _, ok := EvaluateApprovalRules(rules, "http_fetch", map[string]any{"url": "http://t"}); ok {
		t.Error("无命中应返回 false")
	}
}

// TestRiskScore 确定性风险分级：工具静态分类 + 参数关键词加权。
func TestRiskScore(t *testing.T) {
	if got := RiskScore("kali_exec", map[string]any{"cmd": "nmap -sV x"}); got != "high" {
		t.Errorf("kali_exec = %s, want high", got)
	}
	if got := RiskScore("http_fetch", map[string]any{"url": "http://t"}); got != "low" {
		t.Errorf("http_fetch = %s, want low", got)
	}
	if got := RiskScore("nmap_scan", map[string]any{"target": "x"}); got != "medium" {
		t.Errorf("nmap_scan = %s, want medium", got)
	}
	if got := RiskScore("run_script", map[string]any{"script": "sqlmap -u x --dump"}); got != "high" {
		t.Errorf("--dump 关键词应升 high: %s", got)
	}
}
