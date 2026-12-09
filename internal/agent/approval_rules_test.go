package agent

import (
	"context"
	"testing"

	"github.com/wooluo/argus/internal/llm"
	"github.com/wooluo/argus/internal/tools"
)

// callOf 构造 ToolCall（Function 是匿名结构，字面量写法别扭）。
func callOf(name, args string) llm.ToolCall {
	var c llm.ToolCall
	c.Function.Name = name
	c.Function.Arguments = args
	return c
}

// TestCheckApprovalRuleActions 规则 allow/deny 的门行为：deny 直接拦截、
// allow 直接放行，都不触发人工门；无命中且不在名单时放行；名单命中走人工门。
func TestCheckApprovalRuleActions(t *testing.T) {
	tc := &tools.Context{
		Scope:    anyScopeAgent{},
		Reporter: nilReporter{},
		Extra: map[string]any{
			"approval_rules": []tools.ApprovalRule{
				{Name: "deny-rm", MatchType: "arg_contains", Pattern: "rm -rf", Action: "deny"},
				{Name: "allow-nmap", Tool: "kali_exec", MatchType: "argv_prefix", Pattern: `["nmap","-sn"]`, Action: "allow"},
			},
			"approval_gate": denyGate{},
		},
	}
	a := New(nil, Options{Stage: "test"}, nil, tc)

	// deny：直接 BLOCKED，不应触发人工门
	msg, blocked := a.checkApproval(context.Background(),
		callOf("run_script", `{"script":"rm -rf x"}`),
		map[string]any{"script": "rm -rf x"})
	if !blocked || msg == "" {
		t.Errorf("deny 规则应直接拦截: blocked=%v msg=%q", blocked, msg)
	}
	// allow：直接放行（人工门永拒，若误走会被拦下暴露）
	if _, blocked := a.checkApproval(context.Background(),
		callOf("kali_exec", `{"cmd":"nmap -sn x"}`),
		map[string]any{"cmd": "nmap -sn x"}); blocked {
		t.Error("allow 规则应直接放行")
	}
	// 不命中规则也不在名单：放行
	if _, blocked := a.checkApproval(context.Background(),
		callOf("http_fetch", `{"url":"http://t"}`),
		map[string]any{"url": "http://t"}); blocked {
		t.Error("未配置审批的调用应放行")
	}
	// 名单命中 + 人工门拒绝：拦截
	tc.Extra["approvals_require"] = []string{"sqlmap_detect"}
	if _, blocked := a.checkApproval(context.Background(),
		callOf("sqlmap_detect", `{"url":"http://t"}`),
		map[string]any{"url": "http://t"}); !blocked {
		t.Error("名单命中且人工拒绝应拦截")
	}
}

// anyScopeAgent 放行一切（agent 包内的范围桩）。
type anyScopeAgent struct{}

func (anyScopeAgent) CheckHost(string) bool   { return true }
func (anyScopeAgent) CheckURL(string) bool    { return true }
func (anyScopeAgent) EnsureHost(string) error { return nil }
func (anyScopeAgent) EnsureURL(string) error  { return nil }
func (anyScopeAgent) Describe() string        { return "test" }

// nilReporter 无 Reporter（checkApproval 的日志分支判 nil）。
type nilReporter struct{}

func (nilReporter) SaveAsset(context.Context, string, string, map[string]any) {}
func (nilReporter) SaveFinding(context.Context, tools.Finding) (int64, error) {
	return 0, nil
}
func (nilReporter) UpdateFinding(context.Context, int64, map[string]any) error { return nil }
func (nilReporter) SaveEvidence(context.Context, string, string, map[string]any) {
}
func (nilReporter) SaveTraffic(context.Context, string, string, string, int, string, string, string) int64 {
	return 0
}
func (nilReporter) SaveSession(context.Context, string, string, map[string]string) {}
func (nilReporter) SaveKnowledge(context.Context, tools.Knowledge) error           { return nil }
func (nilReporter) SearchKnowledge(context.Context, string, int) []map[string]any  { return nil }
func (nilReporter) AddGraphNode(context.Context, tools.GraphNode) (int64, error)   { return 0, nil }
func (nilReporter) Log(context.Context, string, string, string)                    {}
func (nilReporter) LLMDesc() string                                                { return "test" }

// denyGate 永拒的人工门。
type denyGate struct{}

func (denyGate) Request(context.Context, string, map[string]any, string) bool { return false }
