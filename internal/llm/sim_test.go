package llm

import (
	"strings"
	"testing"
)

func testSpecs(names ...string) []ToolSpec {
	var out []ToolSpec
	for _, n := range names {
		out = append(out, NewToolSpec(n, "", nil))
	}
	return out
}

// TestSimChat 轮次推进与工具白名单：罐头只调本轮下发的工具；收尾交付报告。
func TestSimChat(t *testing.T) {
	specs := testSpecs("submit_intent", "knowledge_search", "report_finding", "record_fact")

	// 起手：submit_intent + knowledge_search（都是无害工具）
	r1 := simChat(nil, specs)
	if len(r1.Choices) != 1 || len(r1.Choices[0].Message.ToolCalls) != 2 {
		t.Fatalf("起手应有 2 个工具调用")
	}
	if r1.Choices[0].Message.ToolCalls[0].Function.Name != "submit_intent" {
		t.Fatalf("第一个调用应为 submit_intent")
	}

	// 第 2 轮：report_finding
	r2 := simChat([]Message{{Role: "tool"}, {Role: "user"}}, specs)
	if len(r2.Choices[0].Message.ToolCalls) != 1 ||
		r2.Choices[0].Message.ToolCalls[0].Function.Name != "report_finding" {
		t.Fatalf("第 2 轮应为 report_finding")
	}

	// 第 3 轮：record_fact
	r3 := simChat([]Message{{Role: "tool"}, {Role: "tool"}}, specs)
	if r3.Choices[0].Message.ToolCalls[0].Function.Name != "record_fact" {
		t.Fatalf("第 3 轮应为 record_fact")
	}

	// 收尾：无工具调用，输出以 # 开头的完整报告
	r4 := simChat([]Message{{Role: "tool"}, {Role: "tool"}, {Role: "tool"}}, specs)
	if len(r4.Choices[0].Message.ToolCalls) != 0 {
		t.Fatalf("收尾不应有工具调用")
	}
	if !strings.HasPrefix(strings.TrimSpace(r4.Choices[0].Message.Content), "#") {
		t.Fatalf("收尾应输出 Markdown 报告")
	}
	if r4.Usage == nil || r4.Usage.TotalTokens == 0 {
		t.Fatalf("sim 应带 usage（token 记账口径不断）")
	}

	// 受限工具集（如 retester 只有只读工具）→ 直接给文本，不硬调不在册的工具
	limited := simChat(nil, testSpecs("http_fetch"))
	if len(limited.Choices[0].Message.ToolCalls) != 0 {
		t.Fatalf("不在册工具不应被调用")
	}

	// 无工具会话（报告生成/复盘）：直接文本
	pure := simChat(nil, nil)
	if pure.Choices[0].Message.Content == "" || len(pure.Choices[0].Message.ToolCalls) != 0 {
		t.Fatalf("无工具会话应直接返回文本")
	}
}
