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

// toolMsgs n 条工具结果消息（轮次推进测试用）。
func toolMsgs(n int) []Message {
	out := make([]Message, n)
	for i := range out {
		out[i] = Message{Role: "tool"}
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

	// 轮次按「工具结果总数」推进：起手 2 调用 → 结果数 2 时 report_finding
	// → 3 时 record_fact → 4 时闭合意图 → 5 时报告。
	reportFinding := func(n int) {
		t.Helper()
		r := simChat(toolMsgs(n), specs)
		if len(r.Choices[0].Message.ToolCalls) != 1 ||
			r.Choices[0].Message.ToolCalls[0].Function.Name != "report_finding" {
			t.Fatalf("%d 个结果后应为 report_finding", n)
		}
	}
	_ = reportFinding
	// 1 个结果（受限起手只发了 1 个调用）或 2 个（起手 2 调用）都进发现轮
	for _, n := range []int{1, 2} {
		reportFinding(n)
	}

	r3 := simChat(toolMsgs(3), specs)
	if r3.Choices[0].Message.ToolCalls[0].Function.Name != "record_fact" {
		t.Fatalf("3 个结果后应为 record_fact")
	}

	// 4 个结果：submit_intent 闭合起手意图（收工闸要求图上无 open 方向）
	r4 := simChat(toolMsgs(4), specs)
	if r4.Choices[0].Message.ToolCalls[0].Function.Name != "submit_intent" ||
		!strings.Contains(r4.Choices[0].Message.ToolCalls[0].Function.Arguments, `"status":"done"`) {
		t.Fatalf("4 个结果后应为闭合意图: %v", r4.Choices[0].Message.ToolCalls)
	}

	// 收尾：无工具调用，输出以 # 开头的完整报告
	r5 := simChat(toolMsgs(5), specs)
	if len(r5.Choices[0].Message.ToolCalls) != 0 {
		t.Fatalf("收尾不应有工具调用")
	}
	if !strings.HasPrefix(strings.TrimSpace(r5.Choices[0].Message.Content), "#") {
		t.Fatalf("收尾应输出 Markdown 报告")
	}
	if r5.Usage == nil || r5.Usage.TotalTokens == 0 {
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

// TestSimPlannerSession 图引擎规划器会话：首唤醒派发意图、次轮 prove_done
// （按 specs 里的 dispatch_intent/prove_done 判别角色）。
func TestSimPlannerSession(t *testing.T) {
	specs := testSpecs("dispatch_intent", "prove_done")
	r1 := simChat(nil, specs)
	if len(r1.Choices) == 0 || len(r1.Choices[0].Message.ToolCalls) != 1 ||
		r1.Choices[0].Message.ToolCalls[0].Function.Name != "dispatch_intent" {
		t.Fatalf("首唤醒应派发一个意图: %+v", r1.Choices)
	}
	r2 := simChat(toolMsgs(1), specs)
	if len(r2.Choices) == 0 || len(r2.Choices[0].Message.ToolCalls) != 1 ||
		r2.Choices[0].Message.ToolCalls[0].Function.Name != "prove_done" {
		t.Fatalf("次唤醒应 prove_done: %+v", r2.Choices)
	}
}
