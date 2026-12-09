package llm

// sim.go: 演练模式（ARGUS_SIM=1，借鉴 redcell sim 思路，原创实现）。
// LLM 层回放罐头响应：不调用模型、不发起任何网络请求——用于演示/录屏、
// CI 冒烟与全链路联调。脚本按对话中的工具结果条数推进：
//
//	0 条 → 起手：submit_intent + knowledge_search（只写探索图/查本地库，零目标流量）
//	1 条 → report_finding（演示发现入库与 proof 标注）
//	2 条 → record_fact（收尾写回）
//	≥3 条 / 无工具调用 → 输出最终 Markdown 报告
//
// 罐头只调用本轮 specs 里真实存在的工具。sim 的意义就是「不开真枪」。

import (
	"os"
	"strconv"
	"strings"
)

var simMode = strings.EqualFold(os.Getenv("ARGUS_SIM"), "1") ||
	strings.EqualFold(os.Getenv("ARGUS_SIM"), "true") ||
	strings.EqualFold(os.Getenv("ARGUS_SIM"), "on")

// SimEnabled 演练模式是否开启。
func SimEnabled() bool { return simMode }

// simToolCall 构造一个罐头工具调用。
func simToolCall(id, name, argsJSON string) ToolCall {
	tc := ToolCall{ID: id, Type: "function"}
	tc.Function.Name = name
	tc.Function.Arguments = argsJSON
	return tc
}

// hasSpec 本轮 specs 里是否有该工具（罐头只调用真实下发的工具）。
func hasSpec(specs []ToolSpec, name string) bool {
	for _, s := range specs {
		if s.Function.Name == name {
			return true
		}
	}
	return false
}

// simResp 统一构造罐头响应（估算 usage，token 记账口径不断）。
func simResp(round int, content string, calls ...ToolCall) *ChatResp {
	resp := &ChatResp{
		Usage: &Usage{PromptTokens: 100 + 20*round, CompletionTokens: 30 + 10*len(calls), TotalTokens: 130 + 20*round + 10*len(calls)},
	}
	ch := struct {
		Message struct {
			Role      string     `json:"role"`
			Content   string     `json:"content"`
			ToolCalls []ToolCall `json:"tool_calls"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	}{}
	ch.Message.Role = "assistant"
	ch.Message.Content = content
	ch.Message.ToolCalls = calls
	if len(calls) > 0 {
		ch.FinishReason = "tool_calls"
	} else {
		ch.FinishReason = "stop"
	}
	resp.Choices = append(resp.Choices, ch)
	return resp
}

const simReport = `# 演练模式测试报告

> 本报告由 ARGUS_SIM=1 演练模式生成：模型与工具均为罐头回放，未对任何目标发起请求。
> 用途：界面演示、录屏、CI 冒烟与全链路联调。

## 概述
演练任务在本地回放环境中跑通了「领取任务 → 组装任务书 → Agent 循环 → 探索图写回 → 发现入库 → 报告生成」的完整链路。所有数据都是演示数据，不代表任何真实目标的测试结果。

## 资产统计
- 授权范围：演练模式（无真实目标）
- 录制流量：0（sim 模式不发起网络请求）

## 漏洞汇总
| 编号 | 名称 | 严重度 | 目标 | 状态 |
|---|---|---|---|---|
| 1 | 演练：演示发现（sim） | low | simulated.local | confirmed（proof 演示标注） |

## 漏洞详情
### 演练：演示发现（sim）
- 描述：演练模式构造的演示条目，用于验证发现链路（入库、去重、指纹、证据校验、报告渲染）。
- 危害：无——这不是真实漏洞。
- 证据：simulated-evidence-marker（演示标记）
- 复现：无真实复现路径。

## 待核实
无。

## 总结与整体安全建议
演练链路全部环节正常即代表平台健康。真实任务请关闭 ARGUS_SIM。`

// simChat 生成罐头响应（Client.Chat 顶层拦截）。
func simChat(messages []Message, specs []ToolSpec) *ChatResp {
	// 统计对话里的工具结果条数 → 轮次
	toolResults := 0
	for _, m := range messages {
		if m.Role == "tool" {
			toolResults++
		}
	}
	// 无工具会话（报告生成/审查/复盘）：直接给一段可用的文本
	if len(specs) == 0 {
		return simResp(3, simReport)
	}
	// 图引擎规划器会话（只有 dispatch_intent / prove_done 两个工具）：
	// 首唤醒派发一个意图，之后声明收工
	if hasSpec(specs, "dispatch_intent") && hasSpec(specs, "prove_done") {
		if toolResults == 0 {
			return simResp(1, "演练模式规划器：派发一个演练意图（sim）。",
				simToolCall("sim-plan-1", "dispatch_intent",
					`{"text":"[sim] 演练：验证图引擎派发→认领→闭合链路","assets":[]}`))
		}
		return simResp(toolResults+1, "演练模式规划器：演练意图已闭合，声明收工（sim）。",
			simToolCall("sim-plan-done", "prove_done", `{}`))
	}
	// 轮次推进按「工具结果总数」计（一轮可能发多个调用，不能按 1 次/轮假设）：
	// 起手（意图+知识检索）→ 发现入库 → 事实写回 → 闭合意图 → 交报告。
	// 每一步的工具调用都要在 specs 里真实存在（受限工具集自动降级）。
	switch {
	case toolResults == 0:
		var calls []ToolCall
		if hasSpec(specs, "submit_intent") {
			calls = append(calls, simToolCall("sim-1", "submit_intent",
				`{"text":"[sim] 演练：验证探索图写回与任务链路","assets":[]}`))
		}
		if hasSpec(specs, "knowledge_search") {
			calls = append(calls, simToolCall("sim-2", "knowledge_search",
				`{"query":"演练","limit":3}`))
		}
		if len(calls) == 0 {
			return simResp(1, "演练模式推进中（sim round "+strconv.Itoa(1)+"，本轮无可调工具）。")
		}
		return simResp(1, "演练模式起手：登记意图并检索知识库（sim）。", calls...)
	case toolResults <= 2 && hasSpec(specs, "report_finding"):
		return simResp(2, "演练模式：构造演示发现入库（sim，非真实漏洞）。",
			simToolCall("sim-3", "report_finding",
				`{"name":"演练：演示发现（sim）","severity":"low","target":"http://simulated.local/",`+
					`"detail":"演练模式构造的演示条目：验证发现入库、去重指纹与 proof 标注链路。非真实漏洞。",`+
					`"evidence":"simulated-evidence-marker","poc":"GET http://simulated.local/ （sim 演示数据）","status":"confirmed"}`))
	case toolResults == 3 && hasSpec(specs, "record_fact"):
		return simResp(3, "演练模式：写回事实节点（sim）。",
			simToolCall("sim-4", "record_fact",
				`{"text":"[sim] 演示发现已入库，链路验证完成","state":"done"}`))
	case toolResults == 4 && hasSpec(specs, "submit_intent"):
		// 闭合起手登记的意图（0-open-intent 收工闸要求图上无 open 方向才能收工）
		return simResp(4, "演练模式：闭合探索意图（sim）。",
			simToolCall("sim-5", "submit_intent",
				`{"node_id":1,"status":"done","text":"[sim] 演练链路全部验证完成"}`))
	default:
		return simResp(toolResults+1, simReport)
	}
}
