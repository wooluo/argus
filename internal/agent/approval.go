package agent

// approval.go: HITL 审批门（蓝本 agent.py _exec_tool + core/approvals.py，本轮
// 升级为规则感知版——参考 ARTEX approval-gate 工程化语义）。
//
// 三层裁决，每层都有归因（decision_source）：
//  1. 规则 allow/deny（rule:<name>）：settings approvals.rules 随 Poll 下发，
//     argv_prefix 只匹配单一简单命令——前缀授权不能被管道/包装命令继承；
//  2. 规则 ask 或「approvals.require 名单命中」：人工门（human），节点经
//     server HTTP 写 pending 并轮询决定；
//  3. 都不命中：放行（无审计行——没配置审批的调用不落库）。
//
// 自动裁决（规则层）fire-and-forget 落审计行（Extra["approval_auto_record"]，
// 节点注入；不可达时只丢审计不阻断执行）。门未接线时 fail-closed。

import (
	"context"
	"fmt"
	"strings"

	"github.com/wooluo/argus/internal/llm"
	"github.com/wooluo/argus/internal/tools"
)

// ApprovalGate 审批门实现：Request 阻塞等待人工决定（含超时自动拒绝），返回是否放行。
type ApprovalGate interface {
	Request(ctx context.Context, tool string, args map[string]any, purpose string) bool
}

// approvalRequire 解析审批名单（Extra["approvals_require"]，nil/空 = 无审批）。
func approvalRequire(tc *tools.Context) map[string]bool {
	if tc == nil || tc.Extra == nil {
		return nil
	}
	list, _ := tc.Extra["approvals_require"].([]string)
	if len(list) == 0 {
		return nil
	}
	m := make(map[string]bool, len(list))
	for _, t := range list {
		m[strings.TrimSpace(t)] = true
	}
	return m
}

// approvalRules 解析规则（Extra["approval_rules"]，settings approvals.rules）。
func approvalRules(tc *tools.Context) []tools.ApprovalRule {
	if tc == nil || tc.Extra == nil {
		return nil
	}
	rules, _ := tc.Extra["approval_rules"].([]tools.ApprovalRule)
	return rules
}

// checkApproval 审批门检查：规则 → 名单 → 人工门。
// 返回 (BLOCKED 消息, true) 表示拦截；(空, false) 放行。
func (a *Agent) checkApproval(ctx context.Context, call llm.ToolCall, args map[string]any) (string, bool) {
	require := approvalRequire(a.ctx)
	rules := approvalRules(a.ctx)
	if require == nil && len(rules) == 0 {
		return "", false // 未配置任何审批
	}

	recordAuto, _ := a.ctx.Extra["approval_auto_record"].(func(string, map[string]any, string, string, string))
	risk := tools.RiskScore(call.Function.Name, args)

	// 第一层：规则（按配置顺序，首条命中即裁决）
	if rule, ok := tools.EvaluateApprovalRules(rules, call.Function.Name, args); ok {
		switch rule.Action {
		case "deny":
			if a.ctx.Reporter != nil {
				a.ctx.Reporter.Log(ctx, "agent", a.opts.Stage, fmt.Sprintf(
					"⛔ %s 命中审批规则「%s」→ 拒绝（risk=%s）", call.Function.Name, rule.Name, risk))
			}
			if recordAuto != nil {
				recordAuto(call.Function.Name, args, "denied", rule.Name, risk)
			}
			return blockedMsg("命中审批规则 " + rule.Name + "（deny）"), true
		case "allow":
			if a.ctx.Reporter != nil {
				a.ctx.Reporter.Log(ctx, "agent", a.opts.Stage, fmt.Sprintf(
					"✅ %s 命中审批规则「%s」→ 放行（risk=%s）", call.Function.Name, rule.Name, risk))
			}
			if recordAuto != nil {
				recordAuto(call.Function.Name, args, "approved", rule.Name, risk)
			}
			return "", false
			// ask：落到人工门
		}
	}

	// 第二层：名单命中（或规则 ask）→ 人工门
	inList := require != nil && require[call.Function.Name]
	if !inList {
		return "", false
	}
	gate, _ := a.ctx.Extra["approval_gate"].(ApprovalGate)
	if gate == nil {
		// 名单非空但门未接线（异常配置）——fail-closed，宁拒勿放。
		if a.ctx.Reporter != nil {
			a.ctx.Reporter.Log(ctx, "agent", a.opts.Stage,
				"⛔ "+call.Function.Name+" 在审批名单但审批门未接线，按拒绝处理")
		}
		return blockedMsg("审批门未接线（配置异常）"), true
	}
	purpose := ""
	for _, k := range []string{"purpose", "why"} {
		if v, ok := args[k].(string); ok && v != "" {
			purpose = v
			break
		}
	}
	if len(purpose) > 100 {
		purpose = purpose[:100]
	}
	if a.ctx.Reporter != nil {
		a.ctx.Reporter.Log(ctx, "agent", a.opts.Stage,
			fmt.Sprintf("⛔ 调用 %s 需人工审批（等待决定中，risk=%s）", call.Function.Name, risk))
	}
	if gate.Request(ctx, call.Function.Name, args, purpose) {
		if a.ctx.Reporter != nil {
			a.ctx.Reporter.Log(ctx, "agent", a.opts.Stage,
				"✅ 审批通过: "+call.Function.Name+"，继续执行")
		}
		return "", false
	}
	return blockedMsg("操作员拒绝或超时"), true
}

// blockedMsg 统一的审批拦截回话（蓝本原文）。
func blockedMsg(why string) string {
	return "BLOCKED 人工审批未通过（" + why + "）。" +
		"请换一种不触发审批的方式，或输出总结结束。"
}
