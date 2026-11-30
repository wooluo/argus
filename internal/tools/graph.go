package tools

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// ===== 探索图写回（ARTEX 探索图思路：结构化血缘替代事后正则还原） =====
//
// agent 主动把「事实 / 意图」写进探索图，发现入库自动建 finding 节点；
// server 按上报顺序落 graph_nodes/graph_edges/graph_anchors，探索图页面
// 优先渲染真实写回的链路。Parents 用先前写回返回的本地编号把新节点挂到
// 上游，形成「意图→事实→下一步意图→发现」的推进链。

// parentIDs 解析 parents 参数（整数或数字字符串均可，模型常传字符串）。
func parentIDs(args map[string]any) []int64 {
	raw, ok := args["parents"]
	if !ok {
		return nil
	}
	var out []int64
	switch v := raw.(type) {
	case []any:
		for _, it := range v {
			if n := ArgInt(map[string]any{"p": it}, "p", 0); n > 0 {
				out = append(out, int64(n))
			}
		}
	case float64:
		if v > 0 {
			out = append(out, int64(v))
		}
	case string:
		if n := ArgInt(map[string]any{"p": v}, "p", 0); n > 0 {
			out = append(out, int64(n))
		}
	}
	if len(out) > 6 {
		out = out[:6]
	}
	return out
}

// graphAssets 取 assets 参数（URL/主机串列表，清洗截断）。
func graphAssets(args map[string]any) []string {
	var out []string
	for _, a := range ArgStrings(args, "assets") {
		if s := strings.TrimSpace(a); s != "" {
			out = append(out, Truncate(s, 512))
		}
		if len(out) >= 8 {
			break
		}
	}
	return out
}

// ===== record_fact =====

// RecordFactTool record_fact：记录一条事实节点。
type RecordFactTool struct{}

func (RecordFactTool) Name() string { return "record_fact" }

func (RecordFactTool) Description() string {
	return "把一条已确认的观察/结论写进探索图（事实节点）：验证出的可用凭据、可访问的" +
		"端点、响应特征、已排除的方向、下一步的线索。探索图页面据此还原真实推进链，" +
		"后续任务复用。写回返回节点编号，继续推进时用 parents 参数把新节点挂到它下面。"
}

func (RecordFactTool) Parameters() map[string]any {
	return Schema(map[string]any{
		"text":    Prop("string", "事实正文，一句话说清观察到了什么（≤200 字）"),
		"assets":  Prop("array", "关联资产 URL/主机列表（可选，最多 8 条）"),
		"parents": Prop("array", "上游节点编号列表（可选：record_fact/submit_intent 返回的 node_id，把本事实挂到导致它的意图/事实下）"),
		"state":   PropEnum("事实状态", "done", "blocked"),
	}, "text")
}

func (RecordFactTool) Execute(ctx context.Context, args map[string]any, tc *Context) (string, error) {
	text := strings.TrimSpace(ArgString(args, "text", ""))
	if text == "" {
		return "", Errorf("text 必填")
	}
	state := ArgString(args, "state", "done")
	if state != "done" && state != "blocked" {
		state = "done"
	}
	n := GraphNode{
		Kind: "fact", Text: Truncate(text, 400), State: state,
		Assets: graphAssets(args), Parents: parentIDs(args),
	}
	nid, err := tc.Reporter.AddGraphNode(ctx, n)
	if err != nil {
		return "", err
	}
	return MustJSON(map[string]any{
		"ok": true, "node_id": nid, "kind": "fact",
		"note": "事实已写入探索图（节点 #" + fmtInt(nid) + "）。基于它的新意图/事实用 parents 引用这个编号",
	}), nil
}

func init() { Register(RecordFactTool{}) }

// ===== submit_intent =====

// SubmitIntentTool submit_intent：声明一个探索意图节点（或更新已有意图状态）。
type SubmitIntentTool struct{}

func (SubmitIntentTool) Name() string { return "submit_intent" }

func (SubmitIntentTool) Description() string {
	return "在转入一个新方向**之前**声明探索意图（意图节点）：下一步打算验证什么、为什么。" +
		"serial 利用链（如「注入拿凭据→凭据登后台→后台传文件」）尤其应每步一个意图，" +
		"用 parents 串成链——前置事实到位再走下一步。方向做完或走不通时用 node_id + " +
		"status 把意图标记为 done/blocked（写清结论在 text 里）——收工前**所有**意图必须闭合，" +
		"平台会在收工审查时检查探索图，发现 open 方向会打回。"
}

func (SubmitIntentTool) Parameters() map[string]any {
	return Schema(map[string]any{
		"text":    Prop("string", "意图正文：打算做什么、预期证明什么（≤200 字；更新状态时填结论/走不通的原因）"),
		"assets":  Prop("array", "本次意图针对的资产 URL/主机列表（可选）"),
		"parents": Prop("array", "触发本意图的上游节点编号（可选：事实/上一意图的 node_id）"),
		"node_id": Prop("integer", "更新已有意图时填其编号（graph_overview 返回的 id，配合 status）"),
		"status":  PropEnum("意图状态（配合 node_id 更新）", "done", "blocked", "stopped"),
	}, "text")
}

func (SubmitIntentTool) Execute(ctx context.Context, args map[string]any, tc *Context) (string, error) {
	// 更新语义：node_id + status → 修正已有意图的状态（0-open-intent 收工闸
	// 依赖它闭合方向）；经 Extra 回调改内存图，状态修正随增量同步到 server
	if nid := int64(ArgInt(args, "node_id", 0)); nid > 0 {
		state := ArgString(args, "status", "done")
		if state != "done" && state != "blocked" && state != "stopped" {
			return "", Errorf("status 只能是 done/blocked/stopped")
		}
		update, ok := tc.Extra["graph_state_update"].(func(int64, string) error)
		if !ok {
			return "", Errorf("状态更新通道不可用")
		}
		if err := update(nid, state); err != nil {
			return "", err
		}
		return MustJSON(map[string]any{
			"ok": true, "node_id": nid, "state": state,
			"note": "意图 # " + fmtInt(nid) + " 已标记为 " + state,
		}), nil
	}
	text := strings.TrimSpace(ArgString(args, "text", ""))
	if text == "" {
		return "", Errorf("text 必填（更新已有意图请带 node_id 与 status）")
	}
	n := GraphNode{
		Kind: "intent", Text: Truncate(text, 400), State: "open",
		Assets: graphAssets(args), Parents: parentIDs(args),
	}
	nid, err := tc.Reporter.AddGraphNode(ctx, n)
	if err != nil {
		return "", err
	}
	return MustJSON(map[string]any{
		"ok": true, "node_id": nid, "kind": "intent",
		"note": "意图已登记（节点 #" + fmtInt(nid) + "）。方向收尾后 submit_intent 传 node_id=" + fmtInt(nid) + " + status 关闭它",
	}), nil
}

func init() { Register(SubmitIntentTool{}) }

// ===== graph_overview =====

// GraphOverviewTool graph_overview：查看探索图当前状态（0-open-intent 收工闸
// 的自查入口）。ARTEX 引擎循环里 planner 读图决策；argus 单 ReAct 架构下由
// 模型自己读图自检——收工前必看，图上有 open 意图就不许收工。
type GraphOverviewTool struct{}

func (GraphOverviewTool) Name() string { return "graph_overview" }

func (GraphOverviewTool) Description() string {
	return "查看探索图当前状态：各探索方向（意图）的编号与状态、事实/发现计数。" +
		"**收工前必看**：还有 open 状态的意图就不要收工——逐个处理（闭合或补事实）。" +
		"新任务开局也可以看一眼：接手重排任务时，未闭合方向就是你的续跑清单。"
}

func (GraphOverviewTool) Parameters() map[string]any {
	return Schema(map[string]any{
		"state": PropEnum("只看指定状态的意图（缺省全部）", "open", "done", "blocked"),
	}, "")
}

func (GraphOverviewTool) Execute(ctx context.Context, args map[string]any, tc *Context) (string, error) {
	snap, ok := tc.Extra["graph_snapshot"].(func() []GraphNode)
	if !ok {
		return "", Errorf("探索图通道不可用")
	}
	nodes := snap()
	stateFilter := ArgString(args, "state", "")
	intents := []map[string]any{}
	facts, findings, hints := 0, 0, 0
	lastFacts := []string{}
	for _, g := range nodes {
		switch g.Kind {
		case "intent":
			if stateFilter != "" && g.State != stateFilter {
				continue
			}
			intents = append(intents, map[string]any{
				"id": g.Seq, "state": g.State, "text": ClipRunes(g.Text, 80),
			})
		case "fact":
			facts++
			if len(lastFacts) < 5 {
				lastFacts = append(lastFacts, ClipRunes(g.Text, 60))
			}
		case "finding":
			findings++
		case "hint":
			hints++
		}
	}
	open := 0
	for _, it := range intents {
		if it["state"] == "open" {
			open++
		}
	}
	hint := "探索图无 open 方向。"
	if open > 0 {
		hint = fmt.Sprintf("⚠ 还有 %d 个方向未闭合——收工前逐个 submit_intent(node_id, status=done/blocked) 处理（走不通的标 blocked 并在 text 写原因）", open)
	}
	return MustJSON(map[string]any{
		"intents": intents, "open_intents": open,
		"facts_total": facts, "findings_total": findings, "hints_total": hints,
		"recent_facts": lastFacts,
		"note":         hint,
	}), nil
}

func init() { Register(GraphOverviewTool{}) }

// fmtInt 节点编号转显示串。
func fmtInt(n int64) string {
	return strconv.FormatInt(n, 10)
}
