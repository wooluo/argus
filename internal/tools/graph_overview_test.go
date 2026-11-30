package tools

import (
	"context"
	"strings"
	"testing"
)

// graphHarness 带读/改通道的测试环境（模拟 pipeline 注入的 Extra 回调）。
type graphHarness struct {
	rep       *graphReporter
	updated   map[int64]string
	nodes     []GraphNode
	storeNode func(n GraphNode) (int64, error)
}

func newGraphHarness() *graphHarness {
	h := &graphHarness{rep: &graphReporter{}, updated: map[int64]string{}}
	h.storeNode = func(n GraphNode) (int64, error) {
		h.nodes = append(h.nodes, n)
		return int64(len(h.nodes)), nil
	}
	return h
}

func (h *graphHarness) ctx() *Context {
	tc := &Context{Reporter: h.rep}
	tc.Extra = map[string]any{
		"graph_snapshot": func() []GraphNode { return append([]GraphNode(nil), h.nodes...) },
		"graph_state_update": func(id int64, state string) error {
			if id < 1 || int(id) > len(h.nodes) {
				return Errorf("节点 #%d 不存在", id)
			}
			h.updated[id] = state
			h.nodes[id-1].State = state
			return nil
		},
	}
	return tc
}

// TestGraphOverviewOverview overview 列意图（编号/状态）、计数、open 提示。
func TestGraphOverviewOverview(t *testing.T) {
	h := newGraphHarness()
	h.nodes = []GraphNode{
		{Seq: 1, Kind: "intent", Text: "测登录口", State: "open"},
		{Seq: 2, Kind: "fact", Text: "弱口令命中", State: "done"},
		{Seq: 3, Kind: "finding", Text: "SQL 注入", State: "done"},
		{Seq: 4, Kind: "intent", Text: "探后台", State: "open"},
	}
	out, err := mustTool("graph_overview").Execute(context.Background(), nil, h.ctx())
	if err != nil {
		t.Fatalf("graph_overview 失败: %v", err)
	}
	if !strings.Contains(out, `"open_intents":2`) || !strings.Contains(out, `"facts_total":1`) {
		t.Fatalf("计数不对: %s", out)
	}
	if !strings.Contains(out, "未闭合") {
		t.Fatalf("有 open 方向时应有提示: %s", out)
	}
	// 过滤 open
	out, _ = mustTool("graph_overview").Execute(context.Background(), map[string]any{"state": "open"}, h.ctx())
	if strings.Count(out, `"id"`) != 2 {
		t.Fatalf("open 过滤应剩 2 个意图: %s", out)
	}
}

// TestSubmitIntentStateUpdate node_id+status 更新语义：修正已有节点状态，
// 不追加新节点；越界编号报错。
func TestSubmitIntentStateUpdate(t *testing.T) {
	h := newGraphHarness()
	h.nodes = []GraphNode{{Seq: 1, Kind: "intent", Text: "探后台", State: "open"}}
	tc := h.ctx()
	out, err := mustTool("submit_intent").Execute(context.Background(), map[string]any{
		"node_id": float64(1), "status": "blocked", "text": "后台开了 2FA，走不通",
	}, tc)
	if err != nil {
		t.Fatalf("更新失败: %v", err)
	}
	if !strings.Contains(out, `"state":"blocked"`) {
		t.Fatalf("返回应带新状态: %s", out)
	}
	if len(h.nodes) != 1 || h.nodes[0].State != "blocked" {
		t.Fatalf("应原地修正状态而非追加节点: %+v", h.nodes)
	}
	if h.updated[1] != "blocked" {
		t.Fatalf("修正通道应被调用: %v", h.updated)
	}
	// 越界
	if _, err := mustTool("submit_intent").Execute(context.Background(), map[string]any{
		"node_id": float64(9), "status": "done",
	}, tc); err == nil {
		t.Fatalf("越界编号应报错")
	}
}

// mustTool 按名取工具（不存在即测试失败）。
func mustTool(name string) Tool {
	t, ok := Get(name)
	if !ok {
		panic("tool not registered: " + name)
	}
	return t
}
