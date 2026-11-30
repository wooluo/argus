package tools

import (
	"context"
	"strings"
	"testing"
)

// graphReporter 记录探索图写回（编号递增，模拟 memReporter 的 1 起本地编号）。
type graphReporter struct {
	captureReporter
	nodes []GraphNode
}

func (r *graphReporter) AddGraphNode(_ context.Context, n GraphNode) (int64, error) {
	r.nodes = append(r.nodes, n)
	return int64(len(r.nodes)), nil
}

// TestRecordFactTool 事实写回：字段透传、编号返回、parents 解析。
func TestRecordFactTool(t *testing.T) {
	rep := &graphReporter{}
	tc := &Context{Reporter: rep}
	tool, _ := Get("record_fact")
	out, err := tool.Execute(context.Background(), map[string]any{
		"text":    "弱口令 admin/admin 命中",
		"assets":  []any{"http://t.example.com/login.php"},
		"parents": []any{float64(1), "2"}, // 数字与字符串都应解析
	}, tc)
	if err != nil {
		t.Fatalf("record_fact 失败: %v", err)
	}
	if len(rep.nodes) != 1 {
		t.Fatalf("应写回 1 个节点，实际 %d", len(rep.nodes))
	}
	n := rep.nodes[0]
	if n.Kind != "fact" || n.State != "done" {
		t.Fatalf("kind/state 不对: %s/%s", n.Kind, n.State)
	}
	if len(n.Parents) != 2 || n.Parents[0] != 1 || n.Parents[1] != 2 {
		t.Fatalf("parents 应解析 [1 2]，实际 %v", n.Parents)
	}
	if len(n.Assets) != 1 {
		t.Fatalf("assets 应透传 1 条，实际 %v", n.Assets)
	}
	if !strings.Contains(out, `"node_id":1`) {
		t.Fatalf("返回应带 node_id: %s", out)
	}
}

// TestSubmitIntentTool 意图写回与状态更新（node_id+status 走同一条写回）。
func TestSubmitIntentTool(t *testing.T) {
	rep := &graphReporter{}
	tc := &Context{Reporter: rep}
	tool, _ := Get("submit_intent")
	out, err := tool.Execute(context.Background(), map[string]any{
		"text": "用已得凭据探后台", "parents": []any{float64(2)},
	}, tc)
	if err != nil {
		t.Fatalf("submit_intent 失败: %v", err)
	}
	n := rep.nodes[0]
	if n.Kind != "intent" || n.State != "open" {
		t.Fatalf("新意图应为 intent/open: %s/%s", n.Kind, n.State)
	}
	if !strings.Contains(out, "node_id=1") {
		t.Fatalf("返回应提示关闭方式: %s", out)
	}
	// 空文本拒绝
	if _, err := tool.Execute(context.Background(), map[string]any{"text": " "}, tc); err == nil {
		t.Fatalf("空 text 应报错")
	}
}
