package pipeline

import (
	"context"
	"strings"
	"testing"

	"github.com/wooluo/argus/internal/tools"
)

// 0-open-intent 收工闸：图上有未闭合方向时打回（不消耗 LLM 审查），闭合后放行。
func TestFinishGateOpenIntents(t *testing.T) {
	rep := &memReporter{res: &Result{}}
	rep.res.Graph = []tools.GraphNode{
		{Seq: 1, Kind: "intent", Text: "用已得凭据探后台", State: "open"},
		{Seq: 2, Kind: "fact", Text: "后台可访问", State: "done"},
	}
	fn := makeFinishReviewer(Brief{}, rep, nil) // client 为 nil：闸必须在 LLM 调用之前返回
	msg := fn(context.Background(), "# 报告", "纪要")
	if msg == "" {
		t.Fatalf("有 open 意图时应打回收工")
	}
	if !strings.Contains(msg, "#1") || !strings.Contains(msg, "submit_intent") {
		t.Fatalf("打回消息应列方向编号与处理方式: %s", msg)
	}
	// 模型闭合方向（submit_intent node_id+status 的效果）后：openIntents 清零，闸放行
	rep.res.Graph[0].State = "blocked"
	if got := openIntents(rep); len(got) != 0 {
		t.Fatalf("闭合后不应再有 open 意图: %+v", got)
	}
	// 无意图的任务：闸不拦（rep 无任何 intent）
	rep2 := &memReporter{res: &Result{}}
	if got := openIntents(rep2); len(got) != 0 {
		t.Fatalf("空图不应有 open 意图")
	}
}
