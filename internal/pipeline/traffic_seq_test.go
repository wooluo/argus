package pipeline

import (
	"context"
	"testing"
)

// TestSaveTrafficSeq 任务内流量编号：SaveTraffic 返回 1 起递增，TrafficItem
// 带同号——server 按入库顺序对齐（与 graph seq 同机制）。
func TestSaveTrafficSeq(t *testing.T) {
	m := &memReporter{res: &Result{}}
	for i, want := range []int64{1, 2, 3} {
		got := m.SaveTraffic(context.Background(), "GET", "http://t/"+string(rune('a'+i)), "", 200, "s", "full-body", "http_fetch")
		if got != want {
			t.Fatalf("第 %d 次 SaveTraffic = %d, want %d", i+1, got, want)
		}
	}
	if len(m.res.Traffic) != 3 {
		t.Fatalf("traffic 条数 = %d, want 3", len(m.res.Traffic))
	}
	for i, it := range m.res.Traffic {
		if it.Seq != int64(i+1) {
			t.Errorf("TrafficItem[%d].Seq = %d, want %d", i, it.Seq, i+1)
		}
		if it.ResponseBody == "" {
			t.Errorf("TrafficItem[%d].ResponseBody 不应为空", i)
		}
	}
}
