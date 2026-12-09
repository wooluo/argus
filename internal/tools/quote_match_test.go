package tools

import (
	"context"
	"strings"
	"testing"
)

// TestQuoteMatch 节点/服务端共用的逐字判定：verbatim → normalized → 未命中。
func TestQuoteMatch(t *testing.T) {
	body := "<html>\n  User: admin  \n</html>"
	cases := []struct {
		quote string
		want  string
	}{
		{"User: admin", "verbatim"},
		{"<html>", "verbatim"},
		{"User:  admin", "normalized"}, // 空白归一后命中
		{"user: ADMIN", ""},            // 大小写不归一——逐字语义
		{"不存在", ""},
		{"", ""}, // 空摘录
	}
	for _, c := range cases {
		if got := QuoteMatch(body, c.quote); got != c.want {
			t.Errorf("QuoteMatch(%q) = %q, want %q", c.quote, got, c.want)
		}
	}
}

// TestReportFindingEvidenceParams report_finding 的 poe 与 evidence_refs
// 参数解析（宽容：数字 ref、漏 role、越界钳制）。
func TestReportFindingEvidenceParams(t *testing.T) {
	tc := &Context{Reporter: &captureReporter{}}
	out, err := ReportFindingTool{}.Execute(context.Background(), map[string]any{
		"name": "SQL 注入", "severity": "high", "target": "http://t/?id=1",
		"poe": 4,
		"evidence_refs": []any{
			map[string]any{"ref": "T3", "quote": "SQL syntax error"},
			map[string]any{"ref": 5, "quote": "第二条证据"}, // 数字 ref
			map[string]any{"ref": "T6"},                // 缺 quote——丢弃
			map[string]any{"quote": "缺 ref"},           // 缺 ref——丢弃
		},
	}, tc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"poe":4`) {
		t.Errorf("结果应回显 poe=4: %s", out)
	}
	r := tc.Reporter.(*captureReporter)
	if len(r.saved) != 1 {
		t.Fatalf("应有 1 条发现，得 %d", len(r.saved))
	}
	f := r.saved[0]
	if f.POE != 4 {
		t.Errorf("POE = %d, want 4", f.POE)
	}
	if len(f.EvidenceRefs) != 2 {
		t.Fatalf("EvidenceRefs 应 2 条（缺字段的丢弃），得 %d", len(f.EvidenceRefs))
	}
	if f.EvidenceRefs[0].Ref != "T3" || f.EvidenceRefs[1].Ref != "5" {
		t.Errorf("ref 解析异常: %+v", f.EvidenceRefs)
	}
	if f.EvidenceRefs[0].Role != "response" {
		t.Errorf("缺省 role 应为 response: %+v", f.EvidenceRefs[0])
	}
}
