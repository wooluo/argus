package agent

import (
	"strings"
	"testing"
)

// TestUntrustedBoundaryWrap 边界成对包裹；不同会话 nonce 不同。
func TestUntrustedBoundaryWrap(t *testing.T) {
	a := newUntrustedBoundary()
	b := newUntrustedBoundary()
	if a.open == b.open {
		t.Fatalf("不同会话的 nonce 应不同：%s", a.open)
	}
	if !strings.HasPrefix(a.open, "<untrusted-data-") || !strings.HasPrefix(a.close, "</untrusted-data-") {
		t.Fatalf("标记前缀不对：%q %q", a.open, a.close)
	}
	out := a.wrap("响应正文")
	if !strings.HasPrefix(out, a.open+"\n") || !strings.HasSuffix(out, "\n"+a.close) {
		t.Fatalf("包裹不完整：%q", out)
	}
	if strings.Contains(out, b.close) {
		t.Fatalf("他方闭合标记不应出现在输出里")
	}
	// 空内容不包裹（保持原样，避免空边界噪音）
	if s := a.wrap(""); s != "" {
		t.Fatalf("空内容应原样返回，得到 %q", s)
	}
	// 说明段包含两类闭合标记的语义说明与 nonce
	if !strings.Contains(a.notice, a.open) || !strings.Contains(a.notice, "prompt injection") {
		t.Fatalf("system 说明段应含本会话标记与注入说明")
	}
}
