package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// server 运行日志 tail 视图回归：前端「系统-日志」页读响应的 lines 字段
// （此前接口错位返回审计日志数组、无 lines，页面一直空白）。
func TestSystemLogsTail(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "argus-server.log")
	var sb strings.Builder
	for i := 1; i <= 500; i++ {
		sb.WriteString("2026-11-30 line-" + strings.Repeat("x", i%7) + "-" + itoas(i) + "\n")
	}
	if err := os.WriteFile(logPath, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &API{DB: nil, DataDir: dir}
	t.Setenv("ARGUS_LOG", "")

	get := func(query string) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		a.SystemLogs(rec, httptest.NewRequest(http.MethodGet, "/api/system/logs?"+query, nil))
		if rec.Code != 200 {
			t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// 默认 tail=300：只给尾部，lines 字段存在
	out := get("")
	lines := out["lines"].([]any)
	if len(lines) != 300 {
		t.Fatalf("默认 tail=300，实际 %d 行", len(lines))
	}
	if out["path"] != logPath {
		t.Fatalf("path 应为日志文件路径: %v", out["path"])
	}
	// 尾部内容正确：最后一行是 line-500
	if !strings.HasSuffix(lines[len(lines)-1].(string), "-500") {
		t.Fatalf("尾部应是最新日志: %v", lines[len(lines)-1])
	}

	// tail=5：只给 5 行
	if lines := get("tail=5")["lines"].([]any); len(lines) != 5 {
		t.Fatalf("tail=5 应 5 行，实际 %d", len(lines))
	}

	// 文件不存在：给说明行而不是报错
	a2 := &API{DataDir: t.TempDir()}
	rec := httptest.NewRecorder()
	a2.SystemLogs(rec, httptest.NewRequest(http.MethodGet, "/api/system/logs", nil))
	var out2 map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out2); err != nil {
		t.Fatal(err)
	}
	if lines := out2["lines"].([]any); len(lines) != 1 || !strings.Contains(lines[0].(string), "还没有日志文件") {
		t.Fatalf("缺文件应给说明行: %v", out2["lines"])
	}

	// ARGUS_LOG=off：说明日志已关闭
	t.Setenv("ARGUS_LOG", "off")
	rec = httptest.NewRecorder()
	a.SystemLogs(rec, httptest.NewRequest(http.MethodGet, "/api/system/logs", nil))
	var out3 map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out3); err != nil {
		t.Fatal(err)
	}
	if lines := out3["lines"].([]any); len(lines) != 1 || !strings.Contains(lines[0].(string), "已关闭") {
		t.Fatalf("off 应说明日志已关闭: %v", out3["lines"])
	}
}

// itoas 测试用小整数转串。
func itoas(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
