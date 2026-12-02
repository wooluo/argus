package server

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestUIExtInject(t *testing.T) {
	spa := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/graph/8":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("<html><body><div class='tab'>探索链路</div></body></html>"))
		case "/api/tasks":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`[{"id":34}]`))
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("console.log(1)"))
		default:
			http.NotFound(w, r)
		}
	})
	h := &uiExtInject{next: spa}

	do := func(path, accept string) (*http.Response, string) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		h.ServeHTTP(rec, req)
		return rec.Result(), rec.Body.String()
	}

	// SPA HTML：注入脚本标签
	resp, body := do("/graph/8", "text/html,application/xhtml+xml,*/*")
	if !strings.Contains(body, `<script src="/argus-ui-ext.js" defer></script></body>`) {
		t.Fatalf("SPA HTML 应注入脚本标签: %s", body)
	}
	if h := resp.Header.Get("Content-Length"); h != itoaLen(body) {
		t.Fatalf("Content-Length 应与注入后长度一致: %s vs %d", h, len(body))
	}

	// API 路径：不注入
	_, body = do("/api/tasks", "text/html,*/*")
	if strings.Contains(body, "argus-ui-ext.js") {
		t.Fatalf("API 响应不应被注入")
	}

	// JS 资源：不注入
	_, body = do("/app.js", "*/*")
	if strings.Contains(body, "argus-ui-ext.js") {
		t.Fatalf("资源响应不应被注入")
	}

	// 无 HTML Accept（如 curl 默认）：不注入
	_, body = do("/graph/8", "")
	if strings.Contains(body, "argus-ui-ext.js") {
		t.Fatalf("无 text/html Accept 不应注入")
	}
}

func itoaLen(s string) string { return strconv.Itoa(len(s)) }
