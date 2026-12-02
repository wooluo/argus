package server

// ui_ext.go: 预构建前端（dist，无源码）的 UI 扩展注入。
// 手段：中间件捕获 SPA 入口 HTML 响应，在 </body> 前注入一段自愈脚本；
// 脚本在页面里监听 DOM，发现「探索链路」tab 就在其旁插入「探索图谱」按钮，
// 点击按当前项目解析最新任务并跳转 /api/tasks/{id}/graph-view（ARTEX 风格
// 图谱页）。dist 文件本身不动——前端重新构建/升级后注入依然有效。

import (
	"bytes"
	_ "embed"
	"net/http"
	"strconv"
	"strings"
)

//go:embed ui_ext.js
var uiExtScript string


// spaShell 是否可能是 SPA 入口/前端路由（无扩展名的非 API 路径）。
func spaShell(path string) bool {
	if strings.HasPrefix(path, "/api/") || path == "/api" {
		return false
	}
	if strings.HasPrefix(path, "/argus-ui-ext.js") {
		return false
	}
	last := path
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		last = path[i+1:]
	}
	return !strings.Contains(last, ".")
}

// uiExtInject 中间件：对 SPA HTML 响应注入扩展脚本标签。
type uiExtInject struct {
	next http.Handler
}

func (h *uiExtInject) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || !spaShell(r.URL.Path) ||
		!strings.Contains(r.Header.Get("Accept"), "text/html") {
		h.next.ServeHTTP(w, r)
		return
	}
	// 捕获下一跳的响应：HTML 则注入后再写，其余原样透传
	cw := &captureWriter{ResponseWriter: w}
	h.next.ServeHTTP(cw, r)
	if !cw.wroteHeader {
		// 下一跳没写响应（404 兜底等）：交给默认处理
		http.NotFound(w, r)
		return
	}
	ct := cw.Header().Get("Content-Type")
	body := cw.buf.Bytes()
	if strings.Contains(ct, "text/html") && cw.code == http.StatusOK {
		patched := bytes.Replace(body,
			[]byte("</body>"),
			[]byte(`<script src="/argus-graph-viewer.js?v=2" defer></script><script src="/argus-ui-ext.js" defer></script></body>`), 1)
		cw.Header().Set("Content-Length", strconv.Itoa(len(patched)))
		w.WriteHeader(cw.code)
		_, _ = w.Write(patched)
		return
	}
	w.WriteHeader(cw.code)
	_, _ = w.Write(body)
}

// captureWriter 捕获下游响应（注入场景专用：不透传 Write/Header）。
type captureWriter struct {
	http.ResponseWriter
	buf         bytes.Buffer
	code        int
	wroteHeader bool
}

func (w *captureWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.wroteHeader = true
		w.code = code
	}
}

func (w *captureWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.buf.Write(b)
}

// UIExtScript GET /argus-ui-ext.js — 注入的扩展脚本本体。
func UIExtScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(uiExtScript))
}
