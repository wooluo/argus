package server

// ui_ext.go: 预构建前端（dist，无源码）的 UI 扩展注入。
//
// 两个 body 级固定定位元素（不进 Vue 管理的 DOM 树，SPA 重渲染无法移除）：
//   1. 「探索图谱」按钮——锚定在「探索链路」单选钮右侧，样式逐帧对齐
//   2. 探索图谱覆盖层——点击按钮弹出，覆盖内容区（el-main），内嵌
//      ArgusGraphViewer 渲染的图谱；✕ 关闭即回看板
//
// 注入手段：中间件捕获 SPA HTML 响应，在 </body> 前注入两个 script 标签；
// dist 文件本身不动，前端重新构建/升级后注入依然有效。

import (
	"bytes"
	_ "embed"
	"net/http"
	"strconv"
	"strings"
)

// spaShell 粗筛可能是 SPA 壳的路由：非 API、非本扩展脚本、非带扩展名的
// 静态资源。真正的注入判定还看下游返回的 Content-Type 是否 text/html。
func spaShell(p string) bool {
	if strings.HasPrefix(p, "/api/") || strings.HasPrefix(p, "/argus-") {
		return false
	}
	if i := strings.LastIndexByte(p, '.'); i > strings.LastIndexByte(p, '/') {
		return false // 带扩展名（/assets/index-xxx.js 之类）
	}
	return true
}

var (
	//go:embed ui_ext.js
	uiExtScript string
	//go:embed graph_viewer.js
	graphViewerJS []byte
)

// UIExtScript GET /argus-ui-ext.js — 注入的扩展脚本本体。
func UIExtScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(uiExtScript))
}

// GraphViewerJS GET /argus-graph-viewer.js — 图谱渲染器（覆盖层与独立页共用）。
func GraphViewerJS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(200)
	_, _ = w.Write(graphViewerJS)
}

// uiExtInject 中间件：SPA HTML 响应注入扩展脚本标签（其余透传）。
type uiExtInject struct {
	next http.Handler
}

func (h *uiExtInject) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || !spaShell(r.URL.Path) ||
		!strings.Contains(r.Header.Get("Accept"), "text/html") {
		h.next.ServeHTTP(w, r)
		return
	}
	cw := &captureWriter{ResponseWriter: w}
	h.next.ServeHTTP(cw, r)
	if !cw.wroteHeader {
		http.NotFound(w, r)
		return
	}
	ct := cw.Header().Get("Content-Type")
	body := cw.buf.Bytes()
	if strings.Contains(ct, "text/html") && cw.code == http.StatusOK {
		patched := bytes.Replace(body,
			[]byte("</body>"),
			[]byte(`<script src="/argus-graph-viewer.js" defer></script><script src="/argus-ui-ext.js" defer></script></body>`), 1)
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
