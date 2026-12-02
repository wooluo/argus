package api

// graph_view.go: 探索图谱查看页（一比一复刻 ARTEX Exploration graph 视觉——
// 左→右分层时间线 DAG、类型彩色卡片节点、关系着色边、图例/minimap/缩放）。
//
// 为什么是独立页面而不是改既有探索页：前端为预构建 dist（无源码）。本页
// 自包含零依赖（纯 HTML/CSS/JS，go:embed 进二进制），数据复用既有
// /api/tasks/{id}/exploration 端点（结构化探索图优先、老任务日志推导回退，
// 两种来源的字段形状一致）；鉴权同管理面——页面从同源 localStorage 读
// ap_token（与 SPA 相同的令牌存放约定）携带 Bearer 头。

import (
	_ "embed"
	"net/http"
)

//go:embed graph_view.html
var graphViewHTML string

//go:embed graph_viewer.js
var graphViewerJS []byte

// GraphView GET /api/tasks/{id}/graph-view — 探索图谱查看页（HTML）。
func (a *API) GraphView(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(graphViewHTML))
}

// GraphViewerJS GET /argus-graph-viewer.js — 渲染器脚本（standalone 页与
// SPA 注入按钮共用）。
func (a *API) GraphViewerJS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(200)
	_, _ = w.Write(graphViewerJS)
}
