package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 资产覆盖图的锚点化「已测」判定：探索方向锚定 → 已测（无需流量命中）；
// traffic_logs 命中仍是老任务兜底；节点标注「N 方向」；端点已测传播到服务。
func TestGraphAnchorTested(t *testing.T) {
	db, a := newKnowledgeFixture(t)
	must := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	must(`INSERT INTO projects(id,name,scope,authorized) VALUES(1,'甲','[]',1)`)
	must(`INSERT INTO tasks(id,project_id,status,mode) VALUES(1,1,'running','autonomous')`)
	// 资产：锚定的 URL、流量命中的 URL、都没有的 URL + 所属服务（:80）
	must(`INSERT INTO assets(id,project_id,type,value,detail) VALUES
		(11,1,'url','http://t.example.com/login','{}'),
		(12,1,'url','http://t.example.com/api','{}'),
		(13,1,'url','http://t.example.com/never','{}'),
		(21,1,'port','t.example.com:80','{"port":"80","service":"http"}')`)
	must(`INSERT INTO graph_nodes(id,project_id,task_id,seq,kind,payload,state) VALUES
		(101,1,1,1,'intent','{"text":"测登录"}','open'),
		(102,1,1,2,'fact','{"text":"API 可访问"}','done')`)
	must(`INSERT INTO graph_anchors(project_id,task_id,node_id,asset_id,asset_value) VALUES
		(1,1,101,11,'http://t.example.com/login'),
		(1,1,102,12,'http://t.example.com/api')`)
	// 第三个 URL 用老任务方式：只有流量命中（兜底路径）
	must(`INSERT INTO traffic_logs(project_id,task_id,method,url,status,response_snippet,source_tool) VALUES
		(1,1,'GET','http://t.example.com/never',200,'ok','http_fetch')`)

	rec := httptest.NewRecorder()
	rctx := newChiID("1")
	a.GetGraph(rec, httptest.NewRequest(http.MethodGet, "/api/projects/1/graph", nil).WithContext(rctx))
	if rec.Code != 200 {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Nodes []struct {
			ID     string `json:"id"`
			Kind   string `json:"kind"`
			Sub    string `json:"sub"`
			Tested bool   `json:"tested"`
		} `json:"nodes"`
		Coverage map[string]any `json:"coverage"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	tested := map[string]bool{}
	subs := map[string]string{}
	for _, n := range out.Nodes {
		tested[n.ID] = n.Tested
		subs[n.ID] = n.Sub
	}
	// 锚定的两个端点已测；兜底（仅流量）的也仍算已测
	for _, want := range []string{
		"http://t.example.com/login",
		"http://t.example.com/api",
		"http://t.example.com/never",
	} {
		if !tested[want] {
			t.Fatalf("%s 应为已测", want)
		}
	}
	// 锚点端点标注方向数（login 1 个方向）
	if !strings.Contains(subs["http://t.example.com/login"], "1 方向") {
		t.Fatalf("锚定端点应标注「1 方向」: %q", subs["http://t.example.com/login"])
	}
	// 端点已测传播到服务
	if !tested["t.example.com:80"] {
		t.Fatalf("端点已测应传播到服务 :80")
	}
	// 覆盖度：3 个端点 + 传播后已测的服务 :80
	if got := out.Coverage["tested"].(float64); got != 4 {
		t.Fatalf("coverage.tested 应为 4，实际 %v", out.Coverage["tested"])
	}
}
