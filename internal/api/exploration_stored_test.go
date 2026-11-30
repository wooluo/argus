package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
)

// 探索图接口的取数优先级：任务有结构化写回（graph_nodes）时渲染真实血缘；
// 无写回的老任务回退 agent_logs 推导——两者输出形状一致，前端零改动。
func TestExplorationPrefersStoredGraph(t *testing.T) {
	db, a := newKnowledgeFixture(t)
	must := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	must(`INSERT INTO projects(id,name,scope,authorized) VALUES(1,'甲','[]',1)`)
	must(`INSERT INTO tasks(id,project_id,status,mode) VALUES(1,1,'running','autonomous')`)
	must(`INSERT INTO tasks(id,project_id,status,mode) VALUES(2,1,'done','autonomous')`)
	// 老任务的推导素材：阶段切换会消费一行（建 goal 节点），先给一条 system
	// 立住 hunt 阶段，再给思考行（无写回数据 → 走推导分支）
	must(`INSERT INTO agent_logs(task_id,stage,type,tool,content) VALUES
		(2,'hunt','system','system','任务启动'),
		(2,'hunt','thought','','尝试对登录口做弱口令测试')`)
	// 新任务的结构化写回：意图 → 事实
	must(`INSERT INTO graph_nodes(id,project_id,task_id,seq,kind,payload,state) VALUES
		(1,1,1,1,'intent','{"text":"尝试登录口弱口令"}','open'),
		(2,1,1,2,'fact','{"text":"弱口令命中"}','done')`)
	must(`INSERT INTO graph_edges(project_id,task_id,from_id,rel,to_id) VALUES(1,1,1,'yields',2)`)

	get := func(taskID string) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("id", taskID)
		r := httptest.NewRequest(http.MethodGet, "/api/tasks/"+taskID+"/exploration", nil).
			WithContext(context.WithValue(context.Background(), chi.RouteCtxKey, rctx))
		a.ExplorationGraph(rec, r)
		if rec.Code != 200 {
			t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// 任务 1：有写回 → 渲染结构化图（节点标题来自 payload.text，不是推导的思考行）
	g1 := get("1")
	nodes := g1["nodes"].([]any)
	if len(nodes) != 2 {
		t.Fatalf("任务 1 应渲染 2 个写回节点，实际 %d", len(nodes))
	}
	first := nodes[0].(map[string]any)
	if first["type"] != "intent" || first["title"] != "尝试登录口弱口令" {
		t.Fatalf("节点应为写回的意图：%v", first)
	}
	edges := g1["edges"].([]any)
	if len(edges) != 1 || edges[0].(map[string]any)["etype"] != "yield" {
		t.Fatalf("应为 1 条 yields 边（渲染词表 yield）：%v", edges)
	}

	// 任务 2：无写回 → 回退 agent_logs 推导（思考行产出 intent 节点）
	g2 := get("2")
	nodes2 := g2["nodes"].([]any)
	found := false
	for _, n := range nodes2 {
		if m, ok := n.(map[string]any)["title"].(string); ok && m == "尝试对登录口做弱口令测试" {
			found = true
		}
	}
	if !found {
		t.Fatalf("任务 2 应回退推导并包含思考行标题：%v", nodes2)
	}
}
