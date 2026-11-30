package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wooluo/argus/internal/store"
	"github.com/wooluo/argus/internal/tools"
)

// 探索图写回链路的 server 侧回归：节点按 Seq 全局对齐、Parents 跨批次解析、
// (task_id,seq) 唯一约束兜底 progress/最终结果双发窗口、锚点解析资产 id。
func TestPersistGraphLifecycle(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		`INSERT INTO projects(name) VALUES ('p1')`,
		`INSERT INTO tasks(project_id,status,mode) VALUES (1,'assigned','autonomous')`,
		`INSERT INTO assets(project_id,type,value) VALUES (1,'url','http://t.example.com/login.php')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err, q)
		}
	}
	n := &NodeAPI{DB: db, Bus: &eventRecorder{}}
	post := func(body string) {
		t.Helper()
		w := httptest.NewRecorder()
		n.Progress(w, httptest.NewRequest(http.MethodPost, "/api/nodes/progress", strings.NewReader(body)))
		if w.Code != 200 {
			t.Fatalf("code=%d body=%s", w.Code, w.Body.String())
		}
	}

	// 第一批：意图 #1 → 事实 #2（锚定到已有资产）
	post(`{"task_id":1,"graph":[
		{"seq":1,"kind":"intent","text":"尝试登录口弱口令","state":"open","assets":["http://t.example.com/login.php"]},
		{"seq":2,"kind":"fact","text":"弱口令 admin/admin 命中","state":"done","parents":[1],"assets":["http://t.example.com/login.php"]}
	]}`)

	// 第二批：新意图挂到事实 #2 下（跨批次 Parents 引用）
	post(`{"task_id":1,"graph":[
		{"seq":3,"kind":"intent","text":"用已得凭据探后台","state":"open","parents":[2]}
	]}`)

	// 双发窗口：seq=3 随最终结果重发 + 一条新节点，唯一约束应兜底不重复
	if err := n.persistGraph(1, 1, []tools.GraphNode{
		{Seq: 3, Kind: "intent", Text: "用已得凭据探后台", State: "open", Parents: []int64{2}},
		{Seq: 4, Kind: "fact", Text: "后台可访问", State: "done", Parents: []int64{3}},
	}); err != nil {
		t.Fatal(err)
	}

	// 发现上报自动带 finding 节点（payload.finding_id 关联回发现库）
	post(`{"task_id":1,"findings":[{"name":"SQL 注入","severity":"high","target":"http://t.example.com/login.php?id=1","detail":"d","evidence":"e","status":"confirmed"}],
		"graph":[{"seq":5,"kind":"finding","text":"SQL 注入","state":"done","parents":[3],"finding_id":1,"assets":["http://t.example.com/login.php?id=1"]}]}`)

	var nodeN, edgeN, anchorN int
	if err := db.QueryRow(`SELECT COUNT(*) FROM graph_nodes`).Scan(&nodeN); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM graph_edges`).Scan(&edgeN); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM graph_anchors`).Scan(&anchorN); err != nil {
		t.Fatal(err)
	}
	if nodeN != 6 {
		t.Fatalf("应有 6 个节点（双发去重 + goal 根），实际 %d", nodeN)
	}
	if edgeN != 5 {
		t.Fatalf("应有 5 条边（goal→1, 1→2, 2→3, 3→4, 3→5），实际 %d", edgeN)
	}
	if anchorN != 3 {
		t.Fatalf("应有 3 条锚点，实际 %d", anchorN)
	}

	// rel 语义：intent→fact 为 yields，fact→intent 为 derived_from
	var rel23, rel32 string
	if err := db.QueryRow(`SELECT rel FROM graph_edges WHERE from_id=(SELECT id FROM graph_nodes WHERE seq=1)
		AND to_id=(SELECT id FROM graph_nodes WHERE seq=2)`).Scan(&rel23); err != nil {
		t.Fatal(err)
	}
	if rel23 != "yields" {
		t.Fatalf("intent→fact 应为 yields，得到 %q", rel23)
	}
	if err := db.QueryRow(`SELECT rel FROM graph_edges WHERE from_id=(SELECT id FROM graph_nodes WHERE seq=2)
		AND to_id=(SELECT id FROM graph_nodes WHERE seq=3)`).Scan(&rel32); err != nil {
		t.Fatal(err)
	}
	if rel32 != "derived_from" {
		t.Fatalf("fact→intent 应为 derived_from，得到 %q", rel32)
	}

	// 锚点解析到资产 id
	var assetID int64
	if err := db.QueryRow(`SELECT asset_id FROM graph_anchors WHERE node_id=(SELECT id FROM graph_nodes WHERE seq=1)`).
		Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	if assetID != 1 {
		t.Fatalf("锚点应解析到资产 #1，得到 %d", assetID)
	}

	// 发现自动建 finding 节点：upsertFinding 后探索图有对应节点（经最终结果
	// 的 graph 字段携带）——这里直接验证 upsert 不干扰、finding 节点可渲染
	post(`{"task_id":1,"findings":[{"name":"SQL 注入","severity":"high","target":"http://t.example.com/login.php?id=1","detail":"d","evidence":"e","status":"confirmed"}],
		"graph":[{"seq":5,"kind":"finding","text":"SQL 注入","state":"done","parents":[3],"finding_id":1,"assets":["http://t.example.com/login.php?id=1"]}]}`)
	var payload string
	if err := db.QueryRow(`SELECT payload FROM graph_nodes WHERE seq=5`).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(payload, `"finding_id":1`) {
		t.Fatalf("finding 节点 payload 应带 finding_id: %s", payload)
	}
}
