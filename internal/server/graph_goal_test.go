package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wooluo/argus/internal/store"
	"github.com/wooluo/argus/internal/tools"
)

// 探索图引擎化回归：goal 根节点幂等创建、孤儿挂 goal（ARTEX goal -spawns->
// intent 语义）、claim fence 拒绝僵尸节点写回。
func TestGraphGoalRootAndClaimFence(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		`INSERT INTO projects(name) VALUES ('p1')`,
		`INSERT INTO tasks(id,project_id,status,mode,name) VALUES (1,1,'assigned','autonomous','对演示站渗透测试')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err, q)
		}
	}
	n := &NodeAPI{DB: db, Bus: &eventRecorder{}}

	// 第一批：孤儿 intent（无 parents）+ 有 parent 的 fact
	if err := n.persistGraph(1, 1, []tools.GraphNode{
		{Seq: 1, Kind: "intent", Text: "测登录口", State: "open"},
		{Seq: 2, Kind: "fact", Text: "弱口令命中", State: "done", Parents: []int64{1}},
	}); err != nil {
		t.Fatal(err)
	}
	// goal 根节点自动创建（seq=-1，标题取任务名）
	var goalID int64
	var goalState, goalKind string
	if err := db.QueryRow(`SELECT id, state, kind FROM graph_nodes WHERE task_id=1 AND kind='goal'`).
		Scan(&goalID, &goalState, &goalKind); err != nil {
		t.Fatalf("goal 根节点应自动创建: %v", err)
	}
	if goalState != "open" {
		t.Fatalf("goal 初始应 open")
	}
	var goalPayload string
	if err := db.QueryRow(`SELECT payload FROM graph_nodes WHERE id=?`, goalID).Scan(&goalPayload); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(goalPayload, "对演示站渗透测试") {
		t.Fatalf("goal payload 应取任务名: %s", goalPayload)
	}
	// 孤儿 intent 挂 goal（spawns），有 parent 的 fact 不挂
	var orphanLinked, factLinked int
	if err := db.QueryRow(`SELECT COUNT(*) FROM graph_edges WHERE from_id=? AND rel='spawns' AND to_id=
		(SELECT id FROM graph_nodes WHERE task_id=1 AND seq=1)`, goalID).Scan(&orphanLinked); err != nil {
		t.Fatal(err)
	}
	if orphanLinked != 1 {
		t.Fatalf("孤儿 intent 应从 goal spawns")
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM graph_edges WHERE from_id=? AND to_id=
		(SELECT id FROM graph_nodes WHERE task_id=1 AND seq=2)`, goalID).Scan(&factLinked); err != nil {
		t.Fatal(err)
	}
	if factLinked != 0 {
		t.Fatalf("有 parent 的节点不应再挂 goal")
	}
	// 第二批：goal 不重复
	if err := n.persistGraph(1, 1, []tools.GraphNode{
		{Seq: 3, Kind: "intent", Text: "探后台", State: "open"},
	}); err != nil {
		t.Fatal(err)
	}
	var goalN int
	if err := db.QueryRow(`SELECT COUNT(*) FROM graph_nodes WHERE task_id=1 AND kind='goal'`).Scan(&goalN); err != nil {
		t.Fatal(err)
	}
	if goalN != 1 {
		t.Fatalf("goal 应幂等不重复，实际 %d", goalN)
	}

	// 任务完成 → goal 闭合
	result := func(body string) int {
		w := httptest.NewRecorder()
		n.ReportResult(w, httptest.NewRequest(http.MethodPost, "/api/nodes/result", strings.NewReader(body)))
		return w.Code
	}
	// 先签发令牌（模拟 Poll 认领）
	_, _ = db.Exec(`UPDATE tasks SET claim_token='tok-1' WHERE id=1`)
	// 错误令牌 → 409，数据不落库
	if code := result(`{"task_id":1,"claim_token":"wrong","status":"done","graph":[{"seq":9,"kind":"fact","text":"僵尸写回","state":"done"}]}`); code != 409 {
		t.Fatalf("错误令牌应 409，得到 %d", code)
	}
	var zombieN int
	if err := db.QueryRow(`SELECT COUNT(*) FROM graph_nodes WHERE seq=9`).Scan(&zombieN); err != nil {
		t.Fatal(err)
	}
	if zombieN != 0 {
		t.Fatalf("僵尸写回不应落库")
	}
	// 空令牌（旧版节点协议）→ 放行但不落 goal 之外的数据照常入库
	if code := result(`{"task_id":1,"claim_token":"","status":"running","logs":[{"stage":"hunt","tool":"http_fetch","content":"GET /"}]}`); code != 200 {
		t.Fatalf("空令牌（旧节点）应放行，得到 %d", code)
	}
	var logsN int
	if err := db.QueryRow(`SELECT COUNT(*) FROM agent_logs WHERE task_id=1`).Scan(&logsN); err != nil {
		t.Fatal(err)
	}
	if logsN != 1 {
		t.Fatalf("旧节点写回应正常落库，实际 %d 条", logsN)
	}
	// 正确令牌 → 200，goal 闭合
	if code := result(`{"task_id":1,"claim_token":"tok-1","status":"done","tokens":{"prompt":1,"completion":1}}`); code != 200 {
		t.Fatalf("正确令牌应 200，得到 %d", code)
	}
	if err := db.QueryRow(`SELECT state FROM graph_nodes WHERE id=?`, goalID).Scan(&goalState); err != nil {
		t.Fatal(err)
	}
	if goalState != "done" {
		t.Fatalf("任务完成后 goal 应闭合，实际 %s", goalState)
	}
	// tokens_spent 累计不受 409 影响（僵尸段不计入）
	var spent int64
	if err := db.QueryRow(`SELECT tokens_spent FROM tasks WHERE id=1`).Scan(&spent); err != nil {
		t.Fatal(err)
	}
	if spent != 2 {
		t.Fatalf("tokens_spent 应为合法段累计 2，实际 %d", spent)
	}
}
