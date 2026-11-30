package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wooluo/argus/internal/store"
)

// Token 预算的 server 侧回归：tokens_spent 跨段累计（重排口径）、重排摘要
// 携带未闭合方向与最近动作（checkpoint 近似）。
func TestTokensSpentAndRequeueSummary(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		`INSERT INTO projects(name) VALUES ('p1')`,
		`INSERT INTO tasks(project_id,status,mode) VALUES (1,'assigned','autonomous')`,
		`INSERT INTO agent_logs(task_id,stage,type,tool,content) VALUES
			(1,'hunt','tool_call','http_fetch','GET http://t.example.com/login.php'),
			(1,'hunt','tool_call','dir_brute','brute /admin')`,
		`INSERT INTO graph_nodes(project_id,task_id,seq,kind,payload,state) VALUES
			(1,1,1,'intent','{"text":"用已得凭据探后台"}','open'),
			(1,1,2,'fact','{"text":"弱口令命中"}','done')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err, q)
		}
	}
	n := &NodeAPI{DB: db, Bus: &eventRecorder{}}
	result := func(body string) {
		t.Helper()
		w := httptest.NewRecorder()
		n.ReportResult(w, httptest.NewRequest(http.MethodPost, "/api/nodes/result", strings.NewReader(body)))
		if w.Code != 200 {
			t.Fatalf("code=%d body=%s", w.Code, w.Body.String())
		}
	}

	// 两段运行：tokens_spent 应累计（第一段 300 + 第二段 700 = 1000）
	result(`{"task_id":1,"status":"done","tokens":{"prompt":200,"completion":100,"calls":1}}`)
	result(`{"task_id":1,"status":"done","tokens":{"prompt":500,"completion":200,"calls":2}}`)
	var spent int64
	if err := db.QueryRow(`SELECT tokens_spent FROM tasks WHERE id=1`).Scan(&spent); err != nil {
		t.Fatal(err)
	}
	if spent != 1000 {
		t.Fatalf("tokens_spent 应累计 1000，实际 %d", spent)
	}

	// 重排摘要：成果 + 未闭合方向 + 最近动作
	summary := n.buildContinueSummary(1)
	if !strings.Contains(summary, "未闭合方向（intent）") || !strings.Contains(summary, "用已得凭据探后台") {
		t.Fatalf("摘要应含 open 意图: %s", summary)
	}
	if !strings.Contains(summary, "最近动作: http_fetch") {
		t.Fatalf("摘要应含最近动作: %s", summary)
	}

	// Poll 下发 token_budget（max_task_tokens 设置 + 累计消耗）——直连 jout 逻辑
	// 不便构造节点鉴权，这里验证设置解析与累计列就位即可
	if err := store.SetSetting(db, "limits", `{"max_task_tokens": 800000}`); err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		MaxTaskTokens float64 `json:"max_task_tokens"`
	}
	if err := json.Unmarshal([]byte(store.GetSetting(db, "limits")), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.MaxTaskTokens != 800000 {
		t.Fatalf("max_task_tokens 设置解析不对: %v", cfg.MaxTaskTokens)
	}
}
