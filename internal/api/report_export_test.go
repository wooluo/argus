package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

// newChiID 构造带 id 路由参数的请求上下文。
func newChiID(id string) context.Context {
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", id)
	return context.WithValue(context.Background(), chi.RouteCtxKey, rctx)
}

// SARIF / JSON 导出回归：误报不进 SARIF、严重度映射、pending 标 needs_review；
// JSON 打包发现与资产统计。
func TestExportSARIFAndJSON(t *testing.T) {
	db, a := newKnowledgeFixture(t)
	must := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	must(`INSERT INTO projects(id,name,scope,authorized) VALUES(1,'演示项目','[]',1)`)
	must(`INSERT INTO tasks(id,project_id,status,mode) VALUES(1,1,'done','autonomous')`)
	must(`INSERT INTO findings(project_id,name,severity,target,detail,evidence,status,proof) VALUES
		(1,'SQL 注入','high','http://t.example.com/login.php?id=1','注入点','回显','confirmed','verbatim'),
		(1,'XSS 存储型','medium','http://t.example.com/comment','存储 XSS','script','pending',''),
		(1,'误报条目','low','http://t.example.com/x','误报','无','false_positive','')`)

	get := func(format string) (int, string) {
		t.Helper()
		rec := httptest.NewRecorder()
		rctx := newChiID("1")
		a.ExportReport(rec, httptest.NewRequest(http.MethodGet,
			"/api/projects/1/report/export?format="+format, nil).WithContext(rctx))
		return rec.Code, rec.Body.String()
	}

	// SARIF
	code, body := get("sarif")
	if code != 200 {
		t.Fatalf("sarif code=%d body=%s", code, body)
	}
	var sarif struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Properties map[string]any `json:"properties"`
			Results    []struct {
				RuleID   string         `json:"ruleId"`
				Level    string         `json:"level"`
				Properti map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(body), &sarif); err != nil {
		t.Fatalf("sarif 解析失败: %v\n%s", err, body)
	}
	if sarif.Version != "2.1.0" || len(sarif.Runs) != 1 {
		t.Fatalf("SARIF 版本/runs 不对: %+v", sarif)
	}
	if len(sarif.Runs[0].Results) != 2 {
		t.Fatalf("误报应被剔除，应为 2 条结果，实际 %d", len(sarif.Runs[0].Results))
	}
	if sarif.Runs[0].Results[0].Level != "error" {
		t.Fatalf("high 应映射 error")
	}
	if sarif.Runs[0].Results[1].Level != "warning" {
		t.Fatalf("medium 应映射 warning")
	}
	if sarif.Runs[0].Results[1].Properti["needs_review"] != true {
		t.Fatalf("pending 应标 needs_review")
	}
	if sarif.Runs[0].Properties["project_name"] != "演示项目" {
		t.Fatalf("runs.properties 应带项目名")
	}

	// JSON
	code, body = get("json")
	if code != 200 {
		t.Fatalf("json code=%d", code)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("json 解析失败: %v", err)
	}
	fs, _ := out["findings"].([]any)
	if len(fs) != 3 {
		t.Fatalf("JSON 打包应含全部 3 条发现（含误报，下游自行过滤），实际 %d", len(fs))
	}
	if _, ok := out["assets"].(map[string]any)["by_type"]; !ok {
		t.Fatalf("JSON 应含资产统计")
	}
	if !strings.Contains(body, "SQL 注入") {
		t.Fatalf("JSON 应含发现名")
	}
}
