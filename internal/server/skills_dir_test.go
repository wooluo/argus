package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/wooluo/argus/internal/store"
)

// Anthropic Agent Skills 目录式布局回归：skills/<name>/SKILL.md + 资源文件
// 与既有平铺布局并存；skill 资源拉取带路径逃逸防护。
func TestDirLayoutSkillsAndResources(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARGUS_DATA", dir)
	skillDir := filepath.Join(dir, "skills", "docx-style")
	if err := os.MkdirAll(filepath.Join(skillDir, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(p, content string) {
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(skillDir, "SKILL.md"),
		"---\nname: docx-style\ndescription: >-\n  Office 文档处理剧本，附带脚本。\n---\n\n# docx\n用 scripts/build.py 生成文档")
	write(filepath.Join(skillDir, "scripts", "build.py"), "print('build')")
	write(filepath.Join(dir, "skills", "flat-old.md"), "# 平铺老技能\n正文")
	// 路径逃逸陷阱：技能目录**外**放一份机密，越界资源名不得读到它
	write(filepath.Join(dir, "skills", "outside-secret.txt"), "外部机密")

	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	n := &NodeAPI{DB: db, Bus: &eventRecorder{}}

	// 索引：目录式技能进任务书索引（含资源计数提示），平铺的也在
	block := n.buildSkillBlock()
	if !strings.Contains(block, "docx-style — Office 文档处理剧本，附带脚本。（含 1 个资源文件") {
		t.Fatalf("目录式技能应进索引并标注资源数: %s", block)
	}
	if !strings.Contains(block, "flat-old — 平铺老技能") {
		t.Fatalf("平铺技能应共存: %s", block)
	}

	// 节点面：正文 + 资源清单
	rctxFor := func() context.Context {
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("id", "1")
		return context.WithValue(context.Background(), chi.RouteCtxKey, rctx)
	}
	getSkill := func(query string) (int, map[string]any) {
		t.Helper()
		rec := httptest.NewRecorder()
		n.NodeSkill(rec, httptest.NewRequest(http.MethodGet, "/api/nodes/skill?"+query, nil).
			WithContext(rctxFor()))
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	code, out := getSkill("name=docx-style")
	if code != 200 {
		t.Fatalf("code=%d", code)
	}
	resources := out["resources"].([]any)
	if len(resources) != 1 {
		t.Fatalf("资源清单应有 1 项，实际 %v", resources)
	}

	// 资源文件拉取（file= 相对路径）
	rec := httptest.NewRecorder()
	n.NodeSkill(rec, httptest.NewRequest(http.MethodGet,
		"/api/nodes/skill?name=docx-style&file=scripts%2Fbuild.py", nil).WithContext(rctxFor()))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "print('build')") {
		t.Fatalf("资源拉取失败: %d %s", rec.Code, rec.Body.String())
	}

	// 路径逃逸拒绝：../ 试图读到技能目录外的文件——规范化后必须仍被
	// 关在技能目录内（读到的是目录内不存在的路径 → 404，绝不漏出目录）
	rec = httptest.NewRecorder()
	n.NodeSkill(rec, httptest.NewRequest(http.MethodGet,
		"/api/nodes/skill?name=docx-style&file=..%2Foutside-secret.txt", nil).WithContext(rctxFor()))
	if rec.Code == 200 || strings.Contains(rec.Body.String(), "外部机密") {
		t.Fatalf("路径逃逸应被拒绝: %d %s", rec.Code, rec.Body.String())
	}
}
