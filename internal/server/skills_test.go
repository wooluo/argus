package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wooluo/argus/internal/config"
	"github.com/wooluo/argus/internal/store"
)

// 技能渐进式披露回归：任务书的 Skill 块是「name — description」索引（不拼
// 正文），全量启用的几十个技能不撑爆任务书；全文经 skill_get 回连拉取。
func TestBuildSkillBlockIndex(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARGUS_DATA", dir)
	config.Load() // 刷新 config 缓存（如有）
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, "skills", name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "skills"), 0o755); err != nil {
		t.Fatal(err)
	}
	write("sqli.md", "---\nname: sqli-sql-injection\ndescription: >-\n  SQL injection playbook. Use when\n  input reaches SQL queries.\n---\n\n# SQLi\n正文……（很长）")
	write("xss.md", "---\nname: xss-cross-site-scripting\ndescription: XSS playbook（单行）\n---\n\n# XSS\n正文……")
	write("no-fm.md", "# 无 frontmatter 技能\n正文")

	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// settings 不写（缺省 = 全部启用）
	meta, _ := json.Marshal([]map[string]any{})
	_ = store.SetSetting(db, "skills", string(meta))
	n := &NodeAPI{DB: db}

	block := n.buildSkillBlock()
	if !strings.Contains(block, "skill_get") {
		t.Fatalf("索引应指引 skill_get: %s", block)
	}
	if !strings.Contains(block, "sqli-sql-injection — SQL injection playbook") {
		t.Fatalf("折叠块 description 应解析: %s", block)
	}
	if !strings.Contains(block, "XSS playbook（单行）") {
		t.Fatalf("单行 description 应解析: %s", block)
	}
	if !strings.Contains(block, "无 frontmatter 技能") {
		t.Fatalf("无 frontmatter 应回退标题: %s", block)
	}
	// 索引化：正文不进任务书
	if strings.Contains(block, "正文……（很长）") {
		t.Fatalf("索引模式不应包含技能正文")
	}
}

// parseSkillMeta 的三形态。
func TestParseSkillMeta(t *testing.T) {
	name, desc := parseSkillMeta("fm", "---\nname: my-skill\ndescription: >-\n  line one\n  line two\n---\nbody")
	if name != "my-skill" || !strings.Contains(desc, "line one") || !strings.Contains(desc, "line two") {
		t.Fatalf("折叠块解析不对: %q / %q", name, desc)
	}
	name, desc = parseSkillMeta("plain", "# 标题技能\n正文")
	if name != "plain" || desc != "标题技能" {
		t.Fatalf("标题回退不对: %q / %q", name, desc)
	}
	// 长描述截断
	long := strings.Repeat("长", 200)
	_, desc = parseSkillMeta("fm2", "---\ndescription: "+long+"\n---\nbody")
	if len([]rune(desc)) > 161 {
		t.Fatalf("长描述应截断到 160 字符: %d", len([]rune(desc)))
	}
}
