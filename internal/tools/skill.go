package tools

// skill.go: skill_get——技能剧本按需拉取（hack-skills 渐进式披露思路）。
// 任务书的 Skill 块只是索引（name — description），命中场景时用本工具拉全文
// 剧本：方法论、检查清单、绕过手法、payload 库。经节点注入的 skill_fetch
// 回连 server（与 knowledge_get 同通道）。

import (
	"context"
	"strings"
)

// SkillFetcher 节点注入的技能全文拉取回调（Extra["skill_fetch"]）。
type SkillFetcher func(name string) (string, error)

// SkillGetTool skill_get：拉取技能全文。
type SkillGetTool struct{}

func (SkillGetTool) Name() string { return "skill_get" }

func (SkillGetTool) Description() string {
	return "拉取一个领域技能的完整剧本（任务书的 Skill 索引里列出了全部可用技能：name — 描述）。\n" +
		"什么时候用：进入一个不熟悉/深水区场景时（如 SQLi 盲注出网、请求走私、模板注入、\n" +
		"文件上传绕过、AD 攻击面）先拉对应技能，按剧本的检查清单和 payload 库逐项推进，\n" +
		"比凭记忆裸打覆盖率高得多。全文较长，命中场景再看，不要把索引里的技能全拉一遍。"
}

func (SkillGetTool) Parameters() map[string]any {
	return Schema(map[string]any{
		"name": Prop("string", "技能名（任务书 Skill 索引里的 name）"),
	}, "name")
}

func (SkillGetTool) Execute(ctx context.Context, args map[string]any, tc *Context) (string, error) {
	name := strings.TrimSpace(ArgString(args, "name", ""))
	if name == "" {
		return "", Errorf("name 必填")
	}
	fetch, ok := tc.Extra["skill_fetch"].(func(string) (string, error))
	if !ok {
		return "", Errorf("技能通道不可用")
	}
	content, err := fetch(name)
	if err != nil {
		return "", err
	}
	content = strings.TrimSpace(content)
	if content == "" {
		return "", Errorf("技能 %s 内容为空", name)
	}
	// 剥 frontmatter（任务书的索引已有 name/description，正文直接给剧本）
	if strings.HasPrefix(content, "---") {
		if end := strings.Index(content[3:], "\n---"); end >= 0 {
			rest := content[3+end+4:]
			if j := strings.Index(rest, "\n"); j >= 0 {
				content = strings.TrimSpace(rest[j+1:])
			} else {
				content = strings.TrimSpace(rest)
			}
		}
	}
	return Truncate(content, 40000), nil
}

func init() { Register(SkillGetTool{}) }
