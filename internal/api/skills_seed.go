package api

// skills_seed.go: 内置技能库预置（hack-skills 精选子集，MIT）。首次启动时
// 若 skills 目录没有任何 .md，把嵌入的剧本落盘——agent 的任务书从此带一份
// 渗透方法论的技能索引（渐进式披露：索引在 brief，全文经 skill_get 拉取）。
// 幂等：目录里已有技能文件就不动（用户自建的与禁用状态都不受影响）。

import (
	"embed"
	"log"
	"os"
	"path/filepath"
	"strings"
)

//go:embed skills_seed/*.md
var skillsSeed embed.FS

// SeedSkills 首次启动把内置技能剧本写入 <dataDir>/skills（目录已有 .md 则跳过）。
func SeedSkills(dataDir string) {
	dir := filepath.Join(dataDir, "skills")
	entries, err := os.ReadDir(dir)
	if err == nil {
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".md") {
				return // 已有技能：不覆盖用户库
			}
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Printf("[skills] 目录创建失败: %v", err)
		return
	}
	files, err := skillsSeed.ReadDir("skills_seed")
	if err != nil {
		return
	}
	n := 0
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".md") {
			continue
		}
		b, err := skillsSeed.ReadFile("skills_seed/" + f.Name())
		if err != nil {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, f.Name()), b, 0o644); err != nil {
			log.Printf("[skills] 写入 %s 失败: %v", f.Name(), err)
			continue
		}
		n++
	}
	if n > 0 {
		log.Printf("[skills] 已预置 %d 个内置技能剧本（来源 yaklang/hack-skills，MIT；索引随任务书下发，全文经 skill_get 拉取）", n)
	}
}
