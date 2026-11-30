package pipeline

import (
	"strings"

	"github.com/wooluo/argus/internal/tools"
)

// kinds.go: 任务类型预设（借鉴 redcell session kinds 思路，原创实现）。
// 每种类型 = 工具子集 + 提示词段：OSINT 只开纯情报工具（合规——被动测绘，
// 零目标请求）；network 收起 Web 深扫描；code 只开代码检索与本地执行。
// general 是现状全量。未知 kind 一律回落 general，老任务（kind 列为空）同。
//
// 共同底线：report_finding / finding_step / update_finding / knowledge_* /
// record_fact / submit_intent 在所有类型下可用——写回与沉淀不设限。

// KindDef 一种任务类型。
type KindDef struct {
	ID     string
	Label  string
	Tools  []string // nil = 全量（不裁剪）
	Prompt string   // 拼进 system 的类型说明（空 = 不加段落）
}

// kindCoreTools 所有类型共用的核心工具（发现/利用链/知识/探索图写回）。
var kindCoreTools = []string{
	"report_finding", "finding_step", "update_finding",
	"knowledge_save", "knowledge_search", "knowledge_get",
	"record_fact", "submit_intent", "skill_get",
}

var KINDS = map[string]KindDef{
	"general": {ID: "general", Label: "Web 渗透（全量）"},

	"osint": {
		ID:    "osint",
		Label: "OSINT 情报收集",
		// 纯被动：FOFA 空间测绘 / whois / crt.sh / 公开仓库与漏洞库检索。
		// 不给任何对目标发请求的工具（http_*/kali_exec/host_discovery 等），
		// 平台口径即「零目标请求」的合规情报任务。
		Tools: append([]string{
			"fofa_search", "osint_lookup", "wayback_history",
			"ip_intel", "email_intel", "username_hunt",
			"github_search", "github_fetch", "exploitdb_search",
		}, kindCoreTools...),
		Prompt: "## 任务类型：OSINT 情报收集（纯被动）\n" +
			"本任务只做被动测绘与公开来源情报：FOFA 空间测绘、whois / crt.sh 证书" +
			"透明记录、Wayback 历史 URL、IP 画像（含 Shodan InternetDB）、邮箱泄露" +
			"查询、用户名跨平台探测、公开代码仓库与漏洞库检索。平台已收起一切主动" +
			"探测工具——" +
			"不会也不应对目标发起任何请求。产出以资产画像、公网暴露面清单与可复用" +
			"情报为主；发现的暴露配置 / 信息泄露用 report_finding 上报（severity " +
			"从暴露风险判断）。用 record_fact / submit_intent 把情报脉络写进探索图。",
	},

	"network": {
		ID:    "network",
		Label: "网络层渗透",
		// 主机/端口/服务层工具齐全；收起 Web 应用深扫描（爬虫/目录爆破/
		// nuclei/sqlmap/dalfox/dnslog）。
		Tools: append([]string{
			"host_discovery", "nmap_scan", "port_scan",
			"http_alive", "httpx_probe", "web_login", "http_fetch",
			"kali_exec", "kali_install", "run_script",
			"msf_search", "github_search", "github_fetch",
			"exploitdb_search", "exploitdb_fetch",
		}, kindCoreTools...),
		Prompt: "## 任务类型：网络层渗透\n" +
			"本任务以主机发现、端口/服务识别、服务版本与配置弱点为主：版本比对、" +
			"默认凭据、已知 CVE（msf_search / exploitdb 检索后 kali_exec 脚本化良性验证）。" +
			"Web 应用层深扫描工具已收起；识别出 Web 服务时只做存活与指纹（http_alive / " +
			"httpx_probe），不深入应用层测试。",
	},

	"code": {
		ID:    "code",
		Label: "源代码审计",
		// 代码检索 + 本地执行；不开任何对目标的网络探测工具。
		Tools: append([]string{
			"github_search", "github_fetch",
			"kali_exec", "kali_install", "run_script",
		}, kindCoreTools...),
		Prompt: "## 任务类型：源代码安全审计\n" +
			"本任务审计代码而非攻击目标：github 检索拉取目标仓库/代码，kali_exec / " +
			"run_script 本地分析。重点：依赖漏洞（对照 exploitdb_search / 已知 CVE）、" +
			"硬编码凭据、危险函数调用、反序列化与注入 sink、鉴权逻辑缺陷。发现必须" +
			"映射到具体文件与位置（finding_step 的 request 字段填 文件:行 + 代码摘录），" +
			"不需要对目标发起网络验证。",
	},
}

// KindFor 取类型定义；未知/空回落 general。
func KindFor(id string) KindDef {
	return KINDS[kindID(id)]
}

// kindID 归一化类型 ID；未知/空回落 general（老任务 kind 列为空同此）。
func kindID(id string) string {
	id = strings.ToLower(strings.TrimSpace(id))
	if _, ok := KINDS[id]; ok {
		return id
	}
	return "general"
}

// KindLabel 类型的展示名（未知回落 general 的）。
func KindLabel(id string) string { return KindFor(id).Label }

// toolsForKind 按类型裁剪注册表；general/未知 = 全量。
func toolsForKind(kind string) []tools.Tool {
	def := KindFor(kind)
	if def.Tools == nil {
		return tools.All()
	}
	all := tools.All()
	out := make([]tools.Tool, 0, len(def.Tools))
	for _, t := range all {
		for _, n := range def.Tools {
			if t.Name() == n {
				out = append(out, t)
				break
			}
		}
	}
	return out
}

// toolsForStageKind 阶段 ∩ 类型：两种预设同时生效（staged 模式）。
func toolsForStageKind(stage, kind string) []tools.Tool {
	def := KindFor(kind)
	if def.Tools == nil {
		return toolsForStage(stage)
	}
	allowed := map[string]bool{}
	for _, n := range def.Tools {
		allowed[n] = true
	}
	var out []tools.Tool
	for _, t := range toolsForStage(stage) {
		if allowed[t.Name()] {
			out = append(out, t)
		}
	}
	return out
}

// kindPromptBlock 类型的 system 提示段（空 = 不加）。
func kindPromptBlock(kind string) string {
	if p := KindFor(kind).Prompt; p != "" {
		return "\n\n" + p
	}
	return ""
}
