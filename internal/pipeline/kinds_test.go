package pipeline

import (
	"testing"

	"github.com/wooluo/argus/internal/tools"
)

// hasTool 工具集里是否含指定工具。
func hasTool(ts []tools.Tool, name string) bool {
	for _, t := range ts {
		if t.Name() == name {
			return true
		}
	}
	return false
}

// TestKindFor 未知/空回落 general（老任务 kind 列为空同此）。
func TestKindFor(t *testing.T) {
	if got := KindFor("").ID; got != "general" {
		t.Fatalf("空 kind 应回落 general，得到 %s", got)
	}
	if got := KindFor("nonsense").ID; got != "general" {
		t.Fatalf("未知 kind 应回落 general，得到 %s", got)
	}
	if got := KindFor(" OSINT ").ID; got != "osint" {
		t.Fatalf("应容忍大小写与空白，得到 %s", got)
	}
}

// TestToolsForKind OSINT 裁掉一切主动探测工具；general 全量。
func TestToolsForKind(t *testing.T) {
	osint := toolsForKind("osint")
	if !hasTool(osint, "fofa_search") || !hasTool(osint, "osint_lookup") {
		t.Fatalf("OSINT 应保留被动测绘工具")
	}
	if !hasTool(osint, "record_fact") || !hasTool(osint, "report_finding") {
		t.Fatalf("OSINT 应保留写回与发现工具")
	}
	for _, banned := range []string{"nuclei_scan", "sqlmap_detect", "http_fetch",
		"katana_crawl", "kali_exec", "nmap_scan", "host_discovery", "web_login"} {
		if hasTool(osint, banned) {
			t.Fatalf("OSINT 不应含主动工具 %s", banned)
		}
	}

	code := toolsForKind("code")
	if !hasTool(code, "github_fetch") || !hasTool(code, "run_script") {
		t.Fatalf("code 应含代码检索与本地执行")
	}
	if hasTool(code, "http_fetch") || hasTool(code, "nmap_scan") {
		t.Fatalf("code 不应含目标探测工具")
	}

	network := toolsForKind("network")
	if !hasTool(network, "nmap_scan") || !hasTool(network, "msf_search") {
		t.Fatalf("network 应含主机/端口/漏洞检索工具")
	}
	if hasTool(network, "nuclei_scan") || hasTool(network, "dir_brute") {
		t.Fatalf("network 不应含 Web 深扫描工具")
	}

	if len(toolsForKind("general")) != len(toolsForKind("unknown-fallback")) {
		t.Fatalf("general 与未知回落都应是全量")
	}
}

// TestToolsForStageKind 阶段 ∩ 类型同时生效。
func TestToolsForStageKind(t *testing.T) {
	// recon 阶段全量本就有 fofa_search；osint 交集不小于此
	got := toolsForStageKind("recon", "osint")
	if !hasTool(got, "fofa_search") || hasTool(got, "kali_exec") {
		t.Fatalf("recon∩osint 应保留 fofa 且排除 kali_exec")
	}
	// vulnscan 阶段的 nuclei 在 osint 下被裁掉，只剩检索类
	got = toolsForStageKind("vulnscan", "osint")
	if hasTool(got, "nuclei_scan") || hasTool(got, "sqlmap_detect") {
		t.Fatalf("vulnscan∩osint 不应含主动扫描工具")
	}
	if !hasTool(got, "github_search") {
		t.Fatalf("vulnscan∩osint 应保留 github_search")
	}
	// general 走原阶段逻辑
	if len(toolsForStageKind("recon", "general")) != len(toolsForStage("recon")) {
		t.Fatalf("general 不应改变阶段工具集")
	}
}
