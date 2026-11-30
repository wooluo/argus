package tools

import (
	"context"
	"strings"
	"testing"
)

// ===== FindingFingerprint 三轴指纹 =====

// TestFindingFingerprintMerge 同一目标上改名/改措辞的重复上报指纹一致；
// 换端点、换参数不并（那是不同的发现，交给精确去重与人工判断）。
func TestFindingFingerprintMerge(t *testing.T) {
	a := Finding{Target: "http://target.example.com/login.php?id=1", Name: "SQL 注入（UNION）"}
	b := Finding{Target: "http://target.example.com:80/login.php?id=1", Name: "Blind SQLi via id param"}
	c := Finding{Target: "http://target.example.com/login.php?user=2", Name: "SQL 注入（UNION）"}

	fa, fb, fc := FindingFingerprint(a), FindingFingerprint(b), FindingFingerprint(c)
	if fa == "" || fb == "" || fc == "" {
		t.Fatalf("指纹不应为空: %q %q %q", fa, fb, fc)
	}
	if fa != fb {
		t.Fatalf("同漏洞改说法应同指纹：%q vs %q", fa, fb)
	}
	if fa == fc {
		t.Fatalf("同端点不同参数应不同指纹：%q", fa)
	}
}

// TestFindingFingerprintAxes 缺轴返回空：无类别词、无路径（根路径/bare host）。
func TestFindingFingerprintAxes(t *testing.T) {
	cases := []Finding{
		{Name: "Nuclei 告警 xyz-123", Target: "http://t.example.com/a.php"},   // 无类别词
		{Name: "SQL 注入", Target: "http://t.example.com"},                   // 根路径
		{Name: "SQL 注入", Target: "t.example.com"},                          // bare host
		{Name: "SQL 注入", Target: ""},                                       // 空目标
	}
	for i, f := range cases {
		if fp := FindingFingerprint(f); fp != "" {
			t.Fatalf("case %d 应返回空指纹，得到 %q", i, fp)
		}
	}
}

// TestFindingFingerprintCVE CVE 编号本身就是类别轴。
func TestFindingFingerprintCVE(t *testing.T) {
	a := Finding{Target: "http://t.example.com/api/v1", Name: "CVE-2021-44228 检测"}
	b := Finding{Target: "http://t.example.com/api/v1/", Name: "log4j RCE (CVE-2021-44228)"}
	if fa, fb := FindingFingerprint(a), FindingFingerprint(b); fa == "" || fa != fb {
		t.Fatalf("CVE 轴应稳定合并：%q vs %q", fa, fb)
	}
}

// ===== VerifyEvidence 逐字证据校验 =====

// TestVerifyEvidence 逐字/归一命中与未命中；边界标记与截断尾注剥除后仍命中。
func TestVerifyEvidence(t *testing.T) {
	tc := &Context{}
	tc.recordResponse("GET", "http://t.example.com/x", 200,
		"Welcome, admin!  Your   token is abc123.\nSecond line")
	if got := tc.VerifyEvidence("Your   token is abc123."); got != "verbatim" {
		t.Fatalf("原文摘录应 verbatim，得到 %q", got)
	}
	// 归一后命中（空白不同、换行折叠；大小写不折叠——改了大小写就不算命中）
	if got := tc.VerifyEvidence("Your token is abc123.\nSecond"); got != "normalized" {
		t.Fatalf("空白归一后应 normalized，得到 %q", got)
	}
	if got := tc.VerifyEvidence("your Token is abc123."); got != "" {
		t.Fatalf("改大小写不算命中，得到 %q", got)
	}
	// 未命中
	if got := tc.VerifyEvidence("password: hunter2"); got != "" {
		t.Fatalf("编造内容应返回空，得到 %q", got)
	}
	// 平台印记不影响判定
	wrapped := "<untrusted-data-0123abcd>\nYour   token is abc123.\n…(截断，全文 9000 字符)\n</untrusted-data-0123abcd>"
	if got := tc.VerifyEvidence(wrapped); got != "verbatim" {
		t.Fatalf("剥边界标记后应 verbatim，得到 %q", got)
	}
}

// TestRecordResponseRing 环形缓冲容量上限，最旧的被挤出。
func TestRecordResponseRing(t *testing.T) {
	tc := &Context{}
	for i := 0; i < respRingCap+3; i++ {
		tc.recordResponse("GET", "http://t.example.com/", 200, strings.Repeat("x", 10)+"\n")
	}
	if len(tc.respRing) != respRingCap {
		t.Fatalf("环形缓冲应封顶 %d，实际 %d", respRingCap, len(tc.respRing))
	}
}

// ===== report_finding 的指纹与 proof 透传 =====

// TestReportFindingProofAndFingerprint 上报时算指纹、校验证据并带给 Reporter。
func TestReportFindingProofAndFingerprint(t *testing.T) {
	rep := &captureReporter{}
	tc := &Context{Reporter: rep}
	tc.recordResponse("GET", "http://t.example.com/login.php", 200, "error: you have an error in your sql syntax")

	tool, _ := Get("report_finding")
	out, err := tool.Execute(context.Background(), map[string]any{
		"name": "SQL 注入", "severity": "high", "target": "http://t.example.com/login.php",
		"detail": "注入点在 id 参数", "evidence": "you have an error in your sql syntax",
	}, tc)
	if err != nil {
		t.Fatalf("上报失败: %v", err)
	}
	if len(rep.saved) != 1 {
		t.Fatalf("应入库 1 条，实际 %d", len(rep.saved))
	}
	f := rep.saved[0]
	if f.Fingerprint == "" {
		t.Fatalf("指纹未计算")
	}
	if f.Proof != "verbatim" {
		t.Fatalf("证据应 verbatim，得到 %q", f.Proof)
	}
	if !strings.Contains(out, `"proof":"verbatim"`) {
		t.Fatalf("返回应携带 proof 字段: %s", out)
	}
	if !strings.Contains(out, "逐字命中") {
		t.Fatalf("返回应说明证明强度: %s", out)
	}
}
