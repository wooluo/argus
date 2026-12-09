package tools

// ===== 发现指纹与证据校验（借鉴 ARTEX 双轴去重思想，原创实现） =====
//
// FindingFingerprint：三轴确定性指纹（漏洞类别 + 资产 + 端点），同一漏洞换个
// 说法再报（改了名称/措辞）也能归并，补足既有「同名+同目标」精确去重。
// 任一轴提取不出来就返回空串——宁可不合并也不误合并，空指纹走原有精确去重。
//
// VerifyEvidence：逐字证据校验。report_finding 声明的证据摘录若能在最近录制
// 的响应原文里逐字找到，证明强度 verbatim / normalized；找不到返回空——
// 可能证据来自外部工具输出（kali/nuclei 不走录制窗口），也可能就是编造。
// 结果随发现入库（proof 列），报告按证明强度标注，不阻断上报。

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// vulnClassKeywords 漏洞类别关键词表（顺序即优先级：具体类别在前，泛化在后）。
// 命中任一关键词即归入该类；全不命中再试 CVE 编号；仍无 → 返回空。
var vulnClassKeywords = []struct {
	class string
	keys  []string
}{
	{"sqli", []string{"sql 注入", "sql注入", "sqli", "sqlmap", "blind sql", "union select", "报错注入", "布尔盲注", "时间盲注"}},
	{"xss", []string{"xss", "跨站脚本"}},
	{"ssti", []string{"ssti", "模板注入", "template injection", "jinja", "smarty", "freemarker"}},
	{"cmdi", []string{"命令注入", "命令执行", "command injection", "rce", "远程代码执行", "代码执行", "代码注入", "getshell", "webshell"}},
	{"ssrf", []string{"ssrf", "服务端请求伪造"}},
	{"xxe", []string{"xxe", "xml 外部实体", "xml外部实体", "xml injection"}},
	{"lfi", []string{"文件包含", "lfi", "目录遍历", "目录穿越", "路径遍历", "path traversal", "任意文件读取", "文件读取", "arbitrary file read"}},
	{"idor", []string{"idor", "越权", "未授权访问", "水平越权", "垂直越权", "访问控制", "access control", "权限绕过"}},
	{"auth", []string{"弱口令", "弱密码", "默认凭据", "默认口令", "默认密码", "爆破", "brute", "登录绕过", "认证绕过"}},
	{"upload", []string{"文件上传", "file upload"}},
	{"deser", []string{"反序列化", "deserial"}},
	{"cors", []string{"cors", "跨域配置"}},
	{"redirect", []string{"开放重定向", "url 跳转", "url跳转", "open redirect", "任意跳转"}},
	{"csrf", []string{"csrf", "跨站请求伪造"}},
	{"crlf", []string{"crlf", "头注入", "header injection", "请求走私", "smuggling", "响应拆分"}},
	{"session", []string{"会话固定", "session 固定", "session fixation", "jwt", "token 校验", "cookie 属性", "httponly"}},
	{"clickjack", []string{"点击劫持", "clickjacking", " framing", "frame 嵌套"}},
	{"infoleak", []string{"信息泄露", "敏感信息", "源码泄露", "备份文件", ".git", ".env", ".svn", "调试接口", "目录列表", "目录浏览", "堆栈泄露", "报错信息泄露", "泄露"}},
	{"misconfig", []string{"配置错误", "默认页面", "默认安装", "弱配置", "管理后台", "控制台", "安全头", "缺失", "tls", "证书", "缓存", "banner", "示例页面"}},
}

var cveRE = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}`)

// vulnClass 从名称提取归一化漏洞类别；提取不出返回空。
// CVE 编号最精确，带编号的名称直接以编号为类别轴（优先于关键词表——
// 「log4j RCE (CVE-2021-44228)」与「CVE-2021-44228 检测」应同轴合并）。
func vulnClass(name string) string {
	lower := strings.ToLower(name)
	if m := cveRE.FindString(lower); m != "" {
		return m
	}
	for _, e := range vulnClassKeywords {
		for _, k := range e.keys {
			if strings.Contains(lower, k) {
				return e.class
			}
		}
	}
	return ""
}

// fingerprintHost 目标 → 规范化 host[:port]（默认端口剥掉）。解析不出 URL 就
// 把整个 target 视作主机串（IP/主机名/服务描述原样小写），空串返回空。
func fingerprintHost(target string) string {
	t := strings.TrimSpace(target)
	if t == "" {
		return ""
	}
	if !strings.Contains(t, "://") {
		t = "scheme://" + t
	}
	if u, err := url.Parse(t); err == nil && u.Host != "" {
		host := strings.ToLower(u.Hostname())
		if host == "" {
			return ""
		}
		if p := u.Port(); p != "" &&
			!((u.Scheme == "http" && p == "80") || (u.Scheme == "https" && p == "443")) {
			host += ":" + p
		}
		return host
	}
	return strings.ToLower(strings.Trim(t, "/"))
}

// fingerprintEndpoint 目标 → 「路径|参数名」。路径必须非根（根路径 + 类别 +
// 主机的组合会把同站不同根漏洞误并），参数名取查询串第一个键（排序取稳定）。
func fingerprintEndpoint(target string) (string, bool) {
	t := strings.TrimSpace(target)
	if !strings.Contains(t, "://") {
		t = "scheme://" + t
	}
	u, err := url.Parse(t)
	if err != nil {
		return "", false
	}
	path := strings.TrimRight(u.EscapedPath(), "/")
	if path == "" || path == "/" {
		return "", false
	}
	if keys := u.Query(); len(keys) > 0 {
		names := make([]string, 0, len(keys))
		for k := range keys {
			names = append(names, k)
		}
		sort.Strings(names)
		return path + "|" + names[0], true
	}
	return path, true
}

// FindingFingerprint 三轴 SHA-256 指纹。类别或端点轴提取不出 → 返回空串
// （调用方回退「同名+同目标」精确去重，绝不误合并）。
func FindingFingerprint(f Finding) string {
	class := vulnClass(f.Name)
	host := fingerprintHost(f.Target)
	if class == "" || host == "" {
		return ""
	}
	ep, ok := fingerprintEndpoint(f.Target)
	if !ok {
		return ""
	}
	sum := sha256.Sum256([]byte(class + "\x00" + host + "\x00" + ep))
	return hex.EncodeToString(sum[:])
}

// ---------- 逐字证据校验 ----------

var (
	untrustTagRE = regexp.MustCompile(`</?untrusted-data-[0-9a-f]+>`)
	truncMarkRE  = regexp.MustCompile(`…\(截断，全文 \d+ 字符\)`)
)

// normProofText 校验前的归一化：剥不可信边界标记与截断尾注、压空白。
// 模型从工具输出里抄证据时会带上边界标记或截断尾注，这些是平台印上去的，
// 不影响「摘录确实来自真实响应」的判定。
func normProofText(s string) string {
	s = untrustTagRE.ReplaceAllString(s, "")
	s = truncMarkRE.ReplaceAllString(s, "")
	return strings.Join(strings.Fields(s), " ")
}

// stripProofMarks 剥平台印记（不可信边界标记/截断尾注），不动原文空白——
// verbatim 判定要求逐字（含空白），归一化在命中失败后才做。
func stripProofMarks(s string) string {
	s = untrustTagRE.ReplaceAllString(s, "")
	return truncMarkRE.ReplaceAllString(s, "")
}

// QuoteMatch 判定摘录是否逐字/归一出现在响应正文里。节点侧（VerifyEvidence
// 的环形缓冲）与 server 侧（finding_evidence 复核，traffic_logs.response_body）
// 共用同一实现——两端判定口径必须一致，否则同一摘录两端给出不同证明强度。
// 返回 "verbatim" / "normalized" / ""（未命中）。
func QuoteMatch(body, quote string) string {
	q := strings.TrimSpace(stripProofMarks(quote))
	if q == "" || body == "" {
		return ""
	}
	if strings.Contains(body, q) {
		return "verbatim"
	}
	if strings.Contains(normProofText(body), normProofText(q)) {
		return "normalized"
	}
	return ""
}

// VerifyEvidence 逐字证据校验：证据摘录是否出现在最近录制的响应原文里。
// 返回 "verbatim"（原文逐字命中）/ "normalized"（空白归一后命中）/ ""（未命中）。
// 只覆盖平台自研 HTTP 工具的录制窗口——kali_exec/nuclei 等外部工具输出不在
// 其中，未命中不代表造假，报告按「证明强度」展示而不是当错误处理。
func (tc *Context) VerifyEvidence(evidence string) string {
	if tc == nil {
		return ""
	}
	if strings.TrimSpace(stripProofMarks(evidence)) == "" {
		return ""
	}
	tc.respMu.Lock()
	defer tc.respMu.Unlock()
	for i := len(tc.respRing) - 1; i >= 0; i-- { // 最近响应优先
		if m := QuoteMatch(tc.respRing[i].body, evidence); m != "" {
			return m
		}
	}
	return ""
}

// respRecord 录制的一条响应（证据校验用）。
type respRecord struct {
	method, url string
	status      int
	body        string
}

const (
	respRingCap   = 32      // 保留最近 32 条响应
	respBodyLimit = 1 << 18 // 单条响应体留 256 KiB，足够证据比对，不撑内存
)

// recordResponse 把响应压入环形缓冲（DoRequest 专用；agent 循环内顺序执行，
// 加锁只为防御未来并行调用）。
func (tc *Context) recordResponse(method, rawURL string, status int, body string) {
	if tc == nil {
		return
	}
	if len(body) > respBodyLimit {
		body = body[:respBodyLimit]
	}
	tc.respMu.Lock()
	defer tc.respMu.Unlock()
	if len(tc.respRing) >= respRingCap {
		copy(tc.respRing, tc.respRing[1:])
		tc.respRing[len(tc.respRing)-1] = respRecord{method, rawURL, status, body}
		return
	}
	tc.respRing = append(tc.respRing, respRecord{method, rawURL, status, body})
}

// boundedBody 取证响应体截断（SaveTraffic 的 responseBody 参数用）：与
// respBodyLimit 同界 256 KiB——证据摘录比对够用，不把 SQLite 撑爆。
func boundedBody(body string) string {
	if len(body) > respBodyLimit {
		return body[:respBodyLimit]
	}
	return body
}
