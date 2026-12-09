// Package tools 移植自 AutoPentest tools/base.py + registry.py —— 工具框架。
// 每个内置工具实现 Tool 接口，注册进全局 Registry，由 Agent 循环调度。
package tools

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Error 工具执行错误（会作为 tool 消息回给模型继续推理，不终止任务）。
type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }

// Errorf 构造工具错误。
func Errorf(format string, args ...any) error {
	return &Error{Msg: fmt.Sprintf(format, args...)}
}

// FindingStep 利用链的一步（证据驱动交付：触发请求 + 关键响应 + 本步结论）。
type FindingStep struct {
	Note       string `json:"note"`
	Request    string `json:"request"`
	Response   string `json:"response"`
	Conclusion string `json:"conclusion"`
}

// Finding 工具上报的漏洞条目（report_finding / update_finding 用）。
type Finding struct {
	ID       int64         `json:"id"`
	Name     string        `json:"name"`
	Severity string        `json:"severity"` // critical/high/medium/low/info
	Target   string        `json:"target"`
	Detail   string        `json:"detail"`
	PoC      string        `json:"poc,omitempty"`
	Evidence string        `json:"evidence,omitempty"`
	Source   string        `json:"source"`          // 工具名 / agent
	Status   string        `json:"status"`          // pending/confirmed/false_positive
	Steps    []FindingStep `json:"steps,omitempty"` // 利用链步骤记录
	// Fingerprint 三轴确定性指纹（类别+资产+端点，见 finding_fp.go）。节点/
	// server 双端各自计算比对，「同名+同目标」之外的第二层去重键；空=轴不全，
	// 回退精确去重。
	Fingerprint string `json:"fingerprint,omitempty"`
	// Proof 逐字证据校验结果：verbatim（逐字命中响应原文）/ normalized
	//（归一后命中）/ 空（未命中或来自外部工具输出）。报告按证明强度标注。
	Proof string `json:"proof,omitempty"`
	// POE 证明强度自评 0-4（ARTEX POE level 语义）：0=仅推测，1=扫描器告警，
	// 2=间接特征，3=响应原文回显/差异，4=可稳定复现的完整利用链。
	// verification=verified 需要 ≥3 且证据摘录在绑定流量里逐字命中（server 复核）。
	POE int `json:"poe,omitempty"`
	// EvidenceRefs 证据绑定：发现 ↔ 具体流量记录（ARTEX evidence binding 语义）。
	// Ref 是 SaveTraffic 返回的任务内流量编号（T1、T2…，http_fetch/web_login 的
	// 结果里带 traffic_ref）；server 按 task 内顺序对齐 traffic_logs 后逐字复核
	// Quote——编造的摘录在服务端复核时无所遁形，重启后仍可追溯。
	EvidenceRefs []EvidenceBinding `json:"evidence_refs,omitempty"`
}

// EvidenceBinding 一条证据绑定（ref + 摘录 + 角色）。
type EvidenceBinding struct {
	Ref   string `json:"ref"`            // 任务内流量编号（T<n>）
	Quote string `json:"quote"`          // 从该流量响应体里逐字核对的摘录
	Role  string `json:"role,omitempty"` // request/response/corroboration（缺省 response）
}

// Knowledge 一条待沉淀的经验（节点 → server 知识库）。三层文档：Title 具体
// 到一眼能认出；Summary 一句话说明教什么、何时用——进任务书的知识索引；
// Content 完整做法与证据，Agent 命中后按需 knowledge_get 拉取。
type Knowledge struct {
	Title   string `json:"title"`
	Content string `json:"content"`
	Summary string `json:"summary,omitempty"`
	// Scope 适用范围：跨目标的通用方法论填 global；只对本项目成立的事实
	//（凭据、目标环境细节）填 project（默认）——不会注入别的项目的任务书。
	Scope string `json:"scope,omitempty"`
	// Kind 来源类别：reflection（任务后复盘）/ agent（knowledge_save）/
	// credential（验证过的凭据）。
	Kind string `json:"kind,omitempty"`
}

// GraphNode 探索图写回节点（record_fact / submit_intent 写回，发现入库自动
// 建 finding 节点）。Parents 引用本任务内先前写回返回的 1 起本地编号；
// Assets 是关联资产的 URL/主机串（server 解析成资产 id 锚定，找不到留原文）。
// server 按上报顺序持久化，本地编号与数组序一致。
type GraphNode struct {
	Kind    string   `json:"kind"`            // intent/fact/finding/hint
	Text    string   `json:"text"`            // 节点正文（一句话事实/意图）
	State   string   `json:"state,omitempty"` // open/done/blocked/stopped
	Assets  []string `json:"assets,omitempty"`
	Parents []int64  `json:"parents,omitempty"` // 1 起的本地节点编号
	// FindingID kind=finding 时关联的本地发现编号（server 落 payload.finding_id，
	// 探索图据此跳转发现库）。
	FindingID int64 `json:"finding_id,omitempty"`
	// Seq 任务内全局序号（1 起，memReporter 赋值）。增量分批上报时 server
	// 靠它对齐 Parents 引用——每批只带未确认的尾部，序号不能按批内位置算。
	Seq int64 `json:"seq,omitempty"`
}

// GraphStateUpdate 已上报节点的状态修正（submit_intent 闭合方向后随增量同步
// server，探索图页面与引擎状态一致）。
type GraphStateUpdate struct {
	Seq   int64  `json:"seq"`
	State string `json:"state"`
}

const (
	KnowledgeScopeProject = "project"
	KnowledgeScopeGlobal  = "global"
)

// Reporter 节点侧数据上报通道：工具产出（资产/漏洞/证据）经此回传 server。
type Reporter interface {
	// SaveAsset 上报或更新资产（type: domain/ip/port/url/tech）。
	SaveAsset(ctx context.Context, typ, value string, meta map[string]any)
	// SaveFinding 创建漏洞条目，返回 finding_id。
	SaveFinding(ctx context.Context, f Finding) (int64, error)
	// UpdateFinding 更新已有条目（状态/详情/利用链步骤）。
	UpdateFinding(ctx context.Context, id int64, patch map[string]any) error
	// SaveEvidence 固化证据（http 流量/命令输出）。
	SaveEvidence(ctx context.Context, typ, content string, meta map[string]any)
	// SaveTraffic 结构化流量录制（http_fetch/web_login 自动落 TrafficLog，可回放）。
	// responseBody 是取证比对用的完整响应体（上限 256 KiB，区别于给 UI 的短
	// snippet）。返回任务内流量编号（1 起）——工具把它以 T<n> 形式回给模型，
	// report_finding 的 evidence_refs 引用它做证据绑定。
	SaveTraffic(ctx context.Context, method, rawURL, reqBody string, status int, snippet, responseBody, sourceTool string) int64
	// SaveSession 登录会话上报（server 侧重放复放认证后请求用；节点本地另有磁盘持久化）。
	SaveSession(ctx context.Context, baseURL, user string, cookies map[string]string)
	// SaveKnowledge 沉淀可复用经验（经 server 落知识库，后续任务携带索引）。
	SaveKnowledge(ctx context.Context, k Knowledge) error
	// SearchKnowledge 检索本任务内沉淀的经验（跨任务的知识库见任务书索引）。
	SearchKnowledge(ctx context.Context, query string, limit int) []map[string]any
	// AddGraphNode 探索图写回：记录事实/意图/发现节点（结构化血缘），返回
	// 1 起的本地节点编号（后续写回的 Parents 引用它）。
	AddGraphNode(ctx context.Context, n GraphNode) (int64, error)
	// Log 审计日志（stage/actor/内容）。
	Log(ctx context.Context, actor, stage, message string)
	// LLMDesc 当前模型描述（任务启动日志用）。
	LLMDesc() string
}

// Session HTTP 会话（web_login 建立后 http_fetch/web_crawl 复用：cookie 桶 + 基址）。
// 图引擎多 worker 并行共享同一会话——Mu 保护 cookie 桶的并发读写（单会话
// 时代无人竞争，锁开销可忽略）。
type Session struct {
	Cookies map[string]string
	BaseURL string
	User    string
	Mu      sync.Mutex `json:"-"`
}

// Context 工具执行上下文（对应原版 ToolContext）。
type Context struct {
	TaskID      int64
	ProjectID   int64
	ProjectName string
	Description string      // 项目说明 / 测试规范
	Scope       interface { // 范围护栏（避免包循环，结构体接口化）
		CheckHost(host string) bool
		CheckURL(url string) bool
		EnsureHost(host string) error
		EnsureURL(url string) error
		Describe() string
	}
	Reporter Reporter
	Session  *Session       // 登录会话（auth_session 维护）
	Workdir  string         // 节点本地工作目录（脚本/产物）
	Extra    map[string]any // 扩展位（MCP 工具/节点元数据）
	// Limits 任务级限速参数，由 server 按设置页 limits 下发（nil=不限速）。
	// Throttle 由 DoRequest 按 Limits 创建；外部只读，内部线程安全。
	Limits   *Limits
	throttle *Throttle

	// respRing 最近 HTTP 响应环形缓冲（DoRequest 写入，VerifyEvidence 读）：
	// 逐字证据校验的数据源，见 finding_fp.go。
	respMu   sync.Mutex
	respRing []respRecord

	// dedup GET 去重缓存（噪音档位启用时，逻辑见 throttle.go）：TTL 内的重复
	// GET/HEAD 直接回缓存，不再消耗目标速率配额。并发安全（http_alive 等
	// 批量工具并发走 doRequest）。
	dedupMu sync.Mutex
	dedup   map[string]dedupEntry
}

// Tool 内置工具接口。
type Tool interface {
	Name() string
	Description() string
	// Parameters JSON schema（OpenAI function calling 格式）。
	Parameters() map[string]any
	// Execute 执行；返回给模型看的文本结果。
	Execute(ctx context.Context, args map[string]any, tc *Context) (string, error)
}

// ---------- Registry（对应 registry.py） ----------

var registry = map[string]Tool{}

// Register 注册工具（重名后者覆盖，便于测试替换）。
func Register(t Tool) { registry[t.Name()] = t }

// DoRequest 经限速层发 HTTP 请求。follow=true 跟随重定向（最多 10 跳，逐跳
// 范围复核）并捕获 Set-Cookie 写回会话；follow=false 只请求给定 URL（返回
// 重定向响应本身，不跟随）。返回 (状态码, 响应体, 最终URL, 拦截信息, 错误)。
//
// 所有自研 HTTP 工具都应走这个方法，不要自己建 http.Client——否则限速、拨号
// 钉扎、重定向闸和拦截识别都不生效，被目标封了模型也不知道。
func (tc *Context) DoRequest(ctx context.Context, method, rawURL, body string, headers map[string]string, follow bool) (int, string, string, *BlockInfo, error) {
	status, bodyStr, finalURL, block, _, err := tc.doRequest(ctx, method, rawURL, body, headers, follow, 4<<20)
	return status, bodyStr, finalURL, block, err
}

// doRequest DoRequest 的内部形态：多一个响应体读取上限（批量探测类工具
// http_alive/dir_brute 只要标题/长度，20KB/1MB 足够，不必拉满 4MB）与响应头
// （存活探测要读 Server 头）。
func (tc *Context) doRequest(ctx context.Context, method, rawURL, body string, headers map[string]string, follow bool, readLimit int64) (int, string, string, *BlockInfo, http.Header, error) {
	// GET 去重缓存（噪音档位启用时）：TTL 内的重复 GET/HEAD 直接回缓存，
	// 不再消耗目标速率配额；命中经 X-Argus-Dedup 合成响应头标注——不改写
	// 响应体，工具侧的 JSON 解析不受影响
	dedupKey := ""
	var dedupTTL time.Duration
	if tc.Limits != nil {
		if ttl, ok := tc.Limits.DedupTTL(); ok && body == "" {
			switch strings.ToUpper(method) {
			case "GET", "HEAD":
				dedupKey, dedupTTL = strings.ToUpper(method)+"|"+rawURL, ttl
			}
		}
	}
	if dedupKey != "" {
		if e, hit := tc.dedupGet(dedupKey, dedupTTL); hit {
			hdr := http.Header{}
			hdr.Set("X-Argus-Dedup", fmt.Sprintf("hit; age=%.0fs", time.Since(e.at).Seconds()))
			return e.status, e.body, e.final, nil, hdr, nil
		}
	}
	// 限速按目标 host 分桶：先解析 host（解析失败按 default 桶兜底）
	throttleHost := ""
	if u, perr := url.Parse(rawURL); perr == nil {
		throttleHost = u.Hostname()
	}
	if tc.Limits != nil {
		if tc.throttle == nil {
			tc.throttle = NewThrottle(*tc.Limits)
		}
		release, err := tc.throttle.Acquire(ctx, throttleHost)
		if err != nil {
			return 0, "", "", nil, nil, err
		}
		defer release()
	}

	transport := &http.Transport{
		Proxy:           proxyFunc(TargetProxy()),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	// 拨号时刻范围钉扎（防 DNS rebinding）：显式测试流量代理时拨号对象是代理
	// 主机，跳过（netpolicy.go 的主动决策）
	if TargetProxy() == "" {
		if dial := tc.pinnedDialer(); dial != nil {
			transport.DialContext = dial
		}
	}
	cl := &http.Client{Timeout: 30 * time.Second, Transport: transport}
	// 重定向闸：follow=false 必须显式不跟随——留空 CheckRedirect 会落进 Go
	// 默认策略（跟随 10 跳），语义反了；follow=true 逐跳 EnsureURL，302 把
	// 请求引到范围外目标时当场截停
	cl.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !follow {
			return http.ErrUseLastResponse
		}
		if len(via) >= 10 {
			return http.ErrUseLastResponse
		}
		if tc.Scope != nil {
			if err := tc.Scope.EnsureURL(req.URL.String()); err != nil {
				return fmt.Errorf("重定向越界: %w", err)
			}
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, strings.NewReader(body))
	if err != nil {
		return 0, "", "", nil, nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Argus/0.1)")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := cl.Do(req)
	if err != nil {
		return 0, "", "", nil, nil, err
	}
	defer resp.Body.Close()
	status := resp.StatusCode
	b, _ := io.ReadAll(io.LimitReader(resp.Body, readLimit))
	respBody := string(b)
	finalURL := rawURL
	if follow && resp.Request != nil {
		finalURL = resp.Request.URL.String()
	}
	// 响应压入环形缓冲：report_finding 的逐字证据校验以此为准（finding_fp.go）
	tc.recordResponse(method, finalURL, status, respBody)
	// Set-Cookie 回写会话（图引擎下多 worker 并发写同一 cookie 桶，持锁）
	if follow && tc.Session != nil && tc.Session.Cookies != nil {
		tc.Session.Mu.Lock()
		for _, c := range resp.Cookies() {
			if c.Value != "" {
				tc.Session.Cookies[c.Name] = c.Value
			}
		}
		tc.Session.Mu.Unlock()
	}
	block := DetectBlock(status, resp.Header, respBody)
	if block != nil && tc.throttle != nil {
		tc.throttle.Penalize(throttleHost, block.Kind)
	} else if tc.throttle != nil {
		tc.throttle.okRequest(throttleHost)
	}
	// 写入去重缓存：被拦截的响应不缓存（退避后重试拿到的才是当前真值）
	if dedupKey != "" && block == nil {
		tc.dedupPut(dedupKey, status, respBody, finalURL)
	}
	return status, respBody, finalURL, block, resp.Header, nil
}

// All 全量工具（自主模式全量放开，与原版一致）。
func All() []Tool {
	out := make([]Tool, 0, len(registry))
	for _, t := range registry {
		out = append(out, t)
	}
	return out
}

// Get 按名取工具。
func Get(name string) (Tool, bool) { t, ok := registry[name]; return t, ok }

// Names 已注册工具名。
func Names() []string {
	out := make([]string, 0, len(registry))
	for n := range registry {
		out = append(out, n)
	}
	return out
}

// ---------- schema 构造辅助 ----------

// Schema 快速构造 JSON schema。
func Schema(props map[string]any, required ...string) map[string]any {
	m := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

// Prop 字段 schema 简写。
func Prop(typ, desc string) map[string]any {
	return map[string]any{"type": typ, "description": desc}
}

// PropEnum 枚举字段。
func PropEnum(desc string, values ...string) map[string]any {
	return map[string]any{"type": "string", "description": desc, "enum": values}
}

// ArgString 取字符串参数（缺省回退）。
func ArgString(args map[string]any, key, def string) string {
	if v, ok := args[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return def
}

// ArgInt 取整数参数。
func ArgInt(args map[string]any, key string, def int) int {
	if v, ok := args[key]; ok {
		switch n := v.(type) {
		case float64:
			return int(n)
		case int:
			return n
		case string:
			var i int
			if _, err := fmt.Sscanf(n, "%d", &i); err == nil {
				return i
			}
		}
	}
	return def
}

// ArgStrings 取字符串列表参数。
func ArgStrings(args map[string]any, key string) []string {
	if v, ok := args[key]; ok {
		if arr, ok := v.([]any); ok {
			out := make([]string, 0, len(arr))
			for _, it := range arr {
				if s, ok := it.(string); ok {
					out = append(out, s)
				}
			}
			return out
		}
	}
	return nil
}

// MustJSON 序列化辅助（工具结果美化）。
func MustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	return string(b)
}

// Truncate 截断长输出（防爆 context）。
func Truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + fmt.Sprintf("\n…(截断，全文 %d 字符)", len(s))
}

// ClipRunes 按 rune 截断（中文标题/说明按字节截会切出半个字）。
func ClipRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}
