package tools

// throttle.go: 自研 HTTP 工具的任务级限速 + 拦截识别。
//
// 所有自研 HTTP 工具都经 Context.DoRequest 发请求——限速 → 识别拦截 →
// 记账降速，工具结果和 agent 提醒都从这里取。
//
// v2（ARTEX noise governor 语义，原创实现）：按 host 分桶治理——每个目标
// 独立的速率/并发/退避状态，一个站被 WAF 拦不影响其它站的节奏。桶内仍是
// AIMD（拦截减半、连续 20 次正常加倍恢复），429 限流按更重系数退避，等待
// 时长带 ±20% jitter 避免多工具节拍同步。request_rate / max_concurrency
// 的语义随之为「每目标」——压测一个站的速度上限不变，多目标并行吞吐更高。

import (
	"context"
	"math/rand"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Limits 任务级限速参数（server 按设置页 limits 下发；语义为每目标）。
type Limits struct {
	RequestRate    float64 `json:"request_rate"`    // 每秒请求数（每目标）；<=0 取默认
	MaxConcurrency int     `json:"max_concurrency"` // 同时在途的请求数（每目标）；<=0 取默认
	// NoiseProfile 命名噪音档位（ARTEX noise profile 语义）：quiet / balanced /
	// aggressive。档位是「速率+并发+GET 去重 TTL」的预设包，**优先于数值字段**——
	// settings 的 limits 会被默认值预填 20/10，数值与「显式细调」无法区分，
	// 而档位一定是后来的显式选择，以它为准（要细调就清空档位只留数值）。
	// 空=未启用，沿用 request_rate / max_concurrency。
	NoiseProfile string `json:"noise_profile"`
}

// 缺省值与设置页 limits 的默认值一致。
const (
	DefaultRequestRate    = 20.0
	DefaultMaxConcurrency = 10
)

// noiseProfiles 档位预设（ARTEX 口径）：每目标速率 / 在途并发 / GET 去重 TTL。
var noiseProfiles = map[string]struct {
	rate float64
	conc int
	ttl  time.Duration
}{
	"quiet":      {rate: 2, conc: 1, ttl: 60 * time.Second},
	"balanced":   {rate: 5, conc: 2, ttl: 30 * time.Second},
	"aggressive": {rate: 20, conc: 4, ttl: 10 * time.Second},
}

func (l Limits) withDefaults() Limits {
	if p, ok := noiseProfiles[l.NoiseProfile]; ok {
		// 档位优先于数值字段（见 NoiseProfile 字段注释）
		l.RequestRate = p.rate
		l.MaxConcurrency = p.conc
		return l
	}
	if l.RequestRate <= 0 {
		l.RequestRate = DefaultRequestRate
	}
	if l.MaxConcurrency <= 0 {
		l.MaxConcurrency = DefaultMaxConcurrency
	}
	return l
}

// DedupTTL 当前配置的 GET 去重缓存 TTL；未启用档位返回 (0, false)。
func (l Limits) DedupTTL() (time.Duration, bool) {
	if p, ok := noiseProfiles[l.NoiseProfile]; ok {
		return p.ttl, true
	}
	return 0, false
}

// Effective 应用档位与缺省后的实际限速参数（任务书噪音块展示用）。
func (l Limits) Effective() Limits { return l.withDefaults() }

// Throttle 按 host 分桶的限速器：桶内并发上限 + 令牌间隔 + AIMD。
type Throttle struct {
	cfg     Limits
	mu      sync.Mutex
	buckets map[string]*hostBucket
}

// hostBucket 单个目标的治理状态。
type hostBucket struct {
	mu       sync.Mutex
	sem      chan struct{} // 在途上限
	interval time.Duration // factor=1 时的令牌间隔
	next     time.Time     // 下一个可发送时刻
	factor   float64       // 速率系数，1 = 全速
	okStreak int
}

func NewThrottle(l Limits) *Throttle {
	return &Throttle{cfg: l.withDefaults(), buckets: map[string]*hostBucket{}}
}

// bucket 取目标桶（不存在则建）。
func (t *Throttle) bucket(host string) *hostBucket {
	if host == "" {
		host = "default"
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if b := t.buckets[host]; b != nil {
		return b
	}
	b := &hostBucket{
		sem:      make(chan struct{}, t.cfg.MaxConcurrency),
		interval: time.Duration(float64(time.Second) / t.cfg.RequestRate),
		factor:   1,
	}
	t.buckets[host] = b
	return b
}

// Acquire 取一个发送名额（目标维度）：先限在途，再限速率，等待带 jitter。
// 返回的释放函数在响应体关闭时由 DoRequest 调用；请求失败时 DoRequest 自己释放。
func (t *Throttle) Acquire(ctx context.Context, host string) (func(), error) {
	b := t.bucket(host)
	select {
	case b.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	release := func() { <-b.sem }

	b.mu.Lock()
	now := time.Now()
	if b.next.Before(now) {
		b.next = now
	}
	at := b.next
	b.next = at.Add(time.Duration(float64(b.interval) / b.factor))
	b.mu.Unlock()
	if d := time.Until(at); d > 0 {
		d = jitter(d)
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			release()
			return nil, ctx.Err()
		}
	}
	return release, nil
}

// jitter ±20% 抖动（<2ms 的等待不抖——精度没意义，还费一次随机数）。
func jitter(d time.Duration) time.Duration {
	if d < 2*time.Millisecond {
		return d
	}
	spread := int64(d) / 5 // 20%
	return d - time.Duration(spread) + time.Duration(rand.Int63n(2*spread+1))
}

// Penalize 收到拦截信号：速率减半；429 限流按更重系数退避（÷3）——限流说明
// 已经触到服务端的速率策略，轻退避只会连环 429。
func (t *Throttle) Penalize(host, kind string) {
	b := t.bucket(host)
	b.mu.Lock()
	defer b.mu.Unlock()
	if kind == "rate_limited" {
		b.factor /= 3
	} else {
		b.factor /= 2
	}
	if b.factor < 0.125 {
		b.factor = 0.125
	}
	b.okStreak = 0
}

// okRequest 一次正常响应；连续 20 次后速率加倍恢复。
func (t *Throttle) okRequest(host string) {
	b := t.bucket(host)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.factor >= 1 {
		return
	}
	b.okStreak++
	if b.okStreak >= 20 {
		b.factor *= 2
		if b.factor > 1 {
			b.factor = 1
		}
		b.okStreak = 0
	}
}

// Factor 目标当前的速率系数（日志 / 提醒用）。
func (t *Throttle) Factor(host string) float64 {
	b := t.bucket(host)
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.factor
}

// ---------- GET 去重缓存（噪音档位的一部分） ----------

// dedupEntry 一条缓存响应（不含响应头——去重命中合成标注头，见 doRequest）。
type dedupEntry struct {
	at     time.Time
	status int
	body   string
	final  string
}

const dedupCap = 64 // 容量上限：批量探测场景 64 个近期 GET 足够，超了整体清空

// dedupGet TTL 内的缓存命中；过期条目顺手清除。
func (tc *Context) dedupGet(key string, ttl time.Duration) (dedupEntry, bool) {
	tc.dedupMu.Lock()
	defer tc.dedupMu.Unlock()
	e, ok := tc.dedup[key]
	if !ok {
		return dedupEntry{}, false
	}
	if time.Since(e.at) > ttl {
		delete(tc.dedup, key)
		return dedupEntry{}, false
	}
	return e, true
}

// dedupPut 写入缓存；满时先清过期、仍满整体清空（简单粗暴，重建成本可忽略）。
func (tc *Context) dedupPut(key string, status int, body, final string) {
	tc.dedupMu.Lock()
	defer tc.dedupMu.Unlock()
	if tc.dedup == nil {
		tc.dedup = map[string]dedupEntry{}
	}
	if len(tc.dedup) >= dedupCap {
		for k, e := range tc.dedup {
			if time.Since(e.at) > time.Minute {
				delete(tc.dedup, k)
			}
		}
		if len(tc.dedup) >= dedupCap {
			tc.dedup = map[string]dedupEntry{}
		}
	}
	tc.dedup[key] = dedupEntry{at: time.Now(), status: status, body: body, final: final}
}

// ---------- 拦截识别 ----------

// BlockInfo 一次拦截信号。Kind：rate_limited（限流）/ waf（WAF 拦截页）/
// challenge（JS 挑战或验证码页）。
type BlockInfo struct {
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}

// 厂商特征：响应头或响应体命中即认定。头名小写、体已小写。
var wafSigns = []struct{ vendor, header, body string }{
	{"Cloudflare", "cf-ray", "cf-chl"},
	{"Cloudflare", "cf-mitigated", "challenge-platform"},
	{"Akamai", "akamai", ""},
	{"Imperva", "x-iinfo", "_incapsula_resource"},
	{"Sucuri", "x-sucuri", "sucuri firewall"},
	{"雷池 SafeLine", "safeline", "雷池"},
	{"宝塔防火墙", "", "宝塔网站防火墙"},
	{"腾讯云 WAF", "waf.tencent", "腾讯云 waf"},
	{"阿里云 WAF", "aliyun-waf", "阿里云 waf"},
}

// 挑战页特征：命中即视为 challenge（这类页面对正常内容不会出现）。
var challengeSigns = []string{
	"just a moment", "checking if the site connection is secure",
	"please enable javascript and cookies", "g-recaptcha", "h-captcha", "hcaptcha.com",
	"人机验证", "滑动验证", "安全验证",
}

// 泛化的拦截文案：只有状态码也像拦截时才算，免得页面里一句「WAF」就被误判。
var blockPhrases = []string{
	"web application firewall", "request blocked", "blocked by", "request rejected",
	"firewall has blocked", "请求过于频繁", "访问过于频繁", "访问太频繁", "操作频繁",
	"安全拦截", "拦截页面", "网站防火墙",
}

// DetectBlock 从一次响应判断是不是被拦截。429 直接算限流；其它状态码要有
// WAF 响应头、厂商特征或挑战页特征才算。普通的 403（比如 /admin 禁止访问）
// 是一条有价值的结果，不能当成拦截。
func DetectBlock(status int, hdr http.Header, body string) *BlockInfo {
	head := strings.ToLower(body)
	if len(head) > 4096 {
		head = head[:4096]
	}
	var vendor string
	for k := range hdr {
		lk := strings.ToLower(k)
		for _, w := range wafSigns {
			if w.header != "" && strings.Contains(lk, w.header) {
				vendor = w.vendor
			}
		}
	}
	if vendor == "" {
		for _, w := range wafSigns {
			if w.body != "" && strings.Contains(head, w.body) {
				vendor = w.vendor
				break
			}
		}
	}
	if status == 429 {
		return &BlockInfo{Kind: "rate_limited", Detail: "HTTP 429 限流" + vendorSuffix(vendor)}
	}
	if !isBlockStatus(status) {
		return nil
	}
	for _, s := range challengeSigns {
		if strings.Contains(head, s) {
			return &BlockInfo{Kind: "challenge", Detail: "JS 挑战 / 验证码页" + vendorSuffix(vendor)}
		}
	}
	if vendor == "" {
		for _, p := range blockPhrases {
			if strings.Contains(head, p) {
				vendor = "WAF"
				break
			}
		}
	}
	if vendor == "" {
		return nil
	}
	return &BlockInfo{Kind: "waf", Detail: "WAF 拦截页" + vendorSuffix(vendor)}
}

func vendorSuffix(vendor string) string {
	if vendor == "" {
		return ""
	}
	return "（" + vendor + "）"
}
