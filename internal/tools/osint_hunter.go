package tools

// osint_hunter.go: OSINT 情报工具组（模块设计借鉴 OsintHunter，Go 原创实现）。
// 全部走第三方公开数据源的被动查询，不需要 API key：
//   - ip_intel：地理/ASN/ISP（ipwho.is、ip-api.com）+ Shodan InternetDB
//     （免费端口/CPE/CVE）+ PTR 反解——攻击面画像第一步
//   - email_intel：MX 存在性、一次性域名、Gravatar、XposedOrNot 泄露库
//     （泄露邮箱 = 口令复用攻击路径）
//   - username_hunt：别名族变体 × 主流平台探测（API 确认 / 状态码推断），
//     找目标人员的社会账号面
//
// 与 osint_lookup 的约定一致：查询对象是在授权范围内的资产时做范围校验；
// 对第三方数据源的请求本身不属于「触碰目标」。

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// ---------- ip_intel ----------

// IPIntelTool ip_intel：IP 情报聚合（地理/ASN/ISP + Shodan InternetDB + PTR）。
type IPIntelTool struct{}

func (IPIntelTool) Name() string { return "ip_intel" }

func (IPIntelTool) Description() string {
	return "IP 被动情报聚合（查询第三方数据源，不触碰目标）：\n" +
		"- 地理位置 / ASN / ISP / 组织（ipwho.is + ip-api.com）\n" +
		"- Shodan InternetDB：该 IP 的开放端口、主机名、CPE、已知 CVE（免费免 key）\n" +
		"- PTR 反向解析\n" +
		"输入 IPv4/IPv6。产出口径是「该 IP 在公网数据源里的画像」，不是当前实测。"
}

func (IPIntelTool) Parameters() map[string]any {
	return Schema(map[string]any{
		"ip": Prop("string", "目标 IP（IPv4/IPv6）"),
	}, "ip")
}

func (IPIntelTool) Execute(ctx context.Context, args map[string]any, tc *Context) (string, error) {
	ip := strings.TrimSpace(ArgString(args, "ip", ""))
	if ip == "" {
		return "", Errorf("ip 必填")
	}
	out := map[string]any{"ip": ip}

	// ipwho.is：地理 + ASN/ISP（优先，字段最全）
	if status, body, _, _, err := tc.DoRequest(ctx, "GET",
		"https://ipwho.is/"+ip+"?fields=ip,success,country,region,city,latitude,longitude,connection,security",
		"", nil, false); err == nil && status == 200 {
		var d struct {
			Success    bool   `json:"success"`
			Country    string `json:"country"`
			Region     string `json:"region"`
			City       string `json:"city"`
			Connection struct {
				ASN    int    `json:"asn"`
				Org    string `json:"org"`
				ISP    string `json:"isp"`
				Domain string `json:"domain"`
			} `json:"connection"`
		}
		if json.Unmarshal([]byte(body), &d) == nil && d.Success {
			out["geo"] = strings.TrimSpace(d.City + " " + d.Region + " " + d.Country)
			if d.Connection.ASN != 0 {
				out["asn"] = fmt.Sprintf("AS%d", d.Connection.ASN)
			}
			out["org"] = firstNonEmpty(d.Connection.Org, d.Connection.ISP)
			out["isp_domain"] = d.Connection.Domain
		}
	}
	// ip-api.com：proxy/hosting/mobile 标记（ipwho.is 没有的字段）
	if status, body, _, _, err := tc.DoRequest(ctx, "GET",
		"http://ip-api.com/json/"+ip+"?fields=status,country,city,isp,org,as,proxy,hosting,mobile",
		"", nil, false); err == nil && status == 200 {
		var d struct {
			Status  string `json:"status"`
			ISP     string `json:"isp"`
			Org     string `json:"org"`
			AS      string `json:"as"`
			Proxy   bool   `json:"proxy"`
			Hosting bool   `json:"hosting"`
			Mobile  bool   `json:"mobile"`
		}
		if json.Unmarshal([]byte(body), &d) == nil && d.Status == "success" {
			if d.Proxy {
				out["proxy"] = true
			}
			if d.Hosting {
				out["hosting"] = true
			}
			if d.Mobile {
				out["mobile"] = true
			}
			if _, ok := out["org"]; !ok && d.Org != "" {
				out["org"] = d.Org
			}
			if _, ok := out["asn"]; !ok && d.AS != "" {
				out["asn"] = d.AS
			}
		}
	}
	// Shodan InternetDB（免费免 key）：开放端口 / 主机名 / CPE / CVE
	if status, body, _, _, err := tc.DoRequest(ctx, "GET",
		"https://internetdb.shodan.io/"+ip, "", nil, false); err == nil && status == 200 {
		var d struct {
			Ports     []int    `json:"ports"`
			Hostnames []string `json:"hostnames"`
			CPEs      []string `json:"cpes"`
			Vulns     []string `json:"vulns"`
			Tags      []string `json:"tags"`
		}
		if json.Unmarshal([]byte(body), &d) == nil && (len(d.Ports) > 0 || len(d.Vulns) > 0) {
			out["shodan_ports"] = d.Ports
			out["shodan_hostnames"] = d.Hostnames
			if len(d.CPEs) > 10 {
				d.CPEs = d.CPEs[:10]
			}
			out["shodan_cpes"] = d.CPEs
			sort.Strings(d.Vulns)
			if len(d.Vulns) > 20 {
				d.Vulns = d.Vulns[:20]
			}
			out["shodan_vulns"] = d.Vulns
			out["shodan_tags"] = d.Tags
		}
	} else if status == 404 {
		out["shodan_note"] = "InternetDB 无该 IP 记录"
	}
	// PTR 反解
	if out2, err := runTool(ctx, 15_000_000_000, "", "/bin/sh", "-c",
		"dig +short -x "+ip+" 2>&1 | head -3"); err == nil && strings.TrimSpace(out2) != "" {
		out["ptr"] = strings.Fields(strings.TrimSpace(out2))[0]
	}
	out["note"] = "被动画像，非实测；端口/CVE 以 InternetDB 快照为准，需以 nmap/httpx 实测确认"
	return MustJSON(out), nil
}

func init() { Register(IPIntelTool{}) }

// ---------- email_intel ----------

// 常见一次性邮箱域（截取自公开 disposables 清单的高频段；命中即提示）。
var disposableDomains = map[string]bool{
	"mailinator.com": true, "guerrillamail.com": true, "10minutemail.com": true,
	"temp-mail.org": true, "tempmail.com": true, "yopmail.com": true,
	"throwawaymail.com": true, "getnada.com": true, "dispostable.com": true,
	"maildrop.cc": true, "sharklasers.com": true, "trashmail.com": true,
	"fakeinbox.com": true, "mytemp.email": true, "mohmal.com": true,
	"emailondeck.com": true, "moakt.com": true, "tmpmail.org": true,
	"1secmail.com": true, "mailnesia.com": true,
}

// EmailIntelTool email_intel：邮箱情报（MX/一次性域/Gravatar/泄露库）。
type EmailIntelTool struct{}

func (EmailIntelTool) Name() string { return "email_intel" }

func (EmailIntelTool) Description() string {
	return "邮箱被动情报（查询第三方数据源，不触碰目标）：\n" +
		"- 域名 MX 记录存在性 + 是否一次性邮箱域\n" +
		"- Gravatar 头像档案（存在则带显示名）\n" +
		"- XposedOrNot 泄露库：该邮箱出现过的数据泄露事件（免 key）——泄露邮箱\n" +
		"  意味着口令复用，是密码喷洒与凭据攻击路径的直接线索\n" +
		"输入邮箱地址。"
}

func (EmailIntelTool) Parameters() map[string]any {
	return Schema(map[string]any{
		"email": Prop("string", "邮箱地址"),
	}, "email")
}

func (EmailIntelTool) Execute(ctx context.Context, args map[string]any, tc *Context) (string, error) {
	email := strings.TrimSpace(ArgString(args, "email", ""))
	at := strings.LastIndex(email, "@")
	if at <= 0 || at == len(email)-1 {
		return "", Errorf("非法邮箱: %s", email)
	}
	domain := email[at+1:]
	out := map[string]any{"email": email, "domain": domain}

	if disposableDomains[strings.ToLower(domain)] {
		out["disposable"] = true
	}
	// MX 存在性（收件可能性）
	if mx, err := runTool(ctx, 15_000_000_000, "", "/bin/sh", "-c",
		"dig +short MX "+domain+" 2>&1 | head -3"); err == nil {
		mx = strings.TrimSpace(mx)
		out["mx"] = mx
		if mx == "" {
			out["note"] = "无 MX 记录——该域大概率不收信（可能是钓鱼/仿冒域）"
		}
	}
	// Gravatar：md5(email) 的 JSON 档案
	sum := md5.Sum([]byte(strings.ToLower(strings.TrimSpace(email))))
	hash := hex.EncodeToString(sum[:])
	if status, body, _, _, err := tc.DoRequest(ctx, "GET",
		"https://gravatar.com/"+hash+".json", "", nil, false); err == nil && status == 200 {
		var d struct {
			Entry []struct {
				DisplayName string `json:"displayName"`
				Hash        string `json:"hash"`
				About       string `json:"about"`
			} `json:"entry"`
		}
		if json.Unmarshal([]byte(body), &d) == nil && len(d.Entry) > 0 {
			out["gravatar"] = map[string]any{
				"display_name": d.Entry[0].DisplayName, "about": ClipRunes(d.Entry[0].About, 120),
			}
		}
	}
	// XposedOrNot 泄露分析（免 key）
	if status, body, _, _, err := tc.DoRequest(ctx, "GET",
		"https://api.xposedornot.com/v1/breach-analytics?email="+email, "", nil, false); err == nil && status == 200 {
		var d struct {
			Exposed struct {
				Breaches []string `json:"Breaches"`
			} `json:"Exposed Breaches"`
			Details []struct {
				Breach     string `json:"breach"`
				Domain     string `json:"domain"`
				XposedDate string `json:"xposed_date"`
				Fields     string `json:"xposed_records"` // 字段说明
			} `json:"breaches_details"`
		}
		if json.Unmarshal([]byte(body), &d) == nil {
			sort.Strings(d.Exposed.Breaches)
			out["breaches"] = d.Exposed.Breaches
			out["breach_count"] = len(d.Exposed.Breaches)
			if len(d.Details) > 5 {
				d.Details = d.Details[:5]
			}
			out["breach_details"] = d.Details
			if len(d.Exposed.Breaches) > 0 {
				out["note"] = "该邮箱出现在泄露事件中——口令复用概率高，可用于授权范围内的密码喷洒线索（仅限获准的测试）"
			}
		}
	} else if status == 404 {
		out["breach_count"] = 0
		out["note"] = "XposedOrNot 无该邮箱泄露记录"
	}
	return MustJSON(out), nil
}

func init() { Register(EmailIntelTool{}) }

// ---------- username_hunt ----------

// usernamePlatforms 主流平台探测方式：api=JSON 确认（高置信），
// http=状态码推断（200=probable，404/410=absent，403/429=blocked）。
type usernamePlatform struct {
	name   string
	kind   string // api | http
	url    func(v string) string
	absent func(status int, body string) bool // http 型的缺失判定（软 404）
}

var usernamePlatforms = []usernamePlatform{
	{"GitHub", "api", func(v string) string { return "https://api.github.com/users/" + v }, nil},
	{"Reddit", "api", func(v string) string { return "https://www.reddit.com/user/" + v + "/about.json" }, nil},
	{"Hacker News", "api", func(v string) string { return "https://hacker-news.firebaseio.com/v0/user/" + v + ".json" }, nil},
	{"Mastodon", "api", func(v string) string { return "https://mastodon.social/api/v1/accounts/lookup?acct=" + v }, nil},
	{"Telegram", "http", func(v string) string { return "https://t.me/" + v },
		func(_ int, body string) bool {
			return strings.Contains(body, "tgme_page_not_found") || strings.Contains(body, "If you have <b>Telegram")
		}},
	{"X/Twitter", "http", func(v string) string { return "https://x.com/" + v }, nil},
	{"Instagram", "http", func(v string) string { return "https://www.instagram.com/" + v + "/" }, nil},
	{"TikTok", "http", func(v string) string { return "https://www.tiktok.com/@" + v }, nil},
	{"Twitch", "http", func(v string) string { return "https://www.twitch.tv/" + v }, nil},
	{"Bluesky", "http", func(v string) string { return "https://bsky.app/profile/" + v }, nil},
	{"YouTube", "http", func(v string) string { return "https://www.youtube.com/@" + v }, nil},
	{"Facebook", "http", func(v string) string { return "https://www.facebook.com/" + v }, nil},
	{"Threads", "http", func(v string) string { return "https://www.threads.net/@" + v }, nil},
	{"Vimeo", "http", func(v string) string { return "https://vimeo.com/" + v }, nil},
}

// usernameVariants 别名族变体（OsintHunter alias families 思路）：同名不同写法
// 是跨平台追踪的主因——j.doe / j_doe / johndoe 往往是同一个人。
func usernameVariants(u string) []string {
	base := strings.ToLower(strings.TrimSpace(u))
	if base == "" {
		return nil
	}
	set := map[string]bool{base: true}
	sets := func(vs ...string) {
		for _, v := range vs {
			if v != "" {
				set[v] = true
			}
		}
	}
	sets(strings.ReplaceAll(base, ".", "_"), strings.ReplaceAll(base, "_", "."),
		strings.ReplaceAll(base, "_", ""), strings.ReplaceAll(base, ".", ""))
	parts := strings.FieldsFunc(base, func(r rune) bool { return r == '.' || r == '_' || r == '-' || r == ' ' })
	if len(parts) >= 2 {
		sets(parts[0]+parts[1], parts[0]+"_"+parts[1], parts[0]+"."+parts[1],
			parts[0][:1]+parts[1], parts[0]+parts[1][:1])
	}
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}

// UsernameHuntTool username_hunt：用户名/别名族 × 主流平台存在性探测。
type UsernameHuntTool struct{}

func (UsernameHuntTool) Name() string { return "username_hunt" }

func (UsernameHuntTool) Description() string {
	return "用户名跨平台存在性探测（被动查询第三方平台，不触碰目标）：输入一个用户名，" +
		"自动生成别名族变体（点/下划线/缩写等写法），在 GitHub/Reddit/HN/Mastodon（API 确认，" +
		"高置信）与 Telegram/X/Instagram 等（状态码推断，probable 需人工确认）上批量探测。\n" +
		"用途：目标人员的社会账号面画像、泄露凭据的用户名口令字典扩展。" +
		"variants 参数直接给变体列表时跳过自动生成。"
}

func (UsernameHuntTool) Parameters() map[string]any {
	return Schema(map[string]any{
		"username": Prop("string", "用户名/昵称（可含点、下划线；自动生成变体）"),
		"variants": Prop("array", "直接指定变体列表（可选，跳过自动生成，最多 8 个）"),
	}, "username")
}

func (UsernameHuntTool) Execute(ctx context.Context, args map[string]any, tc *Context) (string, error) {
	u := strings.TrimSpace(ArgString(args, "username", ""))
	if u == "" {
		return "", Errorf("username 必填")
	}
	variants := ArgStrings(args, "variants")
	if len(variants) == 0 {
		variants = usernameVariants(u)
	}
	if len(variants) > 8 {
		variants = variants[:8]
	}
	type res struct {
		Platform   string `json:"platform"`
		Variant    string `json:"variant"`
		URL        string `json:"url"`
		Status     int    `json:"status"`
		Confidence string `json:"confidence"` // confirmed/probable/absent/blocked
	}
	results := []res{}
	confirmed := 0
	for _, variant := range variants {
		for _, p := range usernamePlatforms {
			if ctx.Err() != nil {
				break
			}
			url := p.url(variant)
			status, body, _, _, err := tc.DoRequest(ctx, "GET", url, "", nil, false)
			if err != nil {
				continue
			}
			r := res{Platform: p.name, Variant: variant, URL: url, Status: status}
			switch {
			case p.kind == "api" && status == 200:
				// API 确认：JSON 能解出身份字段才算命中（防软 404）
				var probe map[string]any
				if json.Unmarshal([]byte(body), &probe) == nil && len(probe) > 0 {
					r.Confidence = "confirmed"
				} else {
					r.Confidence = "absent"
				}
			case p.absent != nil && p.absent(status, body):
				r.Confidence = "absent"
			case status == 404 || status == 410:
				r.Confidence = "absent"
			case status == 403 || status == 429:
				r.Confidence = "blocked"
			case status == 200:
				r.Confidence = "probable"
			default:
				continue
			}
			if r.Confidence == "confirmed" {
				confirmed++
			}
			results = append(results, r)
		}
	}
	// 只保留命中（confirmed/probable）与 blocked 计数，absent 折叠成计数
	absent := 0
	hits := []res{}
	for _, r := range results {
		if r.Confidence == "absent" {
			absent++
		} else {
			hits = append(hits, r)
		}
	}
	return MustJSON(map[string]any{
		"username": u, "variants": variants,
		"hits": hits, "confirmed": confirmed,
		"absent_count": absent,
		"note":         "confirmed=平台 API 确认；probable=HTTP 200 推断（软 404 会误报，需人工点开确认）；blocked=平台反爬，结果未知",
	}), nil
}

func init() { Register(UsernameHuntTool{}) }

// firstNonEmpty 第一个非空串。
func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}
