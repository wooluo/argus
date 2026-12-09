package tools

// osint_docs.go: 目标域历史与文档面情报（模块设计借鉴 OsintHunter documents
// 模块与 FOCA 思路，Go 原创实现）：
//   - wayback_history：Wayback CDX API 拉取目标域的历史 URL——已删除的端点、
//     带参数的老接口、遗忘的路径，是接口面测绘的金矿（查询的是
//     web.archive.org，不触碰目标）
//   - doc_metadata：FOCA 式文档元数据提取——目标域上公开的 pdf/office 文档
//     里往往带着内部作者名、用户名、邮箱、软件版本（内部用户名 = 密码喷洒
//     字典的直接来源）。下载文档是对目标的普通 GET，走范围校验与限速

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

// ---------- wayback_history ----------

// WaybackHistoryTool wayback_history：Wayback Machine 历史 URL 测绘。
type WaybackHistoryTool struct{}

func (WaybackHistoryTool) Name() string { return "wayback_history" }

func (WaybackHistoryTool) Description() string {
	return "Wayback Machine 历史测绘（查询 web.archive.org，不触碰目标）：拉取目标域的\n" +
		"历史存档 URL——已下线的端点、带参数的老接口、被遗忘的管理路径、遗留 API 版本。\n" +
		"这些「曾经存在」的接口往往比现存 surface 更容易出洞。输出：带参数的历史 URL\n" +
		"（最高价值）、路径清单、年份分布。输入主域名或具体 URL 前缀。"
}

func (WaybackHistoryTool) Parameters() map[string]any {
	return Schema(map[string]any{
		"domain": Prop("string", "主域名或 URL 前缀（须在授权范围内）"),
		"limit":  Prop("integer", "最多返回多少条历史 URL（默认 100，上限 300）"),
	}, "domain")
}

func (WaybackHistoryTool) Execute(ctx context.Context, args map[string]any, tc *Context) (string, error) {
	domain := strings.ToLower(strings.TrimSpace(ArgString(args, "domain", "")))
	if domain == "" {
		return "", Errorf("domain 必填")
	}
	// 允许传具体 URL 前缀（提取 host 做范围校验，查询用原文）
	host := domain
	if i := strings.Index(domain, "://"); i >= 0 {
		host = strings.SplitN(domain[i+3:], "/", 2)[0]
	}
	host = strings.SplitN(host, ":", 2)[0]
	if err := tc.Scope.EnsureHost(host); err != nil {
		return "", err
	}
	limit := ArgInt(args, "limit", 100)
	if limit <= 0 {
		limit = 100
	}
	if limit > 300 {
		limit = 300
	}

	cdx := fmt.Sprintf("https://web.archive.org/cdx/search/cdx?url=%s/*&output=json&collapse=urlkey&fl=original,timestamp,statuscode&limit=800",
		strings.TrimPrefix(domain, "https://"))
	status, body, _, _, err := tc.DoRequest(ctx, "GET", cdx, "", nil, false)
	if err != nil {
		return "", Errorf("CDX 查询失败: %v", err)
	}
	if status != 200 {
		return "", Errorf("CDX 返回 %d（archive.org 偶发限流，稍后重试）", status)
	}
	withParams, paths, years := distillCDX(body, limit)
	return MustJSON(map[string]any{
		"domain":            domain,
		"history_urls":      withParams,
		"history_url_total": len(withParams),
		"paths":             paths,
		"years":             years,
		"note":              "带参数的历史 URL 优先看：老接口、已下线功能、被遗忘的调试入口",
	}), nil
}

func init() { Register(WaybackHistoryTool{}) }

// distillCDX 蒸馏 CDX JSON（[[header...],[original,timestamp,status]...]）：
// 带参数 URL（价值最高）→ 去参路径清单 → 年份分布。
func distillCDX(body string, limit int) (withParams []string, paths []string, years map[string]int) {
	var rows [][]string
	if json.Unmarshal([]byte(body), &rows) != nil {
		return nil, nil, nil
	}
	seenPath := map[string]bool{}
	years = map[string]int{}
	for _, row := range rows {
		if len(row) < 3 || row[0] == "original" {
			continue // 表头行
		}
		original, ts := row[0], row[1]
		if len(ts) >= 4 {
			years[ts[:4]]++
		}
		if u, err := safeTrim(original); err == nil {
			if !seenPath[u] {
				seenPath[u] = true
				paths = append(paths, u)
			}
		}
		if strings.Contains(original, "?") && len(withParams) < limit {
			withParams = append(withParams, original)
		}
	}
	if len(paths) > 60 {
		paths = paths[:60]
	}
	sort.Strings(paths)
	return withParams, paths, years
}

// safeTrim 去掉 URL 尾部的 archive 修饰（防 URL 解析 panic 用不到，仅为统一截断）。
func safeTrim(u string) (string, error) {
	if len(u) > 400 {
		return "", fmt.Errorf("too long")
	}
	return strings.SplitN(u, "?", 2)[0], nil
}

// ---------- doc_metadata ----------

// GENERIC_AUTHORS 不指向具体人的泛化作者名（OsintHunter 同类过滤，中英文）。
var genericAuthors = map[string]bool{
	"admin": true, "administrator": true, "user": true, "owner": true, "author": true,
	"test": true, "default": true, "unknown": true, "guest": true, "windows user": true,
	"microsoft office user": true, "usuario de microsoft office": true, "pc": true, "hp": true,
	"dell": true, "lenovo": true, "acer": true, "asus": true, "home": true, "office": true,
	"管理员": true, "用户": true, "作者": true, "windows": true, "microsoft": true,
	"pdfcomplete": true, "pdf complete": true, "word": true, "excel": true, "powerpoint": true,
}

var docEmailRe = regexp.MustCompile(`[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`)

// DocMetadataTool doc_metadata：目标域公开文档的元数据提取（FOCA 思路）。
type DocMetadataTool struct{}

func (DocMetadataTool) Name() string { return "doc_metadata" }

func (DocMetadataTool) Description() string {
	return "文档元数据提取（FOCA 式）：抓取目标域上公开的 pdf/word/excel/ppt 文档，\n" +
		"从文档属性里挖内部作者、修改人、生成软件、内网邮箱——内部用户名是密码喷洒\n" +
		"字典的直接来源，软件版本暴露内网环境。文档直接从目标下载（普通 GET，走范围\n" +
		"校验与限速），也可用 source=wayback 走档案副本（零目标请求）。" +
		"输入主域名；max_docs 控制采样数（默认 6，上限 12）。"
}

func (DocMetadataTool) Parameters() map[string]any {
	return Schema(map[string]any{
		"domain":   Prop("string", "主域名（须在授权范围内）"),
		"source":   PropEnum("文档来源", "target", "wayback"),
		"max_docs": Prop("integer", "最多分析几篇（默认 6，上限 12）"),
	}, "domain")
}

func (DocMetadataTool) Execute(ctx context.Context, args map[string]any, tc *Context) (string, error) {
	domain := strings.ToLower(strings.TrimSpace(ArgString(args, "domain", "")))
	if domain == "" {
		return "", Errorf("domain 必填")
	}
	if err := tc.Scope.EnsureHost(domain); err != nil {
		return "", err
	}
	source := ArgString(args, "source", "target")
	maxDocs := ArgInt(args, "max_docs", 6)
	if maxDocs <= 0 {
		maxDocs = 6
	}
	if maxDocs > 12 {
		maxDocs = 12
	}

	// 用 CDX 找目标域上的文档（collapse=urlkey 去重，限 30 条待筛）
	cdx := fmt.Sprintf("https://web.archive.org/cdx/search/cdx?url=%s/*&output=json&collapse=urlkey&fl=original,timestamp&filter=original:.*\\.(pdf|docx?|xlsx?|pptx?).*&limit=30",
		strings.TrimPrefix(domain, "https://"))
	status, body, _, _, err := tc.DoRequest(ctx, "GET", cdx, "", nil, false)
	if err != nil || status != 200 {
		return "", Errorf("文档清单查询失败（CDX %d）: %v", status, err)
	}
	var rows [][]string
	if json.Unmarshal([]byte(body), &rows) != nil {
		return "", Errorf("CDX 响应解析失败")
	}
	type docInfo struct {
		URL      string   `json:"url"`
		Type     string   `json:"type"`
		Author   string   `json:"author,omitempty"`
		ModBy    string   `json:"modified_by,omitempty"`
		Software string   `json:"software,omitempty"`
		Emails   []string `json:"emails,omitempty"`
		Flag     string   `json:"flag,omitempty"`
	}
	people := map[string]bool{}
	emailsAll := map[string]bool{}
	analyzed := 0
	docs := []docInfo{}
	for _, row := range rows {
		if analyzed >= maxDocs || ctx.Err() != nil {
			break
		}
		if len(row) < 2 {
			continue
		}
		original, ts := row[0], row[1]
		fetchURL := original
		if source == "wayback" {
			fetchURL = "https://web.archive.org/web/" + ts + "o_/" + original
		}
		st, docStr, _, _, err := tc.DoRequest(ctx, "GET", fetchURL, "", nil, false)
		if err != nil || st != 200 || len(docStr) < 64 {
			continue
		}
		doc := []byte(docStr)
		if len(doc) > 20<<20 {
			doc = doc[:20<<20] // 20MB 截断，元数据在头部/尾部足够
		}
		analyzed++
		d := docInfo{URL: original, Type: docExt(original, doc)}
		switch {
		case bytes.HasPrefix(doc, []byte("PK\x03\x04")):
			d.Author, d.ModBy, d.Software = officeMeta(doc)
		case bytes.HasPrefix(doc, []byte("%PDF")):
			d.Author, d.Software = pdfMeta(doc)
		}
		for _, e := range docEmailRe.FindAllString(strings.Join([]string{d.Author, d.ModBy, d.Software}, " "), -1) {
			e = strings.ToLower(e)
			emailsAll[e] = true
			d.Emails = append(d.Emails, e)
		}
		for _, name := range []string{d.Author, d.ModBy} {
			n := strings.ToLower(strings.TrimSpace(name))
			if n != "" && !genericAuthors[n] {
				people[n] = true
				d.Flag = "内部人员线索"
			}
		}
		docs = append(docs, d)
	}
	peopleList := make([]string, 0, len(people))
	for p := range people {
		peopleList = append(peopleList, p)
	}
	sort.Strings(peopleList)
	emailList := make([]string, 0, len(emailsAll))
	for e := range emailsAll {
		emailList = append(emailList, e)
	}
	sort.Strings(emailList)
	out := map[string]any{
		"domain": domain, "analyzed": analyzed, "docs": docs,
		"internal_people": peopleList, "emails": emailList,
		"note": "internal_people 是文档属性里的非泛化作者/修改人——密码喷洒字典直接来源； emails 可喂给 email_intel 查泄露",
	}
	if analyzed == 0 {
		out["note"] = "该域没找到可分析的公开文档（或存档未收录）"
	}
	return MustJSON(out), nil
}

func init() { Register(DocMetadataTool{}) }

// docExt 文档扩展名（URL 后缀优先，魔数兜底）。
func docExt(u string, body []byte) string {
	low := strings.ToLower(u)
	for _, ext := range []string{"pdf", "docx", "doc", "xlsx", "xls", "pptx", "ppt"} {
		if strings.Contains(low, "."+ext) {
			return ext
		}
	}
	switch {
	case bytes.HasPrefix(body, []byte("%PDF")):
		return "pdf"
	case bytes.HasPrefix(body, []byte("PK\x03\x04")):
		return "office"
	}
	return "unknown"
}

// officeMeta OOXML（docx/xlsx/pptx）元数据：unzip 读 docProps/*.xml 的
// dc:creator / cp:lastModifiedBy / Application。
func officeMeta(doc []byte) (author, modBy, software string) {
	zr, err := zip.NewReader(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		return "", "", ""
	}
	fields := map[string]*string{
		"dc:creator":        &author,
		"cp:lastModifiedBy": &modBy,
		"Application":       &software,
	}
	tagRe := regexp.MustCompile(`<([^>]+)>([^<]+)</`)
	for _, f := range zr.File {
		if f.Name != "docProps/core.xml" && f.Name != "docProps/app.xml" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			continue
		}
		for _, m := range tagRe.FindAllStringSubmatch(string(data), -1) {
			if dst, ok := fields[m[1]]; ok && *dst == "" {
				*dst = strings.TrimSpace(m[2])
			}
		}
	}
	return author, modBy, software
}

// pdfMeta PDF 元数据：Info 字典通常是明文（压缩流之外），正则抓
// /Author、/Creator、/Producer 的 (...) 值。
func pdfMeta(doc []byte) (author, software string) {
	head := doc
	tail := doc
	if len(head) > 16<<10 {
		head = head[:16<<10]
	}
	if len(tail) > 16<<10 {
		tail = tail[len(tail)-16<<10:]
	}
	grab := func(data []byte, key string) string {
		i := bytes.Index(data, []byte(key))
		if i < 0 {
			return ""
		}
		rest := data[i+len(key):]
		if len(rest) > 0 && rest[0] == '<' { // 十六进制串 <...>：跳过（UTF-16 编码场景，解析复杂）
			return ""
		}
		j := bytes.IndexByte(rest, ')')
		if j < 0 {
			return ""
		}
		v := string(rest[:j])
		v = strings.ReplaceAll(v, "\\(", "(")
		v = strings.ReplaceAll(v, "\\)", ")")
		return strings.TrimSpace(v)
	}
	author = grab(head, "/Author (")
	software = firstNonEmpty(grab(head, "/Creator ("), grab(tail, "/Producer ("))
	return author, software
}
