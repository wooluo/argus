package tools

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

// TestUsernameVariants 别名族变体：点/下划线互换、缩写、去分隔符；封顶 8 个。
func TestUsernameVariants(t *testing.T) {
	vs := usernameVariants("john.doe")
	joined := strings.Join(vs, ",")
	for _, want := range []string{"john.doe", "john_doe", "johndoe", "jdoe"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("变体缺 %s: %v", want, vs)
		}
	}
	if len(usernameVariants("ab")) > 8 {
		t.Fatalf("变体应封顶 8 个")
	}
	if got := usernameVariants("  "); got != nil {
		t.Fatalf("空输入应返回 nil")
	}
}

// TestOfficeMetaParse OOXML 元数据：内存构造 zip 的 docProps，解析出作者/修改人/软件。
func TestOfficeMetaParse(t *testing.T) {
	buf := &bytes.Buffer{}
	zw := zip.NewWriter(buf)
	write := func(name, content string) {
		w, _ := zw.Create(name)
		_, _ = w.Write([]byte(content))
	}
	write("docProps/core.xml", `<?xml version="1.0"?><cp:coreProperties>
		<dc:creator>zhang.san@corp.internal</dc:creator>
		<cp:lastModifiedBy>li.si</cp:lastModifiedBy></cp:coreProperties>`)
	write("docProps/app.xml", `<?xml version="1.0"?><Properties><Application>Microsoft Office Word</Application></Properties>`)
	write("word/document.xml", `<w:document><w:body><w:t>hello</w:t></w:body></w:document>`)
	zw.Close()

	author, modBy, software := officeMeta(buf.Bytes())
	if author != "zhang.san@corp.internal" {
		t.Fatalf("作者解析不对: %q", author)
	}
	if modBy != "li.si" {
		t.Fatalf("修改人解析不对: %q", modBy)
	}
	if software != "Microsoft Office Word" {
		t.Fatalf("软件解析不对: %q", software)
	}
}

// TestPdfMeta PDF Info 字典（明文）的作者/软件提取。
func TestPdfMeta(t *testing.T) {
	pdf := []byte(`%PDF-1.7
1 0 obj<</Type/Catalog>>endobj
2 0 obj<</Author (wang.wu@corp.example)/Creator (WPS Writer)/Producer (Ghostscript)>>endobj
trailer<</Root 1 0 R/Info 2 0 R>>%%EOF`)
	author, software := pdfMeta(pdf)
	if author != "wang.wu@corp.example" {
		t.Fatalf("PDF 作者解析不对: %q", author)
	}
	if software != "WPS Writer" {
		t.Fatalf("PDF 软件解析不对: %q", software)
	}
}

// TestDistillCDX CDX 蒸馏：带参数 URL 提取、去参路径、年份分布、表头跳过。
func TestDistillCDX(t *testing.T) {
	cdx := `[
		["original","timestamp","statuscode"],
		["http://t.example.com/api/v1/users?id=1","20210312","200"],
		["http://t.example.com/admin/old.php","20190701","200"],
		["http://t.example.com/admin/old.php?id=2","20210801","200"],
		["http://t.example.com/","20220601","200"]
	]`
	withParams, paths, years := distillCDX(cdx, 100)
	if len(withParams) != 2 {
		t.Fatalf("带参数 URL 应 2 条，实际 %d: %v", len(withParams), withParams)
	}
	// admin/old.php 去参后与带参版归并成一个路径
	found := false
	for _, p := range paths {
		if p == "http://t.example.com/admin/old.php" {
			found = true
		}
	}
	if !found {
		t.Fatalf("路径清单缺 admin/old.php: %v", paths)
	}
	if years["2019"] != 1 || years["2021"] != 2 || years["2022"] != 1 {
		t.Fatalf("年份分布不对: %v", years)
	}
	// limit 截断带参数清单
	wp2, _, _ := distillCDX(cdx, 1)
	if len(wp2) != 1 {
		t.Fatalf("limit=1 应只回 1 条带参 URL")
	}
}

// TestDocExt 魔数兜底的扩展名判定。
func TestDocExt(t *testing.T) {
	if got := docExt("http://x.example.com/a.pdf", []byte("%PDF-1.7")); got != "pdf" {
		t.Fatalf("pdf 判定: %q", got)
	}
	if got := docExt("http://x.example.com/download?id=1", []byte("PK\x03\x04zzz")); got != "office" {
		t.Fatalf("office 魔数判定: %q", got)
	}
}
