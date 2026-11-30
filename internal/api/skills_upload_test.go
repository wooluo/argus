package api

import (
	"archive/zip"
	"bytes"
	"database/sql"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestUploadSkillsZip(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARGUS_DATA", dir)

	zipBuf := &bytes.Buffer{}
	zw := zip.NewWriter(zipBuf)
	add := func(path, content string) {
		w, _ := zw.Create(path)
		_, _ = w.Write([]byte(content))
	}
	add("directory-skill/SKILL.md", "---\nname: dir-skill\ndescription: >-\n  目录式。\n---\n\n# 步骤")
	add("directory-skill/scripts/tool.sh", "#!/bin/bash\necho hello")
	add("flat-skill.md", "---\nname: flat-skill\ndescription: 平铺。\n---\n\n# Flat")
	zw.Close()

	rawDB, _ := sql.Open("sqlite", ":memory:")
	a := &API{DB: rawDB, DataDir: dir}
	rec := httptest.NewRecorder()
	body := &bytes.Buffer{}
	mw := multipart.NewWriter(body)
	fw, _ := mw.CreateFormFile("file", "skills.zip")
	_, _ = fw.Write(zipBuf.Bytes())
	mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/skills/upload", body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	a.UploadSkills(rec, req)

	if rec.Code != 200 {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	json.Unmarshal(rec.Body.Bytes(), &out)
	t.Logf("imported=%v skipped=%v", out["imported"], out["skipped"])

	if _, err := os.Stat(filepath.Join(dir, "skills", "directory-skill", "SKILL.md")); err != nil {
		t.Fatal("目录式未落盘:", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "skills", "directory-skill", "scripts", "tool.sh")); err != nil {
		t.Fatal("目录式资源未落盘:", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "skills", "flat-skill.md")); err != nil {
		t.Fatal("平铺未落盘:", err)
	}
}
