package server

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/wooluo/argus/internal/store"
)

// 证据链闭环的服务端回归：report_finding 绑定的流量引用（T 编号）按任务内
// 入库顺序对齐 traffic_logs，摘录逐字复核——命中的条目 verified、全未命中
// unverified、引用解不到的留痕但不计入复核。
func TestEvidenceBindingVerification(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		`INSERT INTO projects(name) VALUES ('p1')`,
		`INSERT INTO tasks(project_id,status,mode) VALUES (1,'assigned','autonomous')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err, q)
		}
	}
	n := &NodeAPI{DB: db, Bus: &eventRecorder{}}
	// 同一批次：先两条流量（T1/T2），再一条绑定 T2 摘录的发现——流量必须
	// 先于发现落库，复核才有比对对象
	body := `{
		"task_id": 1,
		"traffic": [
			{"method":"GET","url":"http://t.local/a","status":200,"response_snippet":"hello","response_body":"<html>normal page</html>","source_tool":"http_fetch"},
			{"method":"GET","url":"http://t.local/vuln","status":200,"response_snippet":"root:x","response_body":"<pre>root:x:0:0:root:/root:/bin/bash</pre>","source_tool":"http_fetch"}
		],
		"findings": [{
			"name":"LFI 任意文件读取","severity":"high","target":"http://t.local/vuln?file=passwd",
			"detail":"读取 /etc/passwd","status":"confirmed","poe":3,
			"evidence_refs":[
				{"ref":"T2","quote":"root:x:0:0:root:/root:/bin/bash","role":"response"},
				{"ref":"T1","quote":"这段摘录不在 T1 的正文里","role":"corroboration"},
				{"ref":"T9","quote":"引用越界","role":"response"}
			]
		}]
	}`
	w := httptest.NewRecorder()
	n.Progress(w, httptest.NewRequest(http.MethodPost, "/api/nodes/x", strings.NewReader(body)))
	if w.Code != 200 {
		t.Fatalf("progress code=%d body=%s", w.Code, w.Body.String())
	}

	var proof, verification string
	var poe int
	if err := db.QueryRow(`SELECT COALESCE(proof,''),COALESCE(verification,''),poe FROM findings WHERE name LIKE 'LFI%'`).
		Scan(&proof, &verification, &poe); err != nil {
		t.Fatal(err)
	}
	if proof != "verbatim" {
		t.Errorf("proof = %q, want verbatim（T2 摘录逐字命中）", proof)
	}
	if verification != "verified" {
		t.Errorf("verification = %q, want verified（任一命中且 poe=3）", verification)
	}
	if poe != 3 {
		t.Errorf("poe = %d, want 3", poe)
	}
	// 绑定明细：3 条留痕，T2 verbatim / T1 空 / T9 空（越界解不到 traffic_id=0）
	rows, err := db.Query(`SELECT ref, verified, traffic_id FROM finding_evidence ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string][2]string{}
	for rows.Next() {
		var ref, verified string
		var tid int64
		if err := rows.Scan(&ref, &verified, &tid); err != nil {
			t.Fatal(err)
		}
		got[ref] = [2]string{verified, strconv.FormatInt(tid, 10)}
	}
	if got["T2"][0] != "verbatim" || got["T2"][1] == "0" {
		t.Errorf("T2 应逐字命中且绑定到真实 traffic_id: %+v", got["T2"])
	}
	if got["T1"][0] != "" {
		t.Errorf("T1 摘录未命中应 verified 空: %+v", got["T1"])
	}
	if got["T9"][0] != "" || got["T9"][1] != "0" {
		t.Errorf("T9 越界引用应留痕不绑定: %+v", got["T9"])
	}
}

// POE 不足 3：即使摘录命中也不标 verified。
func TestEvidenceLowPOENotVerified(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		`INSERT INTO projects(name) VALUES ('p1')`,
		`INSERT INTO tasks(project_id,status,mode) VALUES (1,'assigned','autonomous')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err, q)
		}
	}
	n := &NodeAPI{DB: db, Bus: &eventRecorder{}}
	body := `{
		"task_id": 1,
		"traffic": [{"method":"GET","url":"http://t.local/","status":200,"response_body":"secret-token-123","source_tool":"http_fetch"}],
		"findings": [{
			"name":"信息泄露","severity":"low","target":"http://t.local/","status":"confirmed","poe":2,
			"evidence_refs":[{"ref":"T1","quote":"secret-token-123"}]
		}]
	}`
	w := httptest.NewRecorder()
	n.Progress(w, httptest.NewRequest(http.MethodPost, "/api/nodes/x", strings.NewReader(body)))
	if w.Code != 200 {
		t.Fatalf("code=%d body=%s", w.Code, w.Body.String())
	}
	var verification string
	if err := db.QueryRow(`SELECT COALESCE(verification,'') FROM findings`).Scan(&verification); err != nil {
		t.Fatal(err)
	}
	if verification != "" {
		t.Errorf("poe=2 不应 verified/unverified（命中但强度不足），得 %q", verification)
	}
}
