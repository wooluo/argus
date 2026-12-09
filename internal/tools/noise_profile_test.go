package tools

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// TestNoiseProfilePresets 档位预设：档位优先于数值字段（settings 默认预填的
// 20/10 无法与显式细调区分，档位是后来的显式选择）；未启用档位沿用默认。
func TestNoiseProfilePresets(t *testing.T) {
	cases := []struct {
		profile    string
		rate       float64
		conc       int
		wantRate   float64
		wantConc   int
		wantTTLOne bool
	}{
		{"quiet", 20, 10, 2, 1, true},
		{"balanced", 0, 0, 5, 2, true},
		{"aggressive", 99, 99, 20, 4, true},
		{"", 8, 3, 8, 3, false},      // 无档位：数值生效
		{"bogus", 8, 3, 8, 3, false}, // 未知档位视为未启用
		{"", 0, 0, DefaultRequestRate, DefaultMaxConcurrency, false},
	}
	for _, c := range cases {
		l := Limits{RequestRate: c.rate, MaxConcurrency: c.conc, NoiseProfile: c.profile}
		eff := l.Effective()
		if eff.RequestRate != c.wantRate || eff.MaxConcurrency != c.wantConc {
			t.Errorf("profile=%q Effective = (%v, %d), want (%v, %d)",
				c.profile, eff.RequestRate, eff.MaxConcurrency, c.wantRate, c.wantConc)
		}
		if _, ok := l.DedupTTL(); ok != c.wantTTLOne {
			t.Errorf("profile=%q DedupTTL ok = %v, want %v", c.profile, ok, c.wantTTLOne)
		}
	}
}

// TestGETDedupCache 去重命中：TTL 内重复 GET 不再打到目标，命中带
// X-Argus-Dedup 标注头；POST 不缓存。
func TestGETDedupCache(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Write([]byte("body-of-" + r.URL.Path))
	}))
	defer srv.Close()

	tc := &Context{Limits: &Limits{NoiseProfile: "quiet"}}
	ctx := context.Background()

	// 第一次：真实请求
	st, body, _, _, hdr, err := tc.doRequest(ctx, "GET", srv.URL+"/a", "", nil, false, 4096)
	if err != nil || st != 200 || body != "body-of-/a" {
		t.Fatalf("首次请求异常: status=%d err=%v", st, err)
	}
	if hdr.Get("X-Argus-Dedup") != "" {
		t.Error("首次请求不应有去重标注")
	}
	// 第二次同 URL：缓存命中，服务端不计数
	st, body, _, _, hdr, err = tc.doRequest(ctx, "GET", srv.URL+"/a", "", nil, false, 4096)
	if err != nil || st != 200 || body != "body-of-/a" {
		t.Fatalf("缓存命中异常: status=%d err=%v", st, err)
	}
	if hdr.Get("X-Argus-Dedup") == "" {
		t.Error("缓存命中应带 X-Argus-Dedup 标注头")
	}
	if n := atomic.LoadInt32(&hits); n != 1 {
		t.Errorf("目标应只收到 1 次请求，实际 %d 次", n)
	}
	// POST 不走缓存
	if _, _, _, _, _, err := tc.doRequest(ctx, "POST", srv.URL+"/a", "x=1", nil, false, 4096); err != nil {
		t.Fatalf("POST 失败: %v", err)
	}
	if n := atomic.LoadInt32(&hits); n != 2 {
		t.Errorf("POST 应真实发出（2 次），实际 %d 次", n)
	}
}

// TestDedupExpiry 缓存过期后重新请求目标。
func TestDedupExpiry(t *testing.T) {
	tc := &Context{Limits: &Limits{NoiseProfile: "aggressive"}} // TTL 10s，手动老化
	tc.dedup = map[string]dedupEntry{
		"GET|http://x/a": {at: time.Now().Add(-time.Minute), status: 200, body: "old", final: "http://x/a"},
	}
	if _, ok := tc.dedupGet("GET|http://x/a", 10*time.Second); ok {
		t.Error("过期条目不应命中")
	}
	if len(tc.dedup) != 0 {
		t.Error("过期条目应被顺手清除")
	}
}
