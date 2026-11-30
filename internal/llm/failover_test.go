package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// 启动一个 OpenAI 兼容测试端点：fails 次以内一律 500，之后返回正常补全。
func fakeLLM(fails int, model string) *httptest.Server {
	count := 0
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count++
		if count <= fails {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":{"message":"boom","type":"server_error"}}`))
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&struct {
			Model string `json:"model"`
		}{})
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"choices":[{"message":{"role":"assistant","content":"ok-%s"},"finish_reason":"stop"}],
			"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`, model)
	}))
}

func failoverPolicy() RetryPolicy {
	p := DefaultRetryPolicy()
	p.MaxAttempts = 1 // 单点只试一次，快速触发切换
	p.Budget = time.Second
	return p
}

// 故障转移主链路：主接入点 500（重试穷尽）→ 自动切备用接入点成功；
// 参数错误（400）不切；链上全灭时报最后一个错误。
func TestFailoverChain(t *testing.T) {
	SetRetryPolicy(failoverPolicy())
	defer SetRetryPolicy(DefaultRetryPolicy())

	primary := fakeLLM(999, "m-a") // 永远 500
	defer primary.Close()
	backup := fakeLLM(0, "m-b") // 健康
	defer backup.Close()

	var events []string
	p := DefaultProvider(Config{
		BaseURL: primary.URL, APIKey: "k", Model: "m-a",
		Fallbacks: []Config{{BaseURL: backup.URL, APIKey: "k2", Model: "m-b"}},
	})
	c := NewClient(p)
	c.WireFailoverLog(func(msg string) { events = append(events, msg) })

	resp, err := c.Chat(context.Background(), []Message{{Role: "user", Content: "hi"}}, nil, 0.1)
	if err != nil {
		t.Fatalf("应切换到备用接入点成功，得到错误: %v", err)
	}
	if !strings.Contains(resp.Choices[0].Message.Content, "ok-m-b") {
		t.Fatalf("应由备用接入点应答: %v", resp.Choices[0].Message.Content)
	}
	if len(events) != 1 || !strings.Contains(events[0], "故障转移") || !strings.Contains(events[0], "m-b") {
		t.Fatalf("切换事件应进日志: %v", events)
	}
	// 冷却：后续请求直接走备用（不再打主接入点）
	if _, err := c.Chat(context.Background(), []Message{{Role: "user", Content: "hi"}}, nil, 0.1); err != nil {
		t.Fatalf("冷却后仍应走备用成功: %v", err)
	}

	// 参数错误（400）不切：主/备都坏在 400 上时原地报错
	badPrimary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":{"message":"bad","type":"invalid_request_error"}}`))
	}))
	defer badPrimary.Close()
	p2 := DefaultProvider(Config{BaseURL: badPrimary.URL, Model: "m",
		Fallbacks: []Config{{BaseURL: backup.URL, Model: "m-b"}}})
	c2 := NewClient(p2)
	_, err = c2.Chat(context.Background(), []Message{{Role: "user", Content: "hi"}}, nil, 0.1)
	if err == nil {
		t.Fatalf("参数错误不应切换")
	}
}

// 链上全灭：报最后一个错误，且 Advance 把所有点标记冷却。
func TestFailoverExhausted(t *testing.T) {
	SetRetryPolicy(failoverPolicy())
	defer SetRetryPolicy(DefaultRetryPolicy())
	a := fakeLLM(999, "m-a")
	defer a.Close()
	b := fakeLLM(999, "m-b")
	defer b.Close()

	p := DefaultProvider(Config{BaseURL: a.URL, Model: "m-a",
		Fallbacks: []Config{{BaseURL: b.URL, Model: "m-b"}}})
	c := NewClient(p)
	_, err := c.Chat(context.Background(), []Message{{Role: "user", Content: "hi"}}, nil, 0.1)
	if err == nil {
		t.Fatalf("全灭应报错")
	}
	if !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("应报最后一个接入点的错误: %v", err)
	}
}

// 额度耗尽（auth 类）也参与切换——免费接入点用完额度是常态。
func TestFailoverOnQuotaExhausted(t *testing.T) {
	SetRetryPolicy(failoverPolicy())
	defer SetRetryPolicy(DefaultRetryPolicy())
	quota := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":{"message":"quota exhausted for this key","type":"quota_error"}}`))
	}))
	defer quota.Close()
	backup := fakeLLM(0, "m-b")
	defer backup.Close()

	p := DefaultProvider(Config{BaseURL: quota.URL, Model: "m-a",
		Fallbacks: []Config{{BaseURL: backup.URL, Model: "m-b"}}})
	c := NewClient(p)
	resp, err := c.Chat(context.Background(), []Message{{Role: "user", Content: "hi"}}, nil, 0.1)
	if err != nil {
		t.Fatalf("额度耗尽应切换到备用: %v", err)
	}
	if !strings.Contains(resp.Choices[0].Message.Content, "ok-m-b") {
		t.Fatalf("应由备用接入点应答")
	}
}
