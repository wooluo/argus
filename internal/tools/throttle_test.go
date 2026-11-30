package tools

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestNewThrottleAcquireRelease(t *testing.T) {
	t.Parallel()
	th := NewThrottle(Limits{RequestRate: 1000, MaxConcurrency: 5})
	release, err := th.Acquire(context.Background(), "t.example.com")
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	if th.Factor("t.example.com") != 1 {
		t.Fatalf("初始 factor 应为 1，得到 %f", th.Factor("t.example.com"))
	}
	release()
}

func TestThrottlePenalizeReducesRate(t *testing.T) {
	t.Parallel()
	th := NewThrottle(Limits{RequestRate: 100, MaxConcurrency: 1})
	th.Penalize("t.example.com", "waf")
	if th.Factor("t.example.com") > 0.6 {
		t.Fatalf("Penalize 后 factor 应 ≤ 0.5，得到 %f", th.Factor("t.example.com"))
	}
}

// 429 限流按更重系数退避（÷3 而非 ÷2）。
func TestThrottleRateLimitedHeavier(t *testing.T) {
	t.Parallel()
	th := NewThrottle(Limits{RequestRate: 100, MaxConcurrency: 1})
	th.Penalize("a.example.com", "rate_limited") // ÷3
	th.Penalize("b.example.com", "waf")          // ÷2
	if th.Factor("a.example.com") >= th.Factor("b.example.com") {
		t.Fatalf("429 的退避应重于 WAF：%f vs %f", th.Factor("a.example.com"), th.Factor("b.example.com"))
	}
}

// 连续罚到最低
func TestThrottlePenalizeFloor(t *testing.T) {
	t.Parallel()
	th := NewThrottle(Limits{RequestRate: 100, MaxConcurrency: 1})
	for i := 0; i < 10; i++ {
		th.Penalize("t.example.com", "waf")
	}
	if th.Factor("t.example.com") != 0.125 {
		t.Fatalf("最低应为 0.125，得到 %f", th.Factor("t.example.com"))
	}
}

func TestThrottleOkRecovers(t *testing.T) {
	th := NewThrottle(Limits{RequestRate: 100, MaxConcurrency: 1})
	for i := 0; i < 3; i++ {
		th.Penalize("t.example.com", "waf")
	}
	if th.Factor("t.example.com") >= 0.5 {
		t.Fatalf("三次 Penalize 后 factor 应 ≤ 0.25，得到 %f", th.Factor("t.example.com"))
	}
	for i := 0; i < 20; i++ {
		th.okRequest("t.example.com")
	}
	if th.Factor("t.example.com") <= 0.125 {
		t.Fatalf("20 次 okRequest 后应有恢复（高于 0.125），得到 %f", th.Factor("t.example.com"))
	}
}

// per-host 独立性：A 站被 WAF 罚到底，B 站仍全速——「A 被拦不拖慢 B」。
func TestThrottlePerHostIndependence(t *testing.T) {
	t.Parallel()
	th := NewThrottle(Limits{RequestRate: 100, MaxConcurrency: 1})
	for i := 0; i < 5; i++ {
		th.Penalize("a.example.com", "waf")
	}
	if th.Factor("a.example.com") >= 0.13 && th.Factor("b.example.com") != 1 {
		t.Fatalf("B 站不应受 A 站退避影响")
	}
	if th.Factor("b.example.com") != 1 {
		t.Fatalf("B 站应保持全速 1.0，得到 %f", th.Factor("b.example.com"))
	}
}

// 并发安全：多 goroutine 同时 Acquire（跨多 host）不 panic
func TestThrottleConcurrentSafe(t *testing.T) {
	th := NewThrottle(Limits{RequestRate: 500, MaxConcurrency: 10})
	hosts := []string{"a.example.com", "b.example.com", "c.example.com"}
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			release, err := th.Acquire(context.Background(), hosts[i%len(hosts)])
			if err == nil {
				release()
			}
		}(i)
	}
	wg.Wait()
}

// 上下文取消
func TestThrottleContextCancel(t *testing.T) {
	th := NewThrottle(Limits{RequestRate: 1000, MaxConcurrency: 1})
	release, err := th.Acquire(context.Background(), "t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	release()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = th.Acquire(ctx, "t.example.com")
	if err == nil {
		t.Fatal("已取消的上下文应返回错误")
	}
}

// factor=1 时 Wait 时间为 0
func TestThrottleRunsAtFullRate(t *testing.T) {
	th := NewThrottle(Limits{RequestRate: 50, MaxConcurrency: 5})
	start := time.Now()
	n := 5
	for i := 0; i < n; i++ {
		r, err := th.Acquire(context.Background(), "t.example.com")
		if err != nil {
			t.Fatal(err)
		}
		r()
	}
	elapsed := time.Since(start)
	// 50 req/s → interval 20ms, 5 个请求约 80ms（不算相近并发）
	if elapsed > 2*time.Second {
		t.Fatalf("全速 5 个请求不应超过 2s，用了 %v", elapsed)
	}
}

func TestLimitsDefaults(t *testing.T) {
	l := Limits{}.withDefaults()
	if l.RequestRate != DefaultRequestRate || l.MaxConcurrency != DefaultMaxConcurrency {
		t.Fatalf("默认值不对: %+v", l)
	}
	partial := Limits{RequestRate: 5}.withDefaults()
	if partial.RequestRate != 5 || partial.MaxConcurrency != DefaultMaxConcurrency {
		t.Fatalf("部分覆盖: %+v", partial)
	}
}
