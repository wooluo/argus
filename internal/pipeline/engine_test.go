package pipeline

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/wooluo/argus/internal/llm"
	"github.com/wooluo/argus/internal/scope"
)

// engineFakeLLM 图引擎脚本化假模型：按请求里下发的工具集区分角色——
// planner（有 dispatch_intent）首轮派发一个意图、次轮 prove_done；
// worker（有 submit_intent）闭合意图后交总结；无工具（报告）出报告。
type engineFakeLLM struct {
	mu       sync.Mutex
	plannerN int
	workerN  int
	closeIt  bool // worker 是否闭合意图（false 测引擎兜底 force-close）
}

func (f *engineFakeLLM) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []llm.Message `json:"messages"`
			Tools    []struct {
				Function struct {
					Name string `json:"name"`
				} `json:"function"`
			} `json:"tools"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		names := map[string]bool{}
		for _, t2 := range req.Tools {
			names[t2.Function.Name] = true
		}
		toolResults := 0
		for _, m := range req.Messages {
			if m.Role == "tool" {
				toolResults++
			}
		}
		call := func(id, name, args string) map[string]any {
			fn := map[string]any{"name": name, "arguments": args}
			return map[string]any{"id": id, "type": "function", "function": fn}
		}
		resp := func(content string, calls ...map[string]any) {
			msg := map[string]any{"role": "assistant", "content": content}
			if len(calls) > 0 {
				msg["tool_calls"] = calls
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"message": msg}},
			})
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case names["dispatch_intent"]:
			f.plannerN++
			if f.plannerN == 1 {
				resp("规划器：派发一个意图。", call("p1", "dispatch_intent",
					`{"text":"验证 example.com 首页存活与指纹","assets":["http://example.com"]}`))
				return
			}
			resp("规划器：方向已闭合，收工。", call("p2", "prove_done", `{}`))
		case names["submit_intent"]:
			f.workerN++
			if f.closeIt && toolResults == 0 {
				resp("执行者：意图完成，闭合。", call("w1", "submit_intent",
					`{"node_id":1,"status":"done","text":"首页存活，指纹 nginx"}`))
				return
			}
			resp("# 单意图执行总结\n" + strings.Repeat("结论：意图处理完毕。", 40))
		default:
			resp("# 渗透测试报告\n" + strings.Repeat("正文。", 400))
		}
	}
}

func engineBrief(srvURL string) Brief {
	b := briefFor("autonomous", srvURL)
	b.EngineMode = "graph"
	b.EngineWorkers = 1
	return b
}

// TestGraphEngineEndToEnd 派发 → 认领 → 闭合 → 收工全链路：意图节点闭合、
// 报告生成、启动日志标明图引擎。
func TestGraphEngineEndToEnd(t *testing.T) {
	fake := &engineFakeLLM{closeIt: true}
	srv := httptest.NewServer(fake.handler(t))
	defer srv.Close()

	res := Run(context.Background(), engineBrief(srv.URL), nil)
	if res.Status != "done" {
		t.Fatalf("status=%s message=%s", res.Status, res.Message)
	}
	if !strings.Contains(res.Report, "# 渗透测试报告") {
		t.Fatalf("报告缺失: %.80s", res.Report)
	}
	joined := logJoin(res)
	for _, want := range []string{"图引擎", "认领意图", "派发"} {
		if !strings.Contains(joined, want) {
			t.Errorf("日志缺 %q: %.200s", want, joined)
		}
	}
	if fake.plannerN != 2 {
		t.Errorf("planner 唤醒 %d 次, want 2（派发 + 收工）", fake.plannerN)
	}
	if fake.workerN == 0 {
		t.Error("应有 worker 会话")
	}
	// 意图节点闭合（done），无 open 残留
	for _, g := range res.Graph {
		if g.Kind == "intent" && g.State == "open" {
			t.Errorf("意图 #%d 仍 open", g.Seq)
		}
	}
}

// TestGraphEngineForceClose worker 没闭合自己的意图：引擎兜底标 stopped，
// 不留 open 拖住收工闸。
func TestGraphEngineForceClose(t *testing.T) {
	fake := &engineFakeLLM{closeIt: false}
	srv := httptest.NewServer(fake.handler(t))
	defer srv.Close()

	res := Run(context.Background(), engineBrief(srv.URL), nil)
	if res.Status != "done" {
		t.Fatalf("status=%s message=%s", res.Status, res.Message)
	}
	found := false
	for _, g := range res.Graph {
		if g.Kind == "intent" {
			found = true
			if g.State != "stopped" {
				t.Errorf("未闭合的意图 #%d 状态 = %q, want stopped", g.Seq, g.State)
			}
		}
	}
	if !found {
		t.Fatal("应有派发出来的意图节点")
	}
	if !strings.Contains(logJoin(res), "兜底") {
		t.Error("兜底 force-close 应留日志")
	}
}

// TestGraphEngineBudgetFloor 预算地板：剩余 token 低于一个 worker 的估算成本
// （默认 50k）时不起 worker（ARTEX「预算不够不启动新 worker」）。
func TestGraphEngineBudgetFloor(t *testing.T) {
	fake := &engineFakeLLM{closeIt: true}
	srv := httptest.NewServer(fake.handler(t))
	defer srv.Close()

	b := engineBrief(srv.URL)
	b.TokenBudget = 100 // 远低于地板
	res := Run(context.Background(), b, nil)
	if res.Status != "done" {
		t.Fatalf("status=%s message=%s", res.Status, res.Message)
	}
	if fake.workerN != 0 {
		t.Errorf("预算不足不应启动 worker，实际 %d 个会话", fake.workerN)
	}
	if fake.plannerN != 0 {
		t.Errorf("预算不足不应唤醒 planner，实际 %d 次", fake.plannerN)
	}
}

// TestGraphEngineClassicFallback engine_mode 缺省 = classic：走单会话路径，
// 图引擎不参与。
func TestGraphEngineClassicFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"# 报告\n` +
			strings.Repeat("详", 700) + `"}}]}`))
	}))
	defer srv.Close()
	b := briefFor("autonomous", srv.URL)
	res := Run(context.Background(), b, nil)
	if res.Status != "done" {
		t.Fatalf("status=%s", res.Status)
	}
	if strings.Contains(logJoin(res), "图引擎") {
		t.Error("classic 模式不应出现图引擎日志")
	}
}

// scope 依赖占位（briefFor 已用 scope.Rule；此引用防止 import 被裁）。
var _ = scope.Rule{}
