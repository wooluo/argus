// engine.go: 图驱动执行引擎（graph mode，ARTEX planner-worker 引擎循环语义）。
//
// classic 自主模式是「一个 ReAct 会话自己 graph_overview 自查」；graph 模式把
// 探索图升级为引擎状态：
//
//	planner 醒 → 读图/资产态势 → dispatch_intent（0..N 个，入队）
//	          → worker 认领（并发 N）→ 单意图会话执行 → 写回事实/发现 → 闭合意图
//	          → worker 完成 → planner 再醒 …… → prove_done（或预算地板）→ 收尾
//
// worker 是一次普通 agent.Run（全工具、意图范围的任务书），结束必须闭合自己的
// 意图（引擎兜底 force-close：仍 open 的标 stopped——不拖住 0-open-intent 闸）。
// planner 是无攻击工具的独立会话，只有 dispatch_intent / prove_done 两个工具。
// 预算地板：启动新 worker 前估算成本（已完成 worker 平均，否则 50k tokens），
// 剩余不足即不再启动、注入收敛（报告生成在循环外，天然是收尾储备）。
package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/wooluo/argus/internal/agent"
	"github.com/wooluo/argus/internal/llm"
	"github.com/wooluo/argus/internal/tools"
)

const (
	engineMaxWakes    = 16 // planner 唤醒上限（防规划死循环；预算地板通常先触发）
	engineWorkerFloor = 40 // 单 worker 步数下限
	engineCostFloor   = 50_000
)

// intentSpec 一个已入队的执行意图（graph node 已建，等待/正在被 worker 执行）。
type intentSpec struct {
	seq    int64
	text   string
	assets []string
}

// graphEngine 一次 graph 模式任务运行的引擎状态。
type graphEngine struct {
	b   Brief
	tc  *tools.Context
	rep *memReporter
	res *Result
	rc  roleClients
	tb  timeBudget

	mu       sync.Mutex
	queue    []intentSpec // 待认领
	proved   bool         // planner 已声明收工
	running  atomic.Int32
	wakes    int
	costs    []int64 // 已完成 worker 的 token 成本（预算地板估算）
	intel    agent.IntelQueue
	intelBuf []string
}

// runGraphEngine graph 模式入口（run.go 在 autonomous + engine_mode=graph 时调用）。
func runGraphEngine(ctx context.Context, b Brief, tc *tools.Context, rep *memReporter,
	res *Result, rc roleClients, tb timeBudget) {
	workers := b.EngineWorkers
	if workers < 1 {
		workers = 2
	}
	if workers > 4 {
		workers = 4
	}
	e := &graphEngine{b: b, tc: tc, rep: rep, res: res, rc: rc, tb: tb}
	// 情报注入改到规划器（worker 会话不该抢操作员给全局的指令）
	if q, ok := tc.Extra["intel_queue"].(agent.IntelQueue); ok {
		e.intel = q
		delete(tc.Extra, "intel_queue")
	}
	rep.Log(ctx, "system", "hunt", fmt.Sprintf(
		"任务启动 · 授权范围: %s · 模式: 自主（图引擎，%d worker）· 模型: %s",
		tc.Scope.Describe(), workers, rep.LLMDesc()))

	doneCh := make(chan struct{}, workers)
	var wg sync.WaitGroup
loop:
	for {
		// 认领填位：队列有货、有空位、预算够 → 起 worker
		for e.running.Load() < int32(workers) && e.hasQueue() && e.canAffordWorker() {
			it, ok := e.popQueue()
			if !ok {
				break
			}
			e.running.Add(1)
			wg.Add(1)
			go func(it intentSpec) {
				defer wg.Done()
				defer e.running.Add(-1)
				defer func() { doneCh <- struct{}{} }()
				e.runWorker(ctx, it)
			}(it)
		}
		if e.running.Load() > 0 {
			select {
			case <-doneCh: // 一个 worker 完成 → 回到填位/唤醒
			case <-ctx.Done():
				break loop
			}
			continue
		}
		// running == 0：planner 决定继续还是收工
		if ctx.Err() != nil || e.proved || !e.canAffordWorker() {
			break loop
		}
		if e.wakes >= engineMaxWakes {
			rep.Log(ctx, "planner", "hunt", fmt.Sprintf(
				"规划器唤醒达上限（%d），按收工处理", engineMaxWakes))
			break loop
		}
		disp, done, err := e.plannerWake(ctx)
		if err != nil {
			rep.Log(ctx, "planner", "hunt", "规划器会话失败: "+err.Error())
			break loop
		}
		e.wakes++
		if done || len(disp) == 0 {
			e.proved = true
			if !done {
				rep.Log(ctx, "planner", "hunt", "规划器无新方向，按收工处理")
			}
			break loop
		}
		rep.Log(ctx, "planner", "hunt", fmt.Sprintf(
			"第 %d 次唤醒派发 %d 个意图", e.wakes, len(disp)))
	}
	wg.Wait()

	// 兜底：worker 异常退出没闭合的意图标 stopped（0-open-intent 闸不留尾巴）
	e.forceCloseOpenIntents(ctx)

	// 收尾与 classic 同构：独立核验 + 模板报告（图引擎没有单会话最终文本）
	var vr *verifyResult
	if b.VerifyFindings && ctx.Err() == nil {
		vr = verifyFindings(ctx, b, tc, rep, rc.review)
	}
	res.Report = genReport(ctx, b, rep, rc.aux)
	res.Message = "报告已按模板生成（图引擎）"
	if vr != nil {
		res.Report += vr.section()
		if n := vr.Overturned(); n > 0 {
			res.Message = fmt.Sprintf("报告已按模板生成（独立核验改判了 %d 条发现，报告据此重写）", n)
		}
	}
}

// ---------- 队列与预算 ----------

func (e *graphEngine) hasQueue() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.queue) > 0
}

func (e *graphEngine) popQueue() (intentSpec, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.queue) == 0 {
		return intentSpec{}, false
	}
	it := e.queue[0]
	e.queue = e.queue[1:]
	return it, true
}

// canAffordWorker 预算地板：剩余 token 不足以再跑一个 worker 就不再启动
// （ARTEX「预算不够不启动新 worker」；未配置预算恒可启动）。
func (e *graphEngine) canAffordWorker() bool {
	if e.b.TokenBudget <= 0 {
		return true
	}
	remaining := e.b.TokenBudget - e.b.TokensSpentPrior - e.rc.spentTotal()
	estimate := int64(engineCostFloor)
	e.mu.Lock()
	if len(e.costs) > 0 {
		var sum int64
		for _, c := range e.costs {
			sum += c
		}
		if avg := sum / int64(len(e.costs)); avg > estimate {
			estimate = avg
		}
	}
	e.mu.Unlock()
	return remaining >= estimate
}

func (e *graphEngine) noteWorkerCost(cost int64) {
	e.mu.Lock()
	e.costs = append(e.costs, cost)
	e.mu.Unlock()
}

// ---------- planner ----------

// plannerDispatchTool dispatch_intent：把一个方向写进探索图（open 意图节点）
// 并入队等待 worker 认领。不入全局 Registry——引擎每次运行闭包构造。
type plannerDispatchTool struct {
	engine *graphEngine
}

func (plannerDispatchTool) Name() string { return "dispatch_intent" }
func (plannerDispatchTool) Description() string {
	return "派发一个执行意图给 worker。text 一句话说清打算验证什么/预期证明什么；" +
		"assets 是本意图针对的资产；parents 引用上游节点编号（可选）。一次唤醒可派发多个独立方向。"
}
func (plannerDispatchTool) Parameters() map[string]any {
	return tools.Schema(map[string]any{
		"text":    tools.Prop("string", "意图正文：打算验证什么、预期证明什么（≤200 字）"),
		"assets":  tools.Prop("array", "本意图针对的资产 URL/主机列表（可选）"),
		"parents": tools.Prop("array", "上游节点编号列表（可选）"),
	}, "text")
}
func (t plannerDispatchTool) Execute(ctx context.Context, args map[string]any, _ *tools.Context) (string, error) {
	text := strings.TrimSpace(tools.ArgString(args, "text", ""))
	if text == "" {
		return "", tools.Errorf("text 必填")
	}
	n := tools.GraphNode{
		Kind: "intent", Text: tools.Truncate(text, 400), State: "open",
		Assets: graphAssetsOf(args), Parents: parentIDsOf(args),
	}
	seq, err := t.engine.rep.AddGraphNode(ctx, n)
	if err != nil {
		return "", err
	}
	t.engine.mu.Lock()
	t.engine.queue = append(t.engine.queue, intentSpec{seq: seq, text: n.Text, assets: n.Assets})
	t.engine.mu.Unlock()
	return tools.MustJSON(map[string]any{
		"ok": true, "node_id": seq, "queued": true,
		"note": fmt.Sprintf("意图 #%d 已入队，等待 worker 认领", seq),
	}), nil
}

// plannerDoneTool prove_done：声明目标已达成、没有更多值得测试的方向。
type plannerDoneTool struct{}

func (plannerDoneTool) Name() string { return "prove_done" }
func (plannerDoneTool) Description() string {
	return "声明任务收工：攻击面已系统覆盖、无未跟进的 open 方向、没有新的高价值线索。" +
		"预算临近耗尽时也必须调用它。没有新方向时调用本工具，不要制造重复意图。"
}
func (plannerDoneTool) Parameters() map[string]any { return tools.Schema(map[string]any{}) }
func (plannerDoneTool) Execute(context.Context, map[string]any, *tools.Context) (string, error) {
	return tools.MustJSON(map[string]any{"ok": true, "note": "已声明收工"}), nil
}

// plannerWake 唤醒一次规划器：单轮 Chat，产出 0..N 派发或 prove_done。
// 返回 (派发列表, 是否声明收工, 错误)。纯文本无工具调用 = 没有新方向 = 收工。
func (e *graphEngine) plannerWake(ctx context.Context) ([]intentSpec, bool, error) {
	dispatcher := plannerDispatchTool{engine: e}
	specs := []llm.ToolSpec{
		llm.NewToolSpec(dispatcher.Name(), dispatcher.Description(), dispatcher.Parameters()),
		llm.NewToolSpec("prove_done", plannerDoneTool{}.Description(), plannerDoneTool{}.Parameters()),
	}
	byName := map[string]tools.Tool{
		"dispatch_intent": dispatcher,
		"prove_done":      plannerDoneTool{},
	}
	messages := []llm.Message{
		{Role: "system", Content: ENGINE_PLANNER_PROMPT + "\n\n" + SAFETY_RULES},
		{Role: "user", Content: e.plannerBrief()},
	}
	resp, err := e.rc.hunt.Chat(ctx, messages, specs, 0.2)
	if err != nil {
		return nil, false, err
	}
	if len(resp.Choices) == 0 {
		return nil, false, fmt.Errorf("规划器返回空 choices")
	}
	msg := resp.Choices[0].Message
	done := false
	for _, call := range msg.ToolCalls {
		if call.Function.Name == "prove_done" {
			done = true
			continue
		}
		if tool, ok := byName[call.Function.Name]; ok {
			var args map[string]any
			_ = json.Unmarshal([]byte(call.Function.Arguments), &args)
			if _, err := tool.Execute(ctx, args, nil); err != nil {
				e.rep.Log(ctx, "planner", "hunt", "派发失败: "+err.Error())
			}
		}
	}
	if len(msg.ToolCalls) == 0 {
		done = true // 无工具调用：没有新方向
	}
	e.mu.Lock()
	disp := append([]intentSpec(nil), e.queue...)
	e.mu.Unlock()
	return disp, done, nil
}

// plannerBrief 规划器任务书：目标 + 探索图态势 + 资产/发现摘要 + 预算行 +
// 运行中情报（操作员的插话优先采纳）。
func (e *graphEngine) plannerBrief() string {
	var sb strings.Builder
	sb.WriteString("# 规划器唤醒（第 " + fmt.Sprint(e.wakes+1) + " 次）\n\n## 目标\n")
	sb.WriteString("对授权范围「" + scopeDescOf(e.b) + "」完成系统性渗透测试：找到真实存在的问题并给出专业报告。\n")
	if d := strings.TrimSpace(e.b.Description); d != "" {
		sb.WriteString("\n## 项目说明 / 测试规范\n" + cutBytes(d, 1500) + "\n")
	}
	// 探索图态势
	m := e.rep.snapshot()
	var intents []string
	facts, findings := 0, 0
	for _, g := range m.Graph {
		switch g.Kind {
		case "intent":
			state := g.State
			if state == "" {
				state = "done"
			}
			intents = append(intents, fmt.Sprintf("- #%d [%s] %s", g.Seq, state, g.Text))
		case "fact":
			facts++
		case "finding":
			findings++
		}
	}
	sb.WriteString("\n## 探索图现状\n")
	if len(intents) == 0 {
		sb.WriteString("（空图——任务开局，从攻击面铺开）\n")
	} else {
		sb.WriteString(strings.Join(intents, "\n") + "\n")
	}
	sb.WriteString(fmt.Sprintf("事实 %d 条 · 发现 %d 条\n", facts, findings))
	sb.WriteString("\n## 资产与发现摘要\n" + dataSummary(e.rep) + "\n")
	if l := e.tb.line(); l != "" {
		sb.WriteString("\n" + l + "\n")
	}
	if e.b.TokenBudget > 0 {
		remaining := e.b.TokenBudget - e.b.TokensSpentPrior - e.rc.spentTotal()
		sb.WriteString(fmt.Sprintf("- Token 预算：剩余约 %d（低于一个 worker 的估算成本时平台不再启动新 worker）\n", remaining))
	}
	// 操作员运行中情报（唤醒间攒入）
	if e.intel != nil {
		for _, s := range e.intel.Drain() {
			if s = strings.TrimSpace(s); s != "" {
				e.intelBuf = append(e.intelBuf, s)
			}
		}
	}
	if len(e.intelBuf) > 0 {
		sb.WriteString("\n## 操作员情报（优先采纳）\n")
		for i, s := range e.intelBuf {
			sb.WriteString(fmt.Sprintf("%d. %s\n", i+1, cutBytes(s, 400)))
		}
	}
	sb.WriteString("\n## 本次唤醒要做的\n有值得执行的新方向就 dispatch_intent（可多个）；没有就 prove_done。\n")
	return sb.String()
}

// ---------- worker ----------

// runWorker 单意图会话：agent.Run + 意图范围任务书；结束兜底闭合。
func (e *graphEngine) runWorker(ctx context.Context, it intentSpec) {
	e.rep.Log(ctx, "worker", "hunt", fmt.Sprintf("认领意图 #%d：%s", it.seq, it.text))
	before := e.rc.spentTotal()

	base := 120
	if e.b.AgentMaxSteps > 0 {
		base = e.b.AgentMaxSteps
	}
	steps := adaptiveSteps(base, e.rep.AssetCount()) / 2
	if steps < engineWorkerFloor {
		steps = engineWorkerFloor
	}
	system := ENGINE_WORKER_PROMPT + kindPromptBlock(e.b.Kind) + SAFETY_RULES
	a := agent.New(e.rc.hunt, agent.Options{
		TaskID: e.b.TaskID, Stage: "hunt", ContextLimit: 40,
		MaxSteps:   steps,
		BudgetBase: 0, // 图引擎下不按资产量上调单 worker 预算（宽度由规划器控制）
		Deadline:   e.tb.Deadline, WrapUpLead: e.tb.lead(),
		TokenBudget: e.b.TokenBudget, Spent: spent(e.b, e.rc),
	}, toolsForKind(e.b.Kind), e.tc)

	final, err := a.Run(ctx, system, e.workerBrief(it))
	cost := e.rc.spentTotal() - before
	e.noteWorkerCost(cost)
	if err != nil {
		e.rep.Log(ctx, "worker", "hunt", fmt.Sprintf("意图 #%d 会话失败（消耗 %d tokens）: %v", it.seq, cost, err))
	} else {
		note := fmt.Sprintf("意图 #%d 完成（消耗 %d tokens）", it.seq, cost)
		if len(final) > 200 {
			note += "；产出文本已留档"
		}
		e.rep.Log(ctx, "worker", "hunt", note)
	}
	// 兜底闭合：worker 没自己闭合的意图标 stopped（不拖收工闸）
	if e.intentOpen(it.seq) {
		_ = e.rep.updateGraphNodeState(context.Background(), it.seq, "stopped")
		e.rep.Log(ctx, "worker", "hunt", fmt.Sprintf(
			"意图 #%d 未被 worker 闭合，引擎兜底标记 stopped", it.seq))
	}
}

// workerBrief 单意图任务书。
func (e *graphEngine) workerBrief(it intentSpec) string {
	var sb strings.Builder
	sb.WriteString("# 执行者任务书（单意图）\n\n## 你的意图（唯一职责）\n")
	sb.WriteString(fmt.Sprintf("意图编号 #%d：%s\n", it.seq, it.text))
	if len(it.assets) > 0 {
		sb.WriteString("针对资产：" + strings.Join(it.assets, ", ") + "\n")
	}
	// 上游链（parents 一层 + 再一层）：意图的来龙去脉
	if ups := e.upstreamOf(it.seq, 2); len(ups) > 0 {
		sb.WriteString("\n## 上游结论（导致这个意图的事实/前置）\n" + strings.Join(ups, "\n") + "\n")
	}
	sb.WriteString("\n## 授权范围\n" + scopeDescOf(e.b) + "\n")
	if l := e.tb.line(); l != "" {
		sb.WriteString("\n" + l + "\n")
	}
	intelBlock, knowledgeBlock, skillsBlock, _, noiseBlk := contextBlocks(e.b)
	sb.WriteString(intelBlock)
	sb.WriteString(knowledgeBlock)
	sb.WriteString(skillsBlock)
	sb.WriteString(noiseBlk)
	sb.WriteString("\n## 闭合（结束时必做）\n")
	sb.WriteString(fmt.Sprintf("submit_intent(node_id=%d, status=done|blocked)：结论写进 text。", it.seq))
	sb.WriteString("你的会话只服务这个意图——验证到有结论就闭合收工，别的方向 record_fact 留线索。\n")
	return sb.String()
}

// upstreamOf 沿 parents 上溯 depth 层的节点正文（含意图来龙去脉，不深挖）。
func (e *graphEngine) upstreamOf(seq int64, depth int) []string {
	if depth <= 0 {
		return nil
	}
	m := e.rep.snapshot()
	bySeq := map[int64]tools.GraphNode{}
	for _, g := range m.Graph {
		bySeq[g.Seq] = g
	}
	seen := map[int64]bool{seq: true}
	var out []string
	var walk func(s int64, d int)
	walk = func(s int64, d int) {
		node, ok := bySeq[s]
		if !ok || d == 0 {
			return
		}
		for _, p := range node.Parents {
			if seen[p] {
				continue
			}
			seen[p] = true
			if pn, ok := bySeq[p]; ok && strings.TrimSpace(pn.Text) != "" {
				out = append(out, fmt.Sprintf("- #%d [%s] %s", pn.Seq, pn.Kind, pn.Text))
				walk(p, d-1)
			}
		}
	}
	walk(seq, depth)
	if len(out) > 12 {
		out = out[:12]
	}
	return out
}

// intentOpen 意图当前是否 open。
func (e *graphEngine) intentOpen(seq int64) bool {
	for _, g := range e.rep.snapshot().Graph {
		if g.Seq == seq && g.Kind == "intent" {
			return g.State == "open" || g.State == ""
		}
	}
	return false
}

// forceCloseOpenIntents 收尾兜底：所有仍 open 的意图标 stopped。
func (e *graphEngine) forceCloseOpenIntents(ctx context.Context) {
	for _, g := range e.rep.snapshot().Graph {
		if g.Kind == "intent" && (g.State == "open" || g.State == "") {
			_ = e.rep.updateGraphNodeState(context.Background(), g.Seq, "stopped")
			e.rep.Log(ctx, "worker", "hunt", fmt.Sprintf("收尾兜底：意图 #%d 标 stopped", g.Seq))
		}
	}
}

// snapshotQueue 队列快照（调试用）。
func (e *graphEngine) snapshotQueue() []intentSpec {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]intentSpec(nil), e.queue...)
}

// graphAssetsOf / parentIDsOf dispatch_intent 参数解析（tools 包同名函数未
// 导出，这里按同语义实现）。
func graphAssetsOf(args map[string]any) []string {
	var out []string
	for _, a := range tools.ArgStrings(args, "assets") {
		if s := strings.TrimSpace(a); s != "" {
			out = append(out, tools.Truncate(s, 512))
		}
		if len(out) >= 8 {
			break
		}
	}
	return out
}

func parentIDsOf(args map[string]any) []int64 {
	var out []int64
	raw, ok := args["parents"].([]any)
	if !ok {
		return nil
	}
	for _, it := range raw {
		switch v := it.(type) {
		case float64:
			if v > 0 {
				out = append(out, int64(v))
			}
		case string:
			if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && n > 0 {
				out = append(out, n)
			}
		}
		if len(out) >= 6 {
			break
		}
	}
	return out
}
