package agent

import "testing"

// Token 预算双闸回归：≥90% 一次性收敛提醒，≥100% 硬停，未配置恒否。
func TestTokenBudgetGates(t *testing.T) {
	spent := int64(0)
	a := &Agent{opts: Options{TokenBudget: 1000, Spent: func() int64 { return spent }}}

	// 低消耗：不提醒、不停
	if a.tokenExhaustedAt(0.9) || a.tokenExhausted() {
		t.Fatalf("10%% 消耗不应触发任何闸")
	}
	if nudge := a.tokenNudge(nil); nudge != "" {
		t.Fatalf("10%% 消耗不应有收敛提醒")
	}

	// 90%：提醒一次，再问不再提醒
	spent = 950
	if !a.tokenExhaustedAt(0.9) || a.tokenExhausted() {
		t.Fatalf("95%% 应触发收敛闸但未到硬停")
	}
	if nudge := a.tokenNudge(nil); nudge == "" {
		t.Fatalf("90%% 应发收敛提醒")
	}
	if nudge := a.tokenNudge(nil); nudge != "" {
		t.Fatalf("收敛提醒只发一次")
	}

	// 100%：硬停（提醒已发过，不再重复）
	spent = 1000
	if !a.tokenExhausted() {
		t.Fatalf("100%% 应硬停")
	}

	// 未配置（预算 0 / 无 Spent）：恒否
	bare := &Agent{opts: Options{TokenBudget: 0, Spent: func() int64 { return 1 << 40 }}}
	if bare.tokenExhausted() || bare.tokenNudge(nil) != "" {
		t.Fatalf("未配置预算应恒否")
	}
	if bare.opts.Spent != nil && (&Agent{opts: Options{TokenBudget: 100}}).tokenExhausted() {
		t.Fatalf("无 Spent 回调应恒否")
	}
}
